package ids

// Blocking (SPEC M9.4 auto mode, ADR-0008): an offender goes onto the
// address-list mayak-blocklist of every router that opted in, with a RouterOS
// timeout, so the router releases it by itself. Only the list is touched,
// never a firewall chain: the drop rule is the admin's. Every write goes
// through poller.Executor (ADR-0005): its own connection, the pinned
// identity, the account for changes.

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"mayak/internal/fleet"
	"mayak/internal/poller"
)

// List is the address-list Mayak keeps on the routers.
const List = "mayak-blocklist"

func listPath(ip netip.Addr) (string, string) {
	if ip.Is4() {
		return "/ip firewall address-list", ip.String()
	}
	if IsNet(ip) { // an offender counted under its /64 (attack review A14)
		return "/ipv6 firewall address-list", ip.String() + "/64"
	}
	return "/ipv6 firewall address-list", ip.String() + "/128" // RouterOS keeps an IPv6 address with its length
}

// BlockScript adds ip to the list with timeout, or renews the timeout of
// the entry already there — no duplicate (verified on a CHR 7.24.4; the
// entry is dynamic: a reboot of the router clears it).
func BlockScript(ip netip.Addr, timeout time.Duration) string {
	return blockLines("id", ip, timeout)
}

// blockLines: BlockScript with the RouterOS variable v.
func blockLines(v string, ip netip.Addr, timeout time.Duration) string {
	path, addr := listPath(ip)
	t := fmt.Sprintf("%dh", max(int(timeout.Hours()), 1))
	return fmt.Sprintf(`:local %s [%s find where list="%s" and address="%s"]`+"\n"+
		`:if ([:len $%s] = 0) do={%s add list=%s address=%s timeout=%s comment="Mayak: login attacks"} else={%s set $%s timeout=%s}`,
		v, path, List, addr, v, path, List, addr, t, path, v, t)
}

// entry: an address for a router's list, for so long. was: what the last
// try of it on this router ended with.
type entry struct {
	ip   netip.Addr
	left time.Duration
	was  string
}

// blocksScript puts several addresses on the list in one script, each with
// a variable of its own.
func blocksScript(list []entry) string {
	if len(list) == 1 {
		return BlockScript(list[0].ip, list[0].left)
	}
	lines := make([]string, len(list))
	for i, e := range list {
		lines[i] = blockLines(fmt.Sprintf("id%d", i+1), e.ip, e.left)
	}
	return strings.Join(lines, "\n")
}

// ReleaseScript removes ip from the list (nothing to remove is no error).
func ReleaseScript(ip netip.Addr) string {
	path, addr := listPath(ip)
	return fmt.Sprintf(`%s remove [find where list="%s" and address="%s"]`, path, List, addr)
}

// Result of one router in a block or release run.
type Result struct {
	Device int64
	Name   string
	// Error: "" = done. The first word says what follows (audit D1):
	//   deferred: nothing was sent (offline, in a run, no login) - tried again by itself
	//   skipped:  it cannot take commands - written once it can
	//   refused:  the router said no - tried again after a while
	//   lost:     the connection broke while the command ran - tried again, too
	//   held:     the run stopped before it - see Service.writeWaiting
	Error string
}

// Blocker runs the scripts on the routers that opted in.
type Blocker struct {
	Store *fleet.Store
	Exec  poller.Executor
	Live  bool
	// StopAfter: a run stops after this many routers that refused the
	// command or lost the connection while it ran (the safety stop of
	// ADR-0005); the rest are held. A router nothing could be sent to is not
	// one of them: it says nothing about the command, and two switched-off
	// routers must not keep the others from blocking (audit D1). Default 2.
	StopAfter int
	// Claim holds the router for one write (ops.Runner.Claim); false: it is in
	// a run or an action right now and takes no other write (ADR-0005 §10,
	// REVIEW R10, writes audit W1). nil: never taken.
	Claim func(device int64) (release func(), ok bool)
	// Rest: how long a router whose write failed is left alone, twice as long
	// after every further failure in a row, 30 minutes at most: it neither
	// slows down the blocks on the others nor sees a login every half a
	// minute. Default 1 minute.
	Rest time.Duration

	resting map[int64]rest // used by the one worker of the writes only
}

type rest struct {
	why   string // the error of its last write
	pause time.Duration
	until time.Time
}

const (
	// deferredInRun: a router in a run — written once the run is over, not a failure.
	deferredInRun = "deferred: in a run right now (an upgrade or commands); written when it is over"
	// deferredOffline: it did not answer its last poll - not even tried.
	deferredOffline = "deferred: offline at its last poll; written when it answers again"
	// deferredResting: its last write failed a moment ago (Blocker.Rest).
	deferredResting = "deferred: not tried now, its last write failed - "
)

// notNow: why nothing is sent to d now, or "". byHand: somebody waits for the
// answer of the router itself, so one whose last write failed is tried, too.
func (b *Blocker) notNow(d *fleet.Device, byHand bool) string {
	if why := poller.Refusal(d, b.Live); why != "" {
		return "skipped: " + why
	}
	if d.Status == "offline" {
		return deferredOffline
	}
	if r, ok := b.resting[d.ID]; ok && !byHand && time.Now().Before(r.until) {
		return deferredResting + r.why
	}
	return ""
}

// RunOn sends script to the given routers, one after another.
func (b *Blocker) RunOn(ctx context.Context, script string, list []fleet.Device) []Result {
	return b.run(ctx, list, func(int64) (string, string) { return script, "" }, false)
}

// run sends every router its script, one after another; a router that cannot
// take it now is passed over, and the safety stop ends the run (StopAfter).
// The ones whose last write failed come last, so the same two broken routers
// do not stop every run before the others had their turn. script is asked
// right before the write, with the router held: what goes to it, or why
// nothing does any more (independent audit I1, I4).
func (b *Blocker) run(ctx context.Context, list []fleet.Device, script func(device int64) (text, not string), byHand bool) []Result {
	stop := b.StopAfter
	if stop <= 0 {
		stop = 2
	}
	order := make([]*fleet.Device, 0, len(list))
	for _, failedBefore := range []bool{false, true} {
		for i := range list {
			if _, bad := b.resting[list[i].ID]; bad == failedBefore {
				order = append(order, &list[i])
			}
		}
	}
	out := make([]Result, 0, len(list))
	failed := 0
	for _, d := range order {
		r := Result{Device: d.ID, Name: d.Name}
		if failed >= stop {
			r.Error = fmt.Sprintf("held: the run stopped after %d failed routers", failed)
		} else {
			r.Error = b.one(ctx, d, script, byHand)
			if r.Error != "" && !strings.HasPrefix(r.Error, "deferred:") && !strings.HasPrefix(r.Error, "skipped:") {
				failed++
			}
		}
		out = append(out, r)
	}
	return out
}

// one writes to a router if it may be written to now. The device is read
// anew right before: the list is as old as the run, which waits up to a
// minute for every router before this one, and a router paused, disabled or
// re-addressed meanwhile must not get the write (as REVIEW R11 for runs;
// writes audit W4).
func (b *Blocker) one(ctx context.Context, d *fleet.Device, script func(device int64) (text, not string), byHand bool) string {
	if b.Claim != nil {
		release, ok := b.Claim(d.ID)
		if !ok {
			return deferredInRun
		}
		defer release()
	}
	now, err := b.Store.GetDevice(ctx, nil, d.ID)
	if err != nil {
		return "skipped: the device could not be read again: " + err.Error()
	}
	if !byHand && d.IDSBlock && !now.IDSBlock { // a release (by hand) goes there all the same
		return "skipped: switched off from blocking meanwhile"
	}
	if why := b.notNow(now, byHand); why != "" {
		return why
	}
	text, not := script(d.ID)
	if not != "" {
		return "skipped: " + not
	}
	return b.send(ctx, now, text)
}

// send runs script on d: "" or what went wrong (Result.Error).
func (b *Blocker) send(ctx context.Context, d *fleet.Device, script string) string {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	_, err := b.Exec.Exec(ctx, fleet.TargetOf(d), poller.Cred{}, script)
	if err == nil {
		delete(b.resting, d.ID)
		return ""
	}
	var refused *poller.CommandError
	var unsent *poller.NotSentError
	why := ""
	switch {
	case errors.As(err, &refused):
		why = "refused: " + refused.Line
	case errors.As(err, &unsent):
		why = "deferred: " + unsent.Reason + " (tried again by itself)"
	default: // it may have run or not
		why = "lost: " + err.Error()
	}
	if b.resting == nil {
		b.resting = map[int64]rest{}
	}
	pause := min(max(2*b.resting[d.ID].pause, cmp.Or(b.Rest, time.Minute)), 30*time.Minute)
	b.resting[d.ID] = rest{why: strings.TrimPrefix(why, "deferred: "), pause: pause, until: time.Now().Add(pause)}
	return why
}

// ReleasesScript removes every one of ips from the list, as one script.
func ReleasesScript(ips []netip.Addr) string {
	lines := make([]string, len(ips))
	for i, ip := range ips {
		lines[i] = ReleaseScript(ip)
	}
	return strings.Join(lines, "\n")
}
