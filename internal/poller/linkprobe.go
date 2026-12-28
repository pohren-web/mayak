package poller

// The uplink probe (SPEC M16.3): every 5 minutes, for each running uplink
// of an online router managed over SSH or REST, the router pings the
// configured targets out of that interface. The first target that answers
// tells how well the link carries (loss, delay, jitter); no answer from any
// is "silent" — the link runs, the provider does not carry. A router that
// could not ping (the account lacks the "test" policy, an error) is
// "unknown", which is no event. Off while no target is set.

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"time"

	"mayak/internal/fleet"
	"mayak/internal/routeros"
)

// LinkProber is implemented by providers that can have a router ping: count
// requests to target out of iface, every apart (a reply later than that is
// lost).
type LinkProber interface {
	PingOut(ctx context.Context, t fleet.Target, iface string, target netip.Addr, count int, every time.Duration) (routeros.PingResult, error)
}

type linkRecorder interface {
	RecordLinkProbe(ctx context.Context, deviceID int64, iface string, p fleet.LinkProbe, at time.Time) error
}

const (
	// linkEvery: how often a router's uplinks are probed; at once when the
	// targets change.
	linkEvery = 5 * time.Minute

	// one look at how well a link carries: 5 s, about 1.4 KB
	linkPings     = 10
	linkPingEvery = 500 * time.Millisecond

	// is anybody there: with a second for each reply (a satellite takes over
	// half of one)
	slowPings     = 3
	slowPingEvery = time.Second
)

// linkBudget: all uplinks of one router together. Its next poll waits for
// them, and it is "stale" after 90 s. An uplink there was no time for stays
// as it was and is the first one the next time. A variable for the tests.
var linkBudget = time.Minute

type linkDue struct {
	at      time.Time
	targets string
}

// LinkChange: an uplink that stopped or started answering.
type LinkChange struct{ Interface, Comment, State, Target string } // State: silent | answers

// linkChanges compares two probes of the same uplinks; a first probe or an
// unknown one is no change.
func linkChanges(before, now map[string]fleet.LinkProbe, comments map[string]string) []LinkChange {
	var out []LinkChange
	for name, p := range now {
		prev, ok := before[name]
		if !ok || p.State == "unknown" || prev.State == "unknown" || prev.State == p.State {
			continue
		}
		c := LinkChange{Interface: name, Comment: comments[name], State: p.State}
		if p.Target != nil {
			c.Target = *p.Target
		}
		out = append(out, c)
	}
	return out
}

// askTargets probes one link. ping: a PingOut of the link; wasSilent: nobody
// answered the last time, so it is asked first whether anybody is there.
//
// Two requests lost of ten may be the target's doing (many answer pings only
// so often): the next target is asked as well, and the link is found fault
// with only when that one loses some, too.
func askTargets(targets []netip.Addr, wasSilent bool, ping func(a netip.Addr, count int, every time.Duration) (routeros.PingResult, error)) fleet.LinkProbe {
	look := func(a netip.Addr) (routeros.PingResult, error) {
		var slow routeros.PingResult
		var err error
		if wasSilent {
			if slow, err = ping(a, slowPings, slowPingEvery); err != nil || slow.Received == 0 {
				return slow, err
			}
		}
		if r, err := ping(a, linkPings, linkPingEvery); err != nil || r.Received > 0 {
			return r, err
		}
		if wasSilent {
			return slow, nil
		}
		return ping(a, slowPings, slowPingEvery)
	}
	var doubt, silent *fleet.LinkProbe
	for _, a := range targets {
		r, err := look(a)
		if err != nil {
			if doubt != nil {
				return *doubt // measured, only not asked again
			}
			msg := err.Error()
			return fleet.LinkProbe{State: "unknown", Error: &msg}
		}
		p := linkProbe(a, r)
		switch {
		case r.Received == 0:
			silent = &p
		case doubt != nil && r.Lost() > 0:
			return *doubt
		case r.Lost() > 1 && doubt == nil:
			doubt = &p
		default:
			return p
		}
	}
	switch {
	case doubt != nil:
		return *doubt
	case silent != nil:
		return *silent
	}
	return fleet.LinkProbe{State: "unknown"}
}

func linkProbe(target netip.Addr, r routeros.PingResult) fleet.LinkProbe {
	a := target.String()
	p := fleet.LinkProbe{State: "silent", Target: &a, Sent: &r.Sent, Received: &r.Received}
	if r.Received == 0 {
		return p
	}
	p.State = "answers"
	in := func(d time.Duration) *float64 {
		v := float64(d.Microseconds()) / 1000
		return &v
	}
	if r.Avg > 0 {
		p.RTT, p.RTTMin, p.RTTMax = in(r.Avg), in(r.Min), in(r.Max)
	}
	if j, pairs := r.Jitter(); pairs > 0 {
		p.Jitter, p.Pairs = in(j), pairs
	}
	return p
}

// linksDue: are the uplinks of an online router to be probed now.
func (p *Poller) linksDue(t fleet.Target, snap fleet.Snapshot) ([]netip.Addr, bool) {
	if p.LinkTargets == nil || snap.Status != "online" || snap.Interfaces == nil || t.Method == "snmp" {
		return nil, false
	}
	targets, now := p.LinkTargets(), time.Now()
	if len(targets) == 0 {
		return nil, false
	}
	key := fmt.Sprint(targets) // other targets (Settings): probed at once
	if v, ok := p.linkAt.Load(t.ID); ok && v.(linkDue).targets == key && now.Sub(v.(linkDue).at) < linkEvery {
		return nil, false
	}
	p.linkAt.Store(t.ID, linkDue{at: now, targets: key})
	return targets, true
}

// probeLinks runs after a poll and before the next one of the same router
// (they use one connection), but in none of the slots the polls of the fleet
// share: it only waits for replies.
func (p *Poller) probeLinks(ctx context.Context, t fleet.Target, snap fleet.Snapshot) {
	prober, ok1 := p.Provider.(LinkProber)
	rec, ok2 := p.Store.(linkRecorder)
	if !ok1 || !ok2 {
		return
	}
	targets, due := p.linksDue(t, snap)
	if !due {
		return
	}
	before := map[string]fleet.LinkProbe{}
	if v, ok := p.links.Load(t.ID); ok {
		before = v.(map[string]fleet.LinkProbe)
	}
	bctx, cancel := context.WithTimeout(ctx, linkBudget)
	defer cancel()
	states := map[string]fleet.LinkProbe{} // to compare the next probes with
	probes := map[string]fleet.LinkProbe{} // of now
	comments := map[string]string{}
	var late []string
	list := slices.Clone(snap.Interfaces)
	if v, ok := p.linkLate.Load(t.ID); ok {
		slices.SortStableFunc(list, func(a, b fleet.IfaceSnap) int {
			first := func(i fleet.IfaceSnap) int { return btoi(!slices.Contains(v.([]string), i.Name)) }
			return first(a) - first(b)
		})
	}
	for _, i := range list {
		if !i.Uplink || !i.Running || i.Disabled {
			// a link that is down is told as down (SPEC M17.2); that nothing
			// answered through it before is kept, or its return is never told
			if b, ok := before[i.Name]; ok && i.Uplink && !i.Disabled {
				states[i.Name], comments[i.Name] = b, i.Comment
			}
			continue
		}
		r := askTargets(targets, before[i.Name].State == "silent", func(a netip.Addr, count int, every time.Duration) (routeros.PingResult, error) {
			pctx, cancel := context.WithTimeout(bctx, time.Duration(count)*every+15*time.Second)
			defer cancel()
			return prober.PingOut(pctx, t, i.Name, a, count, every)
		})
		if ctx.Err() != nil {
			return
		}
		if bctx.Err() != nil && r.State == "unknown" { // no time: that says nothing of the link
			late = append(late, i.Name)
			if b, ok := before[i.Name]; ok {
				states[i.Name] = b
			}
			probes[i.Name] = fleet.LinkProbe{State: "unknown", Comment: i.Comment}
			continue
		}
		r.Comment = i.Comment
		if err := rec.RecordLinkProbe(ctx, t.ID, i.Name, r, time.Now()); err != nil {
			slog.Warn("storing an uplink probe", "device", t.ID, "interface", i.Name, "err", err)
		}
		states[i.Name], probes[i.Name] = r, r
		comments[i.Name] = i.Comment
	}
	if p.Pub != nil {
		for _, c := range linkChanges(before, states, comments) {
			p.Pub.Publish(Event{SiteID: t.SiteID, Payload: map[string]any{
				"type": "uplink", "deviceId": t.ID, "state": c.State, "interface": c.Interface, "comment": c.Comment, "target": c.Target,
			}})
		}
	}
	p.links.Store(t.ID, states)
	p.linkLate.Store(t.ID, late)
	if p.WatchLinks != nil {
		p.WatchLinks(ctx, t, probes)
	}
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}
