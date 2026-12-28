// Package poller runs the monitoring loop: a schedule per device, bounded
// concurrency, one probe in flight per device, results stored in one
// transaction and published live.
package poller

import (
	"cmp"
	"context"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"mayak/internal/fleet"
	"mayak/internal/guard"
	"mayak/internal/routeros"
)

// Provider probes one device.
type Provider interface {
	Probe(ctx context.Context, t fleet.Target) fleet.Snapshot
}

// Exporter takes the configuration export of a device (backups, SPEC M7).
type Exporter interface {
	Export(ctx context.Context, t fleet.Target) (string, error)
}

// Forgetter is implemented by providers that keep per-device sessions.
type Forgetter interface{ Forget(deviceID int64) }

// Event goes to live subscribers; SiteID decides who may receive it.
type Event struct {
	SiteID  *int64
	Payload map[string]any
	// Unrecognised: syslog from a sender that is no known device — only for
	// those who see every site and device (it may come from any of them)
	Unrecognised bool
	// UserID: only for this user (the output of their command runs)
	UserID int64
	// Everyone: a nudge that carries nothing but its type, for every
	// signed-in user ("tasks": look at GET /api/tasks again, SPEC M6.10)
	Everyone bool
	// Latest: the newest state of this device. A page gets the last one of
	// each device, together, once a second (PERF-3); 0: sent at once
	Latest int64
}

// Nudge tells every signed-in user that the active tasks changed.
func Nudge(p Publisher) {
	if p != nil {
		p.Publish(Event{Everyone: true, Payload: map[string]any{"type": "tasks"}})
	}
}

type Publisher interface{ Publish(Event) }

// Fanout publishes to each of its publishers (the WebSocket hub, the webhooks).
type Fanout []Publisher

func (f Fanout) Publish(ev Event) {
	for _, p := range f {
		if p != nil {
			p.Publish(ev)
		}
	}
}

// Store is what the poller needs from the data layer (*fleet.Store).
type Store interface {
	PollTargets(ctx context.Context) ([]fleet.Target, error)
	RecordPoll(ctx context.Context, t fleet.Target, snap fleet.Snapshot) (bool, error)
	RecordSecond(ctx context.Context, t fleet.Target, c fleet.SecondCheck) (bool, error)
	MarkStale(ctx context.Context, defaultInterval time.Duration) ([]fleet.Transition, error)
	PruneMetrics(ctx context.Context, days int) error
	RollupMetrics(ctx context.Context) error
}

var docNets = []netip.Prefix{
	netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("2001:db8::/32"),
}

// IsDemo: a device that must never be contacted outside the mock provider —
// tagged "demo" (any case) or addressed in a documentation range (RFC 5737 /
// RFC 3849). REVIEW SEC-16.
func IsDemo(t fleet.Target) bool {
	for _, tag := range t.Tags {
		if strings.EqualFold(strings.TrimSpace(tag), "demo") {
			return true
		}
	}
	for _, h := range []string{t.Host, t.First, t.Second} { // either address (SPEC M17.8)
		if addr, err := netip.ParseAddr(strings.Trim(h, "[]")); err == nil {
			for _, n := range docNets {
				if n.Contains(addr) {
					return true
				}
			}
		}
	}
	return false
}

type Poller struct {
	Store         Store
	Provider      Provider
	Pub           Publisher
	Interval      time.Duration // global interval; a device may set its own
	Concurrency   int
	Live          bool
	RetentionDays int
	ProbeTimeout  time.Duration
	StaleCheck    time.Duration // how often 'stale' is looked for, default 15 s

	// Watch, when set, hears every recorded poll (metric thresholds, SPEC M3.7).
	Watch func(ctx context.Context, t fleet.Target, snap fleet.Snapshot)

	// Accounts, when set, hears of accounts that are new on a router or got
	// full rights since the last read (queue 165). Not published: who sees
	// the site is not who may see the accounts.
	Accounts func(ctx context.Context, deviceID int64, items []fleet.Notable)

	// WatchLinks, when set, hears every round of a router's uplink probes, by
	// interface; an uplink that does not run is not in it (SPEC M16.3).
	WatchLinks func(ctx context.Context, t fleet.Target, probes map[string]fleet.LinkProbe)

	// UplinkWords, when set, gives the words of an uplink's comment
	// (setting uplinks.words, SPEC M17.2); else fleet.DefaultUplinkWords.
	UplinkWords func() string

	// LinkTargets, when set, gives the addresses a router pings out of each
	// uplink (setting uplinks.probe_targets, SPEC M16.3); none = no probe.
	LinkTargets func() []netip.Addr

	// Tuning, when set, is read before every scheduling round, so interval,
	// concurrency and retention changed on the Settings page apply at once.
	Tuning func() (interval time.Duration, concurrency, retentionDays int)

	sem      *limiter
	inflight sync.Map // device id -> struct{}
	uptimes  sync.Map // device id -> the uptime of its last online poll (an offline poll clears the stored one)
	bgp      sync.Map // device id -> its BGP sessions as last read ([]fleet.BGPSnap)
	uplinks  sync.Map // device id -> its uplinks as last read (map[string]uplinkState)
	links    sync.Map // device id -> its uplinks' last probes (map[string]fleet.LinkProbe), SPEC M16.3
	linkAt   sync.Map // device id -> when its uplinks were last probed, and with which targets (linkDue)
	linkLate sync.Map // device id -> the uplinks there was no time for then ([]string): the first ones next time
	tunnels  sync.Map // device id -> its tunnels as last read: id -> up (map[string]bool), queue 66
	recalled sync.Map // device id -> the four above were filled from the store once (struct{}), queue 95
	matcher  matcherCache
	seconds  secondState         // SPEC M17.8
	next     map[int64]time.Time // device id -> next poll; used by the loop goroutine only
	rolling  atomic.Bool         // a metric rollup is running
	wg       sync.WaitGroup
}

// jitter: each next poll is due after 90-110 % of the device's interval, so
// devices added together drift apart instead of being polled in bursts.
const jitter = 0.1

// Run polls until ctx is cancelled, then waits for probes in flight.
func (p *Poller) Run(ctx context.Context) {
	if p.ProbeTimeout == 0 {
		p.ProbeTimeout = 30 * time.Second
	}
	if p.StaleCheck == 0 {
		p.StaleCheck = 15 * time.Second
	}
	p.tune()
	p.sem = newLimiter(p.Concurrency)
	p.next = map[int64]time.Time{}
	slog.Info("poller starting", "live", p.Live, "interval", p.Interval, "concurrency", p.Concurrency)
	// each step by itself: an error in one ends neither the loop nor the
	// server (audit D6)
	do := func(what string, f func()) { guard.Do("poller: "+what, f) }
	do("pruning", func() { p.prune(ctx) })
	p.rollup(ctx)
	step := func() time.Duration { return min(time.Second, max(10*time.Millisecond, p.Interval/4)) }
	curStep := step()
	tick := time.NewTicker(curStep)
	stale := time.NewTicker(p.StaleCheck)
	rollup := time.NewTicker(5 * time.Minute)
	prune := time.NewTicker(6 * time.Hour)
	defer tick.Stop()
	defer stale.Stop()
	defer rollup.Stop()
	defer prune.Stop()
	do("schedule", func() { p.schedule(ctx, true) })
	for {
		select {
		case <-ctx.Done():
			p.wg.Wait()
			return
		case <-tick.C:
			do("settings", p.tune)
			if s := step(); s != curStep {
				curStep = s
				tick.Reset(s)
			}
			do("schedule", func() { p.schedule(ctx, false) })
		case <-stale.C:
			do("stale devices", func() { p.markStale(ctx) })
		case <-rollup.C:
			p.rollup(ctx)
		case <-prune.C:
			do("pruning", func() { p.prune(ctx) })
		}
	}
}

// tune reads the current settings (Settings page).
func (p *Poller) tune() {
	if p.Tuning == nil {
		return
	}
	iv, c, days := p.Tuning()
	if iv > 0 {
		p.Interval = iv
	}
	if c > 0 && c != p.Concurrency {
		p.Concurrency = c
		if p.sem != nil {
			p.sem.setLimit(c)
			slog.Info("poll concurrency changed", "concurrency", c)
		}
	}
	if days > 0 {
		p.RetentionDays = days
	}
}

func (p *Poller) prune(ctx context.Context) {
	if err := p.Store.PruneMetrics(ctx, p.RetentionDays); err != nil {
		slog.Warn("metric pruning failed", "err", err)
	}
}

// rollup: hour and day history from the 5-minute rows (ADR-0003), off the
// scheduling loop (a first run on a migrated database may take a while) and
// never two at once.
func (p *Poller) rollup(ctx context.Context) {
	if !p.rolling.CompareAndSwap(false, true) {
		return
	}
	p.wg.Add(1)
	guard.Go("metric rollup", func() {
		defer p.wg.Done()
		defer p.rolling.Store(false)
		started := time.Now()
		if err := p.Store.RollupMetrics(ctx); err != nil && ctx.Err() == nil {
			slog.Warn("metric rollup failed", "err", err)
		}
		if d := time.Since(started); d > 10*time.Second {
			slog.Info("metric rollup", "took", d)
		}
	})
}

func (p *Poller) interval(t fleet.Target) time.Duration {
	if t.PollInterval > 0 {
		return t.PollInterval
	}
	return p.Interval
}

// schedule starts a probe for every enabled device that is due and has none
// in flight (REVIEW BUG-3). Each device keeps its own schedule: its interval
// (poll_interval_ms, else the global one) with jitter; the first polls after
// a start are spread over one interval, a device added later is polled at
// once. So the fleet is never polled in one burst, and a slow device delays
// only itself.
func (p *Poller) schedule(ctx context.Context, starting bool) {
	targets, err := p.Store.PollTargets(ctx)
	if err != nil {
		slog.Warn("poll targets", "err", err)
		return
	}
	now := time.Now()
	seen := make(map[int64]bool, len(targets))
	for _, t := range targets {
		if p.Live && IsDemo(t) {
			continue // never contacted in live mode (SEC-16)
		}
		seen[t.ID] = true
		iv := p.interval(t)
		due, known := p.next[t.ID]
		if !known {
			due = now
			if starting {
				due = now.Add(time.Duration(rand.Float64() * float64(iv)))
			}
			p.next[t.ID] = due
		} else if due.Sub(now) > time.Duration(float64(iv)*(1+jitter)) {
			// the interval was shortened (Settings page or the device's own):
			// do not wait out the old one
			due = now.Add(time.Duration(rand.Float64() * float64(iv)))
			p.next[t.ID] = due
		}
		if now.Before(due) {
			continue
		}
		if _, busy := p.inflight.LoadOrStore(t.ID, struct{}{}); busy {
			continue
		}
		p.next[t.ID] = now.Add(time.Duration(float64(iv) * (1 - jitter + 2*jitter*rand.Float64())))
		p.wg.Add(1)
		guard.Go("poll", func() {
			defer p.wg.Done()
			defer p.inflight.Delete(t.ID)
			if !p.sem.acquire(ctx) {
				return
			}
			var after func()
			func() {
				defer p.sem.release()
				after = p.pollOne(ctx, t)
			}()
			if after != nil {
				after()
			}
		})
	}
	for id := range p.next {
		if !seen[id] {
			delete(p.next, id) // deleted or disabled
			p.uptimes.Delete(id)
			p.bgp.Delete(id)
			p.uplinks.Delete(id)
			p.tunnels.Delete(id)
			p.links.Delete(id)
			p.linkAt.Delete(id)
			p.linkLate.Delete(id)
			p.recalled.Delete(id)
		}
	}
}

// probe asks the device at t.Host and checks its identity.
func (p *Poller) probe(ctx context.Context, t fleet.Target) fleet.Snapshot {
	pctx, cancel := context.WithTimeout(ctx, p.ProbeTimeout)
	defer cancel()
	started := time.Now()
	snap := fleet.CheckIdentity(t, p.Provider.Probe(pctx, t))
	snap.Started = started
	slog.Debug("probe", "device", t.ID, "host", t.Host, "method", t.Method, "status", snap.Status, "error", snap.Error, "took", time.Since(started))
	return snap
}

// errInternal: what a device shows whose answer Mayak itself failed on.
const errInternal = "Mayak failed while reading this router: an error of the program, the server log has the details"

// pollOne reads one device and stores the result. An error of the program
// while reading it is this device's result - it is not "offline", and the
// other devices are polled on (audit D6).
//
// after, when not nil, is what the poll leaves to do outside its slot.
func (p *Poller) pollOne(ctx context.Context, t fleet.Target) (after func()) {
	task, started := fmt.Sprintf("poll of device %d", t.ID), time.Now()
	var snap fleet.Snapshot
	if guard.Do(task, func() { snap, t = p.read(ctx, t) }) != nil {
		snap = fleet.Snapshot{Status: "not-accessible", Error: errInternal, Started: started}
	}
	if ctx.Err() != nil {
		return nil
	}
	recorded := false
	guard.Do(task, func() { recorded = p.record(ctx, t, snap) })
	if !recorded {
		return nil
	}
	return func() { // SPEC M16.3
		guard.Do(fmt.Sprintf("uplink probes of device %d", t.ID), func() { p.probeLinks(ctx, t, snap) })
	}
}

// read probes the device, at its second address too when it has one.
func (p *Poller) read(ctx context.Context, t fleet.Target) (fleet.Snapshot, fleet.Target) {
	snap := p.probe(ctx, t)
	if ctx.Err() != nil {
		return snap, t
	}
	snap, t = p.second(ctx, t, snap) // SPEC M17.8
	p.fillUnread(ctx, t, &snap)
	if snap.Status == "online" && snap.Interfaces != nil { // SPEC M17.2
		words := fleet.DefaultUplinkWords
		if p.UplinkWords != nil {
			words = p.UplinkWords()
		}
		fleet.MarkUplinks(snap.Interfaces, t.Uplinks, p.matcher.get(words))
	}
	return snap, t
}

// accountStore: the accounts as last stored (*fleet.Store).
type accountStore interface {
	AccountsOf(ctx context.Context, id int64) ([]fleet.AccountSnap, error)
}

// interfaceStore: the ports as last stored (*fleet.Store).
type interfaceStore interface {
	KnownInterfaces(ctx context.Context, deviceID int64) (map[string]fleet.IfaceSnap, error)
}

// fillUnread completes the ports an answer broke off at with what is stored
// (audit D3): a lost packet is no port that went down. A port never seen
// before is left out until its state is read.
func (p *Poller) fillUnread(ctx context.Context, t fleet.Target, snap *fleet.Snapshot) {
	if !slices.ContainsFunc(snap.Interfaces, func(i fleet.IfaceSnap) bool { return i.StateUnread || i.RestUnread }) {
		return
	}
	var known map[string]fleet.IfaceSnap
	if st, ok := p.Store.(interfaceStore); ok {
		var err error
		if known, err = st.KnownInterfaces(ctx, t.ID); err != nil {
			slog.Warn("the stored interfaces were not read", "device", t.ID, "err", err)
			snap.Interfaces = nil // keep them
			return
		}
	}
	snap.Interfaces = slices.DeleteFunc(snap.Interfaces, func(i fleet.IfaceSnap) bool { _, ok := known[i.Name]; return i.StateUnread && !ok })
	for n := range snap.Interfaces {
		i := &snap.Interfaces[n]
		k := known[i.Name]
		if i.StateUnread {
			i.Running, i.Disabled = k.Running, k.Disabled
		}
		if i.StateUnread || i.RestUnread {
			i.Type, i.MAC = cmp.Or(i.Type, k.Type), cmp.Or(i.MAC, k.MAC)
			if i.Speed = cmp.Or(i.Speed, k.Speed); !i.Running {
				i.Speed = "" // a port that is down has none
			}
		}
		i.StateUnread, i.RestUnread = false, false
	}
}

// lastReadStore: what the last poll before this start stored (*fleet.Store).
type lastReadStore interface {
	LastRead(ctx context.Context, deviceID int64) (fleet.LastRead, error)
}

// recall fills what the polls are compared with from the store, before the
// first poll of a device is stored: an uplink, a BGP session or a tunnel that
// went down or came up while Mayak was stopped is told by that poll (queue
// 95). A part never read stays unknown, and its first read tells nothing.
func (p *Poller) recall(ctx context.Context, t fleet.Target) {
	st, ok := p.Store.(lastReadStore)
	if !ok {
		return
	}
	if _, done := p.recalled.Load(t.ID); done {
		return
	}
	last, err := st.LastRead(ctx, t.ID)
	if err != nil {
		slog.Warn("what the last poll stored was not read", "device", t.ID, "err", err)
		return
	}
	p.recalled.Store(t.ID, struct{}{})
	if last.Uplinks != nil {
		p.uplinks.LoadOrStore(t.ID, uplinkStates(last.Uplinks))
	}
	if last.BGP != nil {
		p.bgp.LoadOrStore(t.ID, last.BGP)
	}
	if last.Tunnels != nil {
		p.tunnels.LoadOrStore(t.ID, last.Tunnels)
	}
	if last.Links != nil {
		p.links.LoadOrStore(t.ID, last.Links)
	}
}

// record stores a poll's result and tells what changed; false: not stored.
func (p *Poller) record(ctx context.Context, t fleet.Target, snap fleet.Snapshot) bool {
	var ports map[string]fleet.IfaceSnap // as stored before this poll (queue 90)
	if st, ok := p.Store.(interfaceStore); ok && len(t.Ports) > 0 && snap.Status == "online" && snap.Interfaces != nil {
		var err error
		if ports, err = st.KnownInterfaces(ctx, t.ID); err != nil {
			slog.Warn("the stored interfaces were not read", "device", t.ID, "err", err)
		}
	}
	p.recall(ctx, t)
	var fresh []fleet.Notable
	if st, ok := p.Store.(accountStore); ok && p.Accounts != nil && snap.Status == "online" && len(snap.Accounts) > 0 {
		before, err := st.AccountsOf(ctx, t.ID)
		if err != nil {
			slog.Warn("the stored accounts were not read", "device", t.ID, "err", err)
		}
		fresh = fleet.NewAccounts(before, snap.Accounts, t.Username)
	}
	recorded, err := p.Store.RecordPoll(ctx, t, snap)
	if err != nil {
		slog.Warn("storing poll result", "device", t.ID, "err", err)
		return false
	}
	if !recorded {
		return false // disabled or deleted while the probe ran
	}
	if p.Watch != nil {
		p.Watch(ctx, t, snap)
	}
	if len(fresh) > 0 {
		p.Accounts(ctx, t.ID, fresh)
	}
	if p.Pub != nil {
		p.tell(t, snap, ports)
	}
	return true
}

// tell publishes a stored poll and what is different from the one before;
// ports: the interfaces as stored before it.
func (p *Poller) tell(t fleet.Target, snap fleet.Snapshot, ports map[string]fleet.IfaceSnap) {
	p.Pub.Publish(Event{SiteID: t.SiteID, Latest: t.ID, Payload: map[string]any{
		"type": "device-status", "deviceId": t.ID, "status": snap.Status,
		"cpu": snap.CPU, "memory": snap.Memory, "temperature": snap.Temperature, "voltage": snap.Voltage,
		"uptime": snap.Uptime, "ts": time.Now().UnixMilli(),
	}})
	if t.Status != snap.Status && t.Status != "unknown" {
		p.Pub.Publish(Event{SiteID: t.SiteID, Payload: map[string]any{
			"type": "device-transition", "deviceId": t.ID, "from": t.Status, "to": snap.Status,
		}})
	}
	if snap.Status != "online" {
		return
	}
	before := t.Uptime // stored: after a restart of the server
	if v, ok := p.uptimes.Load(t.ID); ok {
		before = v.(string)
	}
	if snap.Uptime != nil {
		p.uptimes.Store(t.ID, *snap.Uptime)
	}
	if restarted(before, snap.Uptime) {
		p.Pub.Publish(Event{SiteID: t.SiteID, Payload: map[string]any{
			"type": "device-rebooted", "deviceId": t.ID, "uptime": *snap.Uptime, "before": before,
		}})
	}
	if snap.DevFlagged != nil && *snap.DevFlagged && !t.Flagged {
		p.Pub.Publish(Event{SiteID: t.SiteID, Payload: map[string]any{"type": "device-flagged", "deviceId": t.ID}})
	}
	if snap.BGP != nil { // compared with the last read, before this start too (recall)
		if v, ok := p.bgp.Load(t.ID); ok {
			for _, c := range bgpChanges(v.([]fleet.BGPSnap), snap.BGP) {
				p.Pub.Publish(Event{SiteID: t.SiteID, Payload: map[string]any{
					"type": "bgp-session", "deviceId": t.ID, "state": c.State, "session": c.Session.Name,
					"remoteAddress": c.Session.RemoteAddress, "remoteAs": c.Session.RemoteAS, "uptime": c.Session.Uptime,
				}})
			}
		}
		p.bgp.Store(t.ID, snap.BGP)
	}
	asUplink := map[string]bool{} // interfaces told as an uplink that is down or up
	if snap.Interfaces != nil {   // compared with the last read, before this start too (SPEC M17.2)
		var before map[string]uplinkState
		if v, ok := p.uplinks.Load(t.ID); ok {
			before = v.(map[string]uplinkState)
			for _, c := range uplinkChanges(before, snap.Interfaces) {
				payload := map[string]any{
					"type": "uplink", "deviceId": t.ID, "state": c.State, "interface": c.Interface, "comment": c.Comment,
					"addresses": c.Addresses, "before": c.Before,
				}
				if c.State == "speed" {
					payload["from"], payload["to"], payload["slower"] = c.From, c.To, c.Slower
				}
				if c.State == "down" || c.State == "up" {
					asUplink[c.Interface] = true
				}
				p.Pub.Publish(Event{SiteID: t.SiteID, Payload: payload})
			}
		}
		p.uplinks.Store(t.ID, nextUplinkStates(before, snap.Interfaces))
	}
	for _, c := range portChanges(t.Ports, ports, snap.Interfaces) { // queue 90
		state := "down"
		if c.Up {
			state = "up"
		}
		p.Pub.Publish(Event{SiteID: t.SiteID, Payload: map[string]any{"type": "port", "deviceId": t.ID, "state": state,
			"interface": c.Interface, "comment": c.Comment, "gone": c.Gone, "disabled": c.Disabled, "uplink": c.Uplink, "asUplink": asUplink[c.Interface]}})
	}
	if snap.Tunnels != nil { // compared with the last read, before this start too (queue 66)
		if v, ok := p.tunnels.Load(t.ID); ok {
			for _, x := range tunnelChanges(v.(map[string]bool), t.Tunnels, snap.Tunnels) {
				state := "down"
				if x.Up {
					state = "up"
				}
				p.Pub.Publish(Event{SiteID: t.SiteID, Payload: map[string]any{"type": "tunnel", "deviceId": t.ID, "state": state,
					"tunnelId": x.ID, "tunnel": x.Name, "kind": x.Kind, "detail": x.Detail}})
			}
		}
		next := map[string]bool{}
		for _, x := range snap.Tunnels {
			next[x.ID] = x.Up
		}
		p.tunnels.Store(t.ID, next)
	}
	if snap.RouterOS != nil && *snap.RouterOS != "" && t.RouterOS != "" && *snap.RouterOS != t.RouterOS {
		p.Pub.Publish(Event{SiteID: t.SiteID, Payload: map[string]any{
			"type": "device-upgraded", "deviceId": t.ID, "from": t.RouterOS, "to": *snap.RouterOS,
		}})
	}
}

// restarted: the uptime is lower than the last one stored (SPEC M10). Spaces
// are dropped ("12d 5h 30m", the simulator's); what does not parse is no restart.
func restarted(before string, now *string) bool {
	if before == "" || now == nil {
		return false
	}
	b, err1 := routeros.ParseDuration(strings.ReplaceAll(before, " ", ""))
	n, err2 := routeros.ParseDuration(strings.ReplaceAll(*now, " ", ""))
	return err1 == nil && err2 == nil && n < b
}

// markStale: devices without a recorded poll for 2.5 intervals (>= 90 s)
// become 'stale' (REVIEW BUG-4) and subscribers are told.
func (p *Poller) markStale(ctx context.Context) {
	changed, err := p.Store.MarkStale(ctx, p.Interval)
	if err != nil {
		slog.Warn("marking stale devices", "err", err)
		return
	}
	for _, c := range changed {
		slog.Info("device stale: no recorded poll for 2.5 intervals", "device", c.ID, "was", c.From)
		if p.Pub != nil {
			p.Pub.Publish(Event{SiteID: c.SiteID, Payload: map[string]any{
				"type": "device-transition", "deviceId": c.ID, "from": c.From, "to": "stale",
			}})
		}
	}
}
