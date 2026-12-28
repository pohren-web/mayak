package ids

import (
	"cmp"
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"time"

	"mayak/internal/fleet"
	"mayak/internal/guard"
)

// job: one write run — a block of a new offender, or a release.
type job struct {
	release bool
	ip      netip.Addr
	timeout time.Duration
	// what a block is confirmed with (inTheirLogs): the routers whose trusted
	// messages reached the threshold, when that was, and since when the
	// failures count
	devices     []int64
	asked, from time.Time
	done        chan []Result // a release by hand waits for its results
	// clear: take what these routers should no longer hold off them
	// (switched off from blocking: everything; resumed or swept: what is
	// pending), REVIEW R4
	clear   []int64
	pending bool
	// fresh: auto mode came back after the safety stop - the count of new
	// blocks an hour starts anew
	fresh bool
	// joined: these routers were chosen to block just now (V9)
	joined []int64
}

// resumeKey: where the time auto mode comes back is kept over restarts (a
// row of the stored settings no page shows): "<resume ms>,<paused ms>".
const resumeKey = "ids.resume_at"

// queue: the worker's queue, made once.
func (s *Service) queue() chan job {
	s.jobsOnce.Do(func() { s.jobs = make(chan job, 256) })
	return s.jobs
}

// enqueue hands a run to the worker (Run); never blocks the syslog
// receiver: a full queue drops the block and says so.
func (s *Service) enqueue(j job) bool {
	select {
	case s.queue() <- j:
		return true
	default:
		slog.Warn("ids: write queue full, address not blocked", "ip", j.ip)
		return false
	}
}

// work runs the writes one after another, so two runs never overlap on a
// router; it keeps the safety stop of new blocks per hour. Now and then it
// writes what did not go through before (audit D1).
func (s *Service) work(ctx context.Context) {
	recent := s.recentBlocks(ctx)
	every := s.RetryEvery
	if every <= 0 {
		every = 30 * time.Second
	}
	retry := time.NewTicker(every)
	defer retry.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-retry.C:
			guard.Do("login watch: waiting blocks", func() { s.writeWaiting(ctx) })
		case j := <-s.jobs:
			guard.Do("login watch: a write", func() { recent = s.job(ctx, j, recent) })
		}
	}
}

// recentBlocks: when the new blocks of the last hour were written, from the
// store: a restart does not start the safety stop's count anew (V10).
func (s *Service) recentBlocks(ctx context.Context) []time.Time {
	list, err := s.Store.NewBlocksSince(ctx, time.Now().Add(-time.Hour).UnixMilli())
	if err != nil {
		slog.Warn("ids: the blocks of the last hour", "err", err)
	}
	var out []time.Time
	for _, ms := range list {
		out = append(out, time.UnixMilli(ms))
	}
	return out
}

// job does one of the queue; recent: see block.
func (s *Service) job(ctx context.Context, j job, recent []time.Time) []time.Time {
	switch {
	case j.fresh:
		return nil
	case j.clear != nil:
		s.clearRun(ctx, j)
	case j.joined != nil:
		s.join(ctx, j.joined)
	case j.release:
		s.release(ctx, j)
	default:
		return s.block(ctx, j, recent)
	}
	return recent
}

// block writes one new block unless the mode, the safety stop or the
// whitelist say otherwise by now; recent: when the new blocks of the last
// hour were written.
func (s *Service) block(ctx context.Context, j job, recent []time.Time) []time.Time {
	defer s.unqueue(j.ip)
	s.resumeMu.Lock()
	said := s.said
	s.resumeMu.Unlock()
	cfg := s.Config()
	if cfg.Mode != "auto" {
		return recent // switched back to audit meanwhile: stays listed only
	}
	list, err := s.unsent(ctx, j.ip)
	if err != nil {
		slog.Warn("ids: write run", "ip", j.ip, "err", err)
		s.askAgain(j.ip)
		return recent
	}
	if list == nil {
		return recent
	}
	// asked before the logs are read - and again right before writing: Mayak's
	// address unknown everywhere stops auto mode, it is no single router's lack
	if why := s.AutoReady(ctx); why != "" {
		s.pause(ctx, why, 0, "", time.Time{}, time.Time{}, said)
		return recent
	}
	// the routers themselves are asked first (queue 80): forged messages must
	// not even count towards the safety stop
	if why := s.inTheirLogs(ctx, j); why != "" {
		if ctx.Err() == nil {
			s.notConfirmed(ctx, j, "not blocked: "+why)
		}
		return recent
	}
	s.inLogs(ctx, j)
	if s.Config().Mode != "auto" { // reading took a while
		return recent
	}
	now := time.Now()
	for len(recent) > 0 && now.Sub(recent[0]) >= time.Hour {
		recent = recent[1:]
	}
	if limit, _ := s.Limit(); len(recent) >= limit {
		back := ""
		reason := fmt.Sprintf("more than %d new blocks within an hour: the watch went back to audit mode", limit)
		var at time.Time
		if cfg.ResumeAfter > 0 {
			// not for good (attack review A14): whoever trips the stop on purpose
			// would go on unblocked until a person looks
			at = now.Add(cfg.ResumeAfter)
			back = at.Format("15:04 MST")
			reason += fmt.Sprintf("; auto mode comes back by itself at %s (in %s) and blocks what was confirmed meanwhile - to keep it in audit, set the mode by hand or \"Back to auto after\" to 0 (Settings → Security)",
				back, cfg.ResumeAfter.Round(time.Minute))
		} else {
			reason += "; check the list before switching auto on again"
		}
		s.pause(ctx, reason, limit, back, at, now, said)
		return recent
	}
	// checked again right before writing (REVIEW R5): the whitelist
	// or Mayak's own address may have changed since it was listed
	if why := s.AutoReady(ctx); why != "" {
		s.pause(ctx, why, 0, "", time.Time{}, time.Time{}, said)
		return recent
	}
	if s.neverBlocked(j.ip) {
		return recent
	}
	s.run(ctx, j, list)
	return append(recent, now)
}

// unsent: the routers a new block of ip goes to - the ones that block and
// have no result of it since it was listed. nil: nothing to do. An address
// nobody could be reached for goes on failing, and is queued again with
// every burst; its block is not a new one then, neither for the safety stop
// nor for the activity log: writeWaiting takes care of it (audit D1).
func (s *Service) unsent(ctx context.Context, ip netip.Addr) ([]fleet.Device, error) {
	s.mu.Lock()
	o := s.active[ip.String()]
	var since int64
	if o != nil {
		since = o.FirstSeen
	}
	s.mu.Unlock()
	if o == nil {
		return nil, nil // released, or its time is over
	}
	all, err := s.Store.IDSBlockDevices(ctx)
	if err != nil {
		return nil, err
	}
	had, err := s.Store.BlockedSince(ctx, ip.String(), since)
	if err != nil {
		return nil, err
	}
	list := make([]fleet.Device, 0, len(all))
	for _, d := range all {
		if !had[d.ID] {
			list = append(list, d)
		}
	}
	if len(list) == 0 && len(all) > 0 {
		return nil, nil
	}
	return list, nil
}

// neverBlocked: ip is Mayak's own, a router's or on the whitelist by now.
func (s *Service) neverBlocked(ip netip.Addr) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.allowedKey(ip) != ""
}

// unqueue: the block of ip is no longer waiting or running — a later
// trusted burst may queue one again.
func (s *Service) unqueue(ip netip.Addr) {
	s.mu.Lock()
	delete(s.queued, ip.String())
	s.mu.Unlock()
}

// release takes an address off every router that may hold it — also one
// switched off from blocking or paused since (REVIEW R4); a paused one is
// skipped now and released when it is resumed.
func (s *Service) release(ctx context.Context, j job) {
	var res []Result
	if j.done != nil { // somebody waits: answered also when the run breaks off (audit D6)
		defer func() { j.done <- res }()
	}
	list, err := s.releaseTargets(ctx, j.ip)
	if err != nil {
		slog.Warn("ids: write run", "ip", j.ip, "err", err)
		return
	}
	res = s.run(ctx, j, list)
}

// run sends one block or release to the routers of list, keeps the results
// and logs the run.
func (s *Service) run(ctx context.Context, j job, list []fleet.Device) []Result {
	action, script := "block", func(id int64) (string, string) {
		if not := s.notAnyMore(j.ip); not != "" {
			return "", not
		}
		// kept before it is sent: if Mayak ends meanwhile, the router may hold
		// the address, and a release must know of it (independent audit I7)
		if err := s.Store.SaveBlockRows(context.WithoutCancel(ctx), []fleet.BlockRow{{IP: j.ip.String(), DeviceID: id, Action: "block", Error: sending, At: time.Now().UnixMilli()}}); err != nil {
			return "", "what is sent could not be stored first: " + err.Error()
		}
		return BlockScript(j.ip, j.timeout), ""
	}
	if j.release {
		action, script = "release", func(int64) (string, string) { return ReleaseScript(j.ip), "" }
	}
	// a release does not wait for a router to rest after a failed write: somebody
	// is locked out until it is through
	res := s.Blocker.run(ctx, list, script, j.release)
	ctx = context.WithoutCancel(ctx) // the server may be stopping: what was done is kept all the same (I7)
	now := time.Now().UnixMilli()
	rows := make([]fleet.BlockRow, 0, len(res))
	done, failed := 0, []string{}
	for _, r := range res {
		rows = append(rows, fleet.BlockRow{IP: j.ip.String(), DeviceID: r.Device, Action: action, Error: r.Error, At: now})
		if r.Error == "" {
			done++
		} else {
			failed = append(failed, r.Name+": "+r.Error)
		}
	}
	if err := s.Store.SaveBlockRows(ctx, rows); err != nil {
		slog.Warn("ids: block results not stored", "err", err)
	}
	detail := fmt.Sprintf("%s on %d of %d routers", map[string]string{"block": "blocked", "release": "released"}[action], done, len(res))
	if len(failed) > 0 {
		detail += "; " + strings.Join(failed, "; ")
	}
	s.Store.Log(ctx, nil, "ids-"+action, Label(j.ip), detail)
	if !j.release && done > 0 {
		s.blocked(j.ip)
	}
	if !j.release {
		s.allowedMeanwhile(ctx, j.ip)
	}
	return res
}

// sending: the result of a block while it is on its way; it stays only when
// Mayak ended before the router answered.
const sending = "lost: on its way when this was stored; if it stays so, Mayak stopped before the router answered"

// notAnyMore: why ip is no longer to be blocked, asked before each router: a
// run takes up to a minute for each, and meanwhile the address may have come
// on the whitelist, or a person switched auto mode off (independent audit
// I1, I4).
func (s *Service) notAnyMore(ip netip.Addr) string {
	switch {
	case s.Config().Mode != "auto":
		return "auto mode was switched off meanwhile"
	case s.neverBlocked(ip):
		return "the address is allowed by now (whitelist, a router's or Mayak's own)"
	}
	return ""
}

// allowedMeanwhile takes ip off again when it was allowed while its block was
// being written: the whitelist looked for blocks to release before this one
// was stored (independent audit I1).
func (s *Service) allowedMeanwhile(ctx context.Context, ip netip.Addr) {
	if s.neverBlocked(ip) {
		s.takeOff(ctx, ip)
	}
}

// takeOff releases ip wherever a router may hold it: as soon as the queue
// comes to it, and if that does not happen (a full queue, a stop of the
// server, a router that does not answer), with the next look at what is
// still to be released.
func (s *Service) takeOff(ctx context.Context, ip netip.Addr) {
	n, err := s.Store.MarkRelease(ctx, ip.String())
	if err != nil {
		slog.Warn("ids: release not stored", "ip", ip, "err", err)
	} else if n == 0 {
		return // no router ever got it
	}
	s.enqueue(job{release: true, ip: ip})
}

// blocked: ip is on the list of a router at least.
func (s *Service) blocked(ip netip.Addr) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if o := s.active[ip.String()]; o != nil {
		o.State = "blocked"
		s.dirty[o.IP] = true
	}
}

// fillMax: how many addresses that waited go onto a router in one script
// (about 14 KB); the rest with the next one.
const fillMax = 40

// writeWaiting writes the blocks that did not go through, as long as their
// addresses are listed (audit D1): on routers that were offline, in a run
// (REVIEW R10) or could not take commands, on ones whose write failed (after
// Blocker.Rest), and on the ones held by the safety stop. All that waits for
// a router goes there in one script. It is no new block for the safety stop
// of an hour, and logged only when something was written.
//
// One case waits for more. When a run stopped and a router had lost the
// connection while the block was written, the block itself may have cut
// Mayak off - its own address, not known as such. Then the address goes
// nowhere else until that router answered a login of its own again.
func (s *Service) writeWaiting(ctx context.Context) {
	if s.Blocker == nil || s.Config().Mode != "auto" {
		return
	}
	now := time.Now()
	waiting, err := s.Store.WaitingBlocks(ctx, now.UnixMilli())
	if err != nil {
		slog.Warn("ids: waiting blocks", "err", err)
		return
	}
	if len(waiting) == 0 {
		return
	}
	if why := s.AutoReady(ctx); why != "" { // as before every block (REVIEW R5)
		s.resumeMu.Lock()
		said := s.said
		s.resumeMu.Unlock()
		s.pause(ctx, why, 0, "", time.Time{}, time.Time{}, said)
		return
	}
	stopped, lost := map[string]bool{}, map[string]bool{}
	for _, w := range waiting {
		stopped[w.IP] = stopped[w.IP] || strings.HasPrefix(w.Error, "held:")
		lost[w.IP] = lost[w.IP] || strings.HasPrefix(w.Error, "lost:")
	}
	todo := map[int64][]entry{}
	var list []fleet.Device
	for _, w := range waiting {
		ip, err := netip.ParseAddr(w.IP)
		left := time.UnixMilli(w.Until).Sub(now)
		if err != nil || !w.Blocks || left < time.Minute || len(todo[w.DeviceID]) == fillMax || s.neverBlocked(ip) ||
			stopped[w.IP] && lost[w.IP] && !strings.HasPrefix(w.Error, "lost:") {
			continue
		}
		if len(todo[w.DeviceID]) == 0 {
			d, err := s.Store.GetDevice(ctx, nil, w.DeviceID)
			if err != nil {
				continue // deleted meanwhile
			}
			list = append(list, *d)
		}
		todo[w.DeviceID] = append(todo[w.DeviceID], entry{ip: ip, left: left, was: w.Error})
	}
	sent := map[int64]bool{}
	res := s.Blocker.run(ctx, list, func(id int64) (string, string) {
		not := ""
		todo[id] = slices.DeleteFunc(todo[id], func(e entry) bool {
			why := s.notAnyMore(e.ip)
			not = cmp.Or(why, not)
			return why != ""
		})
		if len(todo[id]) == 0 {
			return "", not
		}
		before := make([]fleet.BlockRow, len(todo[id])) // as in run (independent audit I7)
		for i, e := range todo[id] {
			before[i] = fleet.BlockRow{IP: e.ip.String(), DeviceID: id, Action: "block", Error: sending, At: time.Now().UnixMilli()}
		}
		if err := s.Store.SaveBlockRows(context.WithoutCancel(ctx), before); err != nil {
			return "", "what is sent could not be stored first: " + err.Error()
		}
		sent[id] = true
		return blocksScript(todo[id]), ""
	}, false)
	ctx = context.WithoutCancel(ctx)
	defer func() { // allowed while it was being written (independent audit I1)
		told := map[netip.Addr]bool{}
		for id := range sent {
			for _, e := range todo[id] {
				if !told[e.ip] {
					told[e.ip] = true
					s.allowedMeanwhile(ctx, e.ip)
				}
			}
		}
	}()
	at := time.Now().UnixMilli()
	var rows []fleet.BlockRow
	for i, r := range res {
		for _, e := range todo[r.Device] {
			why := r.Error
			if why == e.was || !tells(why, e.was) {
				if !sent[r.Device] {
					continue
				}
				why = e.was // the row says "on its way" by now: back to what it said
			}
			rows = append(rows, fleet.BlockRow{IP: e.ip.String(), DeviceID: r.Device, Action: "block", Error: why, At: at})
			if r.Error == "" {
				s.blocked(e.ip)
			}
		}
		if r.Error == "" {
			s.Store.LogAt(ctx, nil, s.Store.SitesOfDevices(ctx, []int64{res[i].Device}), "ids-block", r.Name,
				fmt.Sprintf("%d address(es) that waited for this router are on its list now", len(todo[r.Device])))
		}
	}
	if len(rows) == 0 {
		return
	}
	if err := s.Store.SaveBlockRows(ctx, rows); err != nil {
		slog.Warn("ids: block results not stored", "err", err)
	}
}

// tells: whether now, what came of a further try, says more than was, the
// result kept. A router left alone after a failure keeps the reason. A lost
// connection stays one until the router answered a login again: only that
// shows that the block did not cut Mayak off.
func tells(now, was string) bool {
	if strings.HasPrefix(now, deferredResting) {
		return false
	}
	if strings.HasPrefix(was, "lost:") {
		return now == "" || strings.HasPrefix(now, "refused:")
	}
	return true
}

// releaseTargets: the routers that block now and those that may still hold
// ip, once each.
func (s *Service) releaseTargets(ctx context.Context, ip netip.Addr) ([]fleet.Device, error) {
	list, err := s.Store.IDSBlockDevices(ctx)
	if err != nil {
		return nil, err
	}
	more, err := s.Store.BlockedOn(ctx, ip.String())
	if err != nil {
		return nil, err
	}
	seen := map[int64]bool{}
	for _, d := range list {
		seen[d.ID] = true
	}
	for _, d := range more {
		if !seen[d.ID] {
			seen[d.ID] = true
			list = append(list, d)
		}
	}
	return list, nil
}

// clearRun takes off each router of j what it should no longer hold, one
// router at a time; the result is kept per address, as for a release.
func (s *Service) clearRun(ctx context.Context, j job) {
	for _, id := range j.clear {
		held, err := s.Store.HeldOn(ctx, id, j.pending)
		if err != nil {
			slog.Warn("ids: what a router holds", "device", id, "err", err)
			continue
		}
		var ips []netip.Addr
		for _, h := range held {
			if ip, err := netip.ParseAddr(h); err == nil {
				ips = append(ips, ip)
			}
		}
		if len(ips) == 0 {
			continue
		}
		d, err := s.Store.GetDevice(ctx, nil, id)
		if err != nil {
			continue // deleted meanwhile: its rows went with it
		}
		res := s.Blocker.RunOn(ctx, ReleasesScript(ips), []fleet.Device{*d})
		ctx := context.WithoutCancel(ctx) // as in run (independent audit I7)
		if len(res) != 1 {
			continue
		}
		now := time.Now().UnixMilli()
		rows := make([]fleet.BlockRow, 0, len(ips))
		for _, ip := range ips {
			rows = append(rows, fleet.BlockRow{IP: ip.String(), DeviceID: id, Action: "release", Error: res[0].Error, At: now})
		}
		if err := s.Store.SaveBlockRows(ctx, rows); err != nil {
			slog.Warn("ids: release results not stored", "err", err)
		}
		if res[0].Error == "" {
			s.Store.LogAt(ctx, nil, fleet.At(d.SiteID), "ids-release", d.Name, fmt.Sprintf("%d address(es) taken off a router that no longer blocks them", len(ips)))
		} else if !j.pending {
			s.Store.LogAt(ctx, nil, fleet.At(d.SiteID), "ids-release", d.Name, fmt.Sprintf("%d address(es) not taken off yet (retried later): %s", len(ips), res[0].Error))
		}
	}
}

// ReleaseDevices: these routers no longer block (switched off) — take
// everything they hold off them (REVIEW R4). It does not wait.
func (s *Service) ReleaseDevices(ids []int64) {
	if s.Blocker != nil && len(ids) > 0 {
		s.enqueue(job{clear: ids})
	}
}

// Joined: these routers block from now on. They get the addresses blocked on
// the others, too (queue 85, V9). It does not wait.
func (s *Service) Joined(ids []int64) {
	if s.Blocker != nil && len(ids) > 0 {
		s.enqueue(job{joined: ids})
	}
}

// join has the blocks that are on wait for the routers ids; they are no new
// ones for the safety stop.
func (s *Service) join(ctx context.Context, ids []int64) {
	if s.Config().Mode != "auto" {
		return
	}
	now := time.Now().UnixMilli()
	var rows []fleet.BlockRow
	s.mu.Lock()
	on := map[string]int64{} // since when each is listed
	for _, o := range s.active {
		if o.State == "blocked" && o.Until > now {
			on[o.IP] = o.FirstSeen
		}
	}
	s.mu.Unlock()
	for ip, since := range on {
		had, err := s.Store.BlockedSince(ctx, ip, since)
		if err != nil {
			slog.Warn("ids: blocks for a router chosen later", "err", err)
			return
		}
		for _, id := range ids {
			if !had[id] {
				rows = append(rows, fleet.BlockRow{IP: ip, DeviceID: id, Action: "block", Error: "deferred: chosen after this address was blocked", At: now})
			}
		}
	}
	if len(rows) == 0 {
		return
	}
	if err := s.Store.SaveBlockRows(ctx, rows); err != nil {
		slog.Warn("ids: blocks for a router chosen later", "err", err)
		return
	}
	s.writeWaiting(ctx)
}

// ReleasePending: these routers can take writes again (resumed) — take off
// them what a release could not reach meanwhile (REVIEW R4).
func (s *Service) ReleasePending(ids []int64) {
	if s.Blocker != nil && len(ids) > 0 {
		s.enqueue(job{clear: ids, pending: true})
	}
}

// pause switches the watch to audit mode; with a non-zero back, auto mode
// comes back by itself then (A14). The mode is switched first, the return
// set after: a tick in between would see auto mode with a return set, take
// it for a person's word and drop the return (resumeDue). said: how often a
// person had set the mode when this was decided - their word since then
// stands, and nothing comes back against it (V10).
func (s *Service) pause(ctx context.Context, reason string, limit int, backText string, back, paused time.Time, said int) {
	s.resumeMu.Lock()
	spoken := s.said != said
	s.resumeMu.Unlock()
	if spoken && s.Config().Mode != "auto" {
		return
	}
	if s.Pause != nil {
		if err := s.Pause(); err != nil {
			slog.Warn("ids: the switch to audit mode was not stored", "err", err)
			if s.Config().Mode == "auto" {
				reason += "; BUT the mode could not be switched (" + err.Error() + "): it is still auto, switch it off by hand"
			} else {
				reason += "; the switch could not be stored (" + err.Error() + "): a restart brings auto mode back"
			}
		}
	}
	if !back.IsZero() {
		s.resumeMu.Lock()
		if s.said == said {
			s.setResumeLocked(ctx, back, paused)
		}
		s.resumeMu.Unlock()
	}
	s.Store.Log(ctx, nil, "ids-paused", "auto mode", reason)
	if s.OnPaused != nil {
		s.OnPaused(reason, limit, backText)
	}
	for { // what waits in the queue is not blocked
		select {
		case j := <-s.jobs:
			if j.clear != nil {
				s.clearRun(ctx, j)
				continue
			}
			if j.release {
				s.release(ctx, j)
			} else if !j.fresh && j.joined == nil {
				s.unqueue(j.ip)
			}
		default:
			return
		}
	}
}

// setResume keeps when auto mode comes back after the safety stop, over
// restarts too; a zero at: it does not come back by itself.
func (s *Service) setResume(ctx context.Context, at, paused time.Time) {
	s.resumeMu.Lock()
	defer s.resumeMu.Unlock()
	s.setResumeLocked(ctx, at, paused)
}

func (s *Service) setResumeLocked(ctx context.Context, at, paused time.Time) {
	s.mu.Lock()
	s.load(ctx, false)
	was := s.resumeAt
	s.resumeAt, s.pausedAt = at, paused
	s.mu.Unlock()
	var err error
	switch {
	case !at.IsZero():
		err = s.Store.SaveSettings(ctx, map[string]string{resumeKey: fmt.Sprintf("%d,%d", at.UnixMilli(), paused.UnixMilli())})
	case !was.IsZero():
		err = s.Store.DeleteSetting(ctx, resumeKey)
	}
	if err != nil {
		slog.Warn("ids: the time auto mode comes back was not stored", "err", err)
	}
}

// ResumeAt: when auto mode comes back by itself after the safety stop
// (zero: it does not).
func (s *Service) ResumeAt() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.load(context.Background(), false)
	return s.resumeAt
}

// ModeSet: a person set the mode (to anything, also to what it is): the
// safety stop's way back to auto is off - their word stands. Who attacks
// without a pause is looked at again: in auto mode it is blocked now (V3).
func (s *Service) ModeSet(ctx context.Context) {
	s.resumeMu.Lock()
	defer s.resumeMu.Unlock()
	s.said++
	s.setResumeLocked(ctx, time.Time{}, time.Time{})
	s.sure.RearmAll(time.Time{})
}

// resumeDue brings auto mode back when the time set by the safety stop has
// come (attack review A14): the mode is switched on again, the count of new
// blocks an hour starts anew, and the addresses confirmed while it was off
// are blocked - at most half the limit, the latest first, so the stop does
// not trip on them at once. Nothing comes back when a person changed the
// mode or the setting meanwhile, or when auto may not run (AutoReady).
func (s *Service) resumeDue(ctx context.Context) {
	at := s.ResumeAt()
	if at.IsZero() {
		return
	}
	cfg := s.Config()
	if cfg.Mode != "audit" || cfg.ResumeAfter <= 0 {
		s.setResume(ctx, time.Time{}, time.Time{})
		return
	}
	if time.Now().Before(at) {
		return
	}
	s.mu.Lock()
	paused := s.pausedAt
	s.mu.Unlock()
	s.setResume(ctx, time.Time{}, time.Time{})
	if s.Blocker == nil || s.Resume == nil {
		return
	}
	if why := s.AutoReady(ctx); why != "" {
		s.Store.Log(ctx, nil, "ids-paused", "auto mode", "auto mode did not come back after the safety stop: "+why)
		return
	}
	if err := s.Resume(); err != nil {
		slog.Warn("ids: auto mode not switched on again", "err", err)
		return
	}
	s.enqueue(job{fresh: true})
	n, held := s.queueConfirmed(paused)
	s.sure.RearmAll(time.Now().Add(cmp.Or(s.AskAgain, 2*time.Minute))) // the rest, if they go on
	detail := fmt.Sprintf("auto mode is on again after the safety stop of new blocks an hour; %d of %d addresses confirmed meanwhile are blocked now", n, held)
	s.Store.Log(ctx, nil, "ids-resumed", "auto mode", detail)
	if s.OnResumed != nil {
		s.OnResumed(detail, n, held)
	}
}

// queueConfirmed queues the addresses confirmed since paused, the latest
// first, at most half the limit of an hour: how many of how many.
func (s *Service) queueConfirmed(paused time.Time) (queued, confirmed int) {
	limit, _ := s.Limit()
	window := s.Config().Window
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	var held []*fleet.Offender
	for _, o := range s.active {
		if o.Confirmed && o.State == "detected" && o.LastSeen >= paused.UnixMilli() && time.UnixMilli(o.Until).Sub(now) >= time.Minute && !s.queued[o.IP] {
			held = append(held, o)
		}
	}
	slices.SortFunc(held, func(a, b *fleet.Offender) int { return cmp.Compare(b.LastSeen, a.LastSeen) })
	for _, o := range held[:min(len(held), max(limit/2, 1))] {
		ip, err := netip.ParseAddr(o.IP)
		if err != nil || s.allowedKey(ip) != "" {
			continue
		}
		if s.enqueue(job{ip: ip, timeout: time.UnixMilli(o.Until).Sub(now), devices: slices.Clone(o.Devices), asked: now, from: paused.Add(-window)}) {
			s.queued[o.IP] = true
			queued++
		}
	}
	return queued, len(held)
}

// Release takes an address off the routers' lists now (by hand) and off the
// list here; it waits for the run.
func (s *Service) Release(ctx context.Context, ip netip.Addr) ([]Result, error) {
	s.mu.Lock()
	key := ip.String()
	o := s.active[key]
	if o != nil {
		o.State, o.Until = "released", time.Now().UnixMilli()
		s.dirty[key] = true
		delete(s.active, key)
	}
	s.win.Forget(ip)
	s.sure.Forget(ip)
	s.mu.Unlock()
	if o != nil {
		if err := s.Store.SaveOffender(ctx, *o); err != nil {
			return nil, err
		}
	}
	if s.Blocker == nil {
		return nil, nil
	}
	done := make(chan []Result, 1)
	if !s.enqueue(job{release: true, ip: ip, done: done}) {
		return nil, fmt.Errorf("the write queue is full: try again in a minute")
	}
	select {
	case res := <-done:
		return res, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
