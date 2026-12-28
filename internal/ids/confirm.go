package ids

// Asking the routers themselves (queue 80; independent audit I2, ADR-0011
// "Read back"). A syslog message over TCP proves the address it came from,
// not the machine: a computer behind the router's NAT comes from the router's
// address, too. So before anything follows from trusted messages - a block,
// or an address learned as Mayak's own - the log of the routers that sent
// them is read over Mayak's own connection to them (their pinned identity),
// and the logins must stand there as well.

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"mayak/internal/fleet"
	"mayak/internal/guard"
	"mayak/internal/routeros"
)

const (
	logReadTimeout = 20 * time.Second
	logReadsAtOnce = 8
	// logSlack: the router's log has whole seconds, and a message takes a moment
	logSlack = 5 * time.Second
	// loginNear: how far apart the router's entry and its message may be
	loginNear = 2 * time.Minute
)

// routerLog: the last reading of one router's log.
type routerLog struct {
	mu   sync.Mutex // one reading at a time; who waited takes what was read
	at   time.Time  // when it was begun
	list []routeros.LoginRecord
	err  error
}

// loginsOf reads the logins in the log of router device, not older than
// since. A router is read at most once per LogEvery: whoever forges messages
// must not make Mayak ask it all the time, and what waits meanwhile is
// answered by one reading. at: the moment the ages in the list count from.
func (s *Service) loginsOf(ctx context.Context, device int64, since time.Time) (list []routeros.LoginRecord, at time.Time, err error) {
	if s.Logins == nil {
		return nil, time.Time{}, errors.New("the routers' logs cannot be read here")
	}
	v, _ := s.logs.LoadOrStore(device, &routerLog{})
	l := v.(*routerLog)
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.at.After(since) { // also when the clock did not move in between: read anew
		every := s.LogEvery
		if every <= 0 {
			every = 5 * time.Second
		}
		if wait := time.Until(l.at.Add(every)); wait > 0 {
			select {
			case <-time.After(wait):
			case <-ctx.Done():
				return nil, time.Time{}, ctx.Err()
			}
		}
		// not under the asker's context: whoever waits here takes this reading,
		// and a closed browser tab must not make it fail for a block (V6)
		s.mu.Lock()
		life := s.life
		s.mu.Unlock()
		if life == nil {
			life = context.WithoutCancel(ctx)
		}
		rctx, cancel := context.WithTimeout(life, logReadTimeout)
		l.at = time.Now()
		l.list, l.err = s.Logins(rctx, device)
		cancel()
		s.noteLogRead(life, device, l.at, l.err)
		if l.err == nil {
			s.noteOwn(life, device, l.list, l.at)
		}
	}
	return l.list, l.at, l.err
}

// inTheirLogs: do the logs of devices together hold the failed logins from ip
// that trusted messages told of - the threshold within the window, the last
// of them not before from? "" or why not. A router counts only when an admin
// of all sites stands behind it (V5) and it showed under which address it
// sees Mayak itself (V4); and never an address Mayak logged in from.
func (s *Service) inTheirLogs(ctx context.Context, j job) string {
	cfg := s.Config()
	threshold := max(cfg.Threshold, 1)
	type answer struct {
		times []time.Time
		err   error
		not   string // it is not counted, and why
		mayak bool   // Mayak itself logged in there from the address
	}
	answers := make([]answer, len(j.devices))
	var wg sync.WaitGroup
	slots := make(chan struct{}, logReadsAtOnce)
	for i, id := range j.devices {
		wg.Add(1)
		answers[i].err = errors.New("not read") // stays if the reading breaks off
		guard.Go("login watch: a router's log", func() {
			defer wg.Done()
			slots <- struct{}{}
			defer func() { <-slots }()
			if !s.source(id) {
				answers[i].err, answers[i].not = nil, "its word does not count for blocks yet: an admin of all sites has to allow it on the Security page"
				return
			}
			list, at, err := s.loginsOf(ctx, id, j.asked)
			answers[i].err = err
			if answers[i].mayak = s.mayakFrom(id, list, j.ip); answers[i].mayak {
				return
			}
			if err == nil && !s.knowsMayak(id) {
				answers[i].not = "Mayak's own address on this router is not known yet: no login of Mayak itself found in its log"
				return
			}
			for _, l := range list {
				if !l.Success && covers(j.ip, l.Src) {
					answers[i].times = append(answers[i].times, at.Add(-l.Age))
				}
			}
		})
	}
	wg.Wait()
	var all []time.Time
	var said []string
	for i, a := range answers {
		if a.mayak {
			return "Mayak itself logged in to " + s.nameOf(ctx, j.devices[i]) + " from this address: it is not blocked (the router's own log)"
		}
	}
	for i, a := range answers {
		all = append(all, a.times...)
		if i == 5 && len(answers) > 6 {
			said = append(said, fmt.Sprintf("… and %d more", len(answers)-i))
		}
		if i >= 5 && len(answers) > 6 {
			continue
		}
		what := strconv.Itoa(len(a.times))
		if a.err != nil {
			what = "not read (" + a.err.Error() + ")"
		} else if a.not != "" {
			what = a.not
		}
		said = append(said, s.nameOf(ctx, j.devices[i])+": "+what)
	}
	slices.SortFunc(all, time.Time.Compare)
	for i := threshold - 1; i < len(all); i++ {
		if !all[i].Before(j.from.Add(-logSlack)) && all[i].Sub(all[i-threshold+1]) <= cfg.Window+logSlack {
			return ""
		}
	}
	return fmt.Sprintf("the routers' own logs do not show %d failed logins from it within %s (%s)", threshold, cfg.Window, strings.Join(said, ", "))
}

// source: what router device reports counts for a block on the whole fleet.
func (s *Service) source(device int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.load(context.Background(), false)
	return s.accounts[device].source
}

// knowsMayak: the router's own log showed a login of Mayak itself lately, so
// the address it sees Mayak under is known and never blocked.
func (s *Service) knowsMayak(device int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.load(context.Background(), false)
	at, ok := s.ownOn[device]
	return ok && time.Since(at) < learnedFor
}

// mayakFrom: the router's log holds a login that went through with one of
// Mayak's accounts there, over the way Mayak logs in, from ip.
func (s *Service) mayakFrom(device int64, list []routeros.LoginRecord, ip netip.Addr) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.ContainsFunc(list, func(l routeros.LoginRecord) bool {
		return l.Success && covers(ip, l.Src) && s.mine(device, Event{Kind: "login", User: l.User, Via: l.Via, IP: l.Src})
	})
}

// noteOwn learns where router device sees Mayak from its own log just read:
// from the logins Mayak made then by its own record (OwnLogin). So the
// address is known also where no syslog message told of it.
func (s *Service) noteOwn(ctx context.Context, device int64, list []routeros.LoginRecord, at time.Time) {
	if s.OwnLogin == nil {
		return
	}
	for _, l := range list {
		when := at.Add(-l.Age)
		if !l.Success || !l.Src.IsValid() {
			continue
		}
		s.mu.Lock()
		mine := s.mine(device, Event{Kind: "login", User: l.User, Via: l.Via, IP: l.Src})
		s.mu.Unlock()
		if mine && s.OwnLogin(ctx, device, l.User, when) {
			s.keepOwn(ctx, ownLogin{device: device, ip: l.Src, user: l.User, via: l.Via, at: when})
		}
	}
}

// inLogs: the routers' logs bear out what the messages said of j.ip. Counted
// once for as long as it is listed - as auto mode would block it once -, in
// the hour the messages came.
func (s *Service) inLogs(ctx context.Context, j job) {
	s.mu.Lock()
	defer s.mu.Unlock()
	o := s.active[j.ip.String()]
	if o == nil || o.InLogs {
		return
	}
	o.InLogs, o.Confirmed = true, true
	if err := s.Store.SaveOffender(ctx, *o); err != nil {
		slog.Warn("ids: offender not stored", "err", err)
		s.dirty[o.IP] = true
	}
	s.tally(ctx, j.asked, 0, 0, 1)
}

func (s *Service) auditQueue() chan job {
	s.auditOnce.Do(func() { s.audits = make(chan job, 256) })
	return s.audits
}

// audit has the routers asked for an address that is not going to be
// blocked (auditLoop does it); never blocks the syslog receiver (s.mu held).
func (s *Service) audit(key string, j job) {
	if s.auditing[key] {
		return
	}
	select {
	case s.auditQueue() <- j:
		s.auditing[key] = true
	default:
		slog.Warn("ids: too many addresses to look up in the routers' logs, not counted as confirmed yet", "ip", j.ip)
		s.askAgain(j.ip)
	}
}

func (s *Service) auditLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case j := <-s.auditQueue():
			guard.Do("login watch: audit", func() { s.auditOne(ctx, j) })
		}
	}
}

func (s *Service) auditOne(ctx context.Context, j job) {
	defer func() {
		s.mu.Lock()
		delete(s.auditing, j.ip.String())
		s.mu.Unlock()
	}()
	if s.Config().Mode == "off" {
		return
	}
	why := s.inTheirLogs(ctx, j)
	switch {
	case ctx.Err() != nil:
	case why == "":
		s.inLogs(ctx, j)
	default:
		s.notConfirmed(ctx, j, "not counted as confirmed: "+why)
	}
}

// covers: a login from src belongs to the offender ip (an IPv6 one may be a /64).
func covers(ip, src netip.Addr) bool {
	return ip == src || IsNet(ip) && netip.PrefixFrom(ip, 64).Contains(src)
}

func (s *Service) nameOf(ctx context.Context, device int64) string {
	if d, err := s.Store.GetDevice(ctx, nil, device); err == nil {
		return d.Name
	}
	return "router #" + strconv.FormatInt(device, 10)
}

// notConfirmed: the routers did not bear out what the messages said of
// j.ip. It stays listed, as not confirmed; its next failures are looked at
// anew (askAgain). The activity log says so, at most once an hour for a router.
func (s *Service) notConfirmed(ctx context.Context, j job, why string) {
	s.askAgain(j.ip)
	s.mu.Lock()
	if o := s.active[j.ip.String()]; o != nil && o.State != "blocked" {
		o.Confirmed = false
		if err := s.Store.SaveOffender(ctx, *o); err != nil { // at once: the page says so
			slog.Warn("ids: offender not stored", "err", err)
			s.dirty[o.IP] = true
		}
	}
	s.mu.Unlock()
	s.tellUnconfirmed(ctx, j.devices, false, Label(j.ip), why)
}

// askAgain: nothing came of the look at ip; its next failure after a while
// has it looked at again, also when it never pauses (V3).
func (s *Service) askAgain(ip netip.Addr) {
	s.sure.Rearm(ip, time.Now().Add(cmp.Or(s.AskAgain, 2*time.Minute)))
}

// toldKey: said of a router's log within the hour. own: about a login of Mayak
// itself - apart from what it says of attackers, or a login RouterOS 7.25.3
// was late to write would keep an address nobody attacked from out of the
// activity log for an hour (seen on a CHR 2026-12-25).
type toldKey struct {
	device int64
	own    bool
}

func (s *Service) tellUnconfirmed(ctx context.Context, devices []int64, own bool, target, what string) {
	now := time.Now()
	s.mu.Lock()
	fresh := false
	for _, id := range devices {
		if k := (toldKey{id, own}); s.toldLog[k].IsZero() || now.Sub(s.toldLog[k]) >= time.Hour {
			s.toldLog[k], fresh = now, true
		}
	}
	s.mu.Unlock()
	slog.Info("ids: not confirmed by the routers", "what", target, "why", what)
	if !fresh {
		return
	}
	s.Store.LogAt(ctx, nil, s.Store.SitesOfDevices(ctx, devices), "ids-unconfirmed", target,
		what+". Either the messages were not the router's - a computer behind its NAT can send them from its address - or its log could not be read or no longer holds them")
}

// ownLogin: a trusted message says that Mayak logged in from ip.
type ownLogin struct {
	device    int64
	ip        netip.Addr
	user, via string
	at        time.Time
}

type askKey struct {
	device int64
	ip     netip.Addr
}

// askOwn has the router asked whether that login is in its log (Run does it);
// never blocks the syslog receiver (s.mu held).
func (s *Service) askOwn(o ownLogin) {
	if s.asking[askKey{o.device, o.ip}] {
		return
	}
	select {
	case s.ownQueue() <- o:
		s.asking[askKey{o.device, o.ip}] = true
	default: // the next login asks again
	}
}

func (s *Service) ownQueue() chan ownLogin {
	s.ownOnce.Do(func() { s.owns = make(chan ownLogin, 256) })
	return s.owns
}

func (s *Service) learnOwn(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case o := <-s.ownQueue():
			guard.Do("login watch: own address", func() { s.learn(ctx, o) })
		}
	}
}

// learn keeps o.ip as Mayak's own address when the router's log has the
// login, too: it is never counted and never blocked from then on.
func (s *Service) learn(ctx context.Context, o ownLogin) {
	defer func() {
		s.mu.Lock()
		delete(s.asking, askKey{o.device, o.ip})
		s.mu.Unlock()
	}()
	list, at, err := s.loginsOf(ctx, o.device, time.Now())
	found := slices.ContainsFunc(list, func(l routeros.LoginRecord) bool {
		return l.Success && l.Src == o.ip && l.Via == o.via && strings.EqualFold(l.User, o.user) && at.Add(-l.Age).Sub(o.at).Abs() <= loginNear
	})
	if err != nil || !found {
		why := "the router's own log does not show this login of " + o.user
		if err != nil {
			why = "the router's own log was not read (" + err.Error() + ")"
		}
		s.tellUnconfirmed(ctx, []int64{o.device}, true, o.ip.String(), "not learned as Mayak's own address: "+s.nameOf(ctx, o.device)+": "+why)
		return
	}
	s.keepOwn(ctx, o)
}

// keepOwn: o.ip is Mayak's own address, as router o.device sees it.
func (s *Service) keepOwn(ctx context.Context, o ownLogin) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.load(ctx, false)
	if o.at.After(s.ownOn[o.device]) {
		s.ownOn[o.device] = o.at
		if err := s.Store.SaveOwnOn(ctx, o.device, o.at.UnixMilli(), o.ip.String()); err != nil {
			slog.Warn("ids: own address on a router not stored", "err", err)
		}
	}
	prev, known := s.learned[o.ip]
	if known && !o.at.After(prev) {
		return
	}
	s.learned[o.ip] = o.at                                                            // never counted
	if err := s.Store.SaveLearned(ctx, o.ip.String(), o.at.UnixMilli()); err != nil { // kept over restarts (REVIEW R5)
		slog.Warn("ids: own address not stored", "err", err)
	}
	if !known { // an address that is never blocked from now on: for a person to check
		s.Store.Log(ctx, nil, "ids-own-address", o.ip.String(),
			"learned as Mayak's own address (never counted, never blocked): "+s.nameOf(ctx, o.device)+" logged the login of "+o.user+" via "+o.via)
		s.sweepAllowed(ctx) // listed before, or inside a listed IPv6 network: released
	}
}

// ReaderOf: Logins from what reads the routers and the store: a router that
// did not answer its last poll is not asked.
func ReaderOf(st *fleet.Store, r interface {
	ReadLogins(ctx context.Context, t fleet.Target) ([]routeros.LoginRecord, error)
}) func(ctx context.Context, device int64) ([]routeros.LoginRecord, error) {
	return func(ctx context.Context, device int64) ([]routeros.LoginRecord, error) {
		d, err := st.GetDevice(ctx, nil, device)
		if err != nil {
			return nil, err
		}
		if d.Status == "offline" {
			return nil, errOffline
		}
		return r.ReadLogins(ctx, fleet.TargetOf(d))
	}
}
