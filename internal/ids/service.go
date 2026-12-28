package ids

import (
	"cmp"
	"context"
	"fmt"
	"log/slog"
	"net"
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

// Config: the live settings (Settings → Security).
type Config struct {
	Mode       string        // off, audit or auto (blocks on the routers that opted in)
	Threshold  int           // failures …
	Window     time.Duration // … within this
	Timeout    time.Duration // how long an offender stays listed (and blocked)
	Denied     bool          // count "denied … connect" too
	MaxPerHour int           // auto: more new blocks within an hour switch back to audit; 0: from the number of routers (Limit)
	// ResumeAfter: how long after that safety stop auto mode comes back by
	// itself (attack review A14); 0: never, a person switches it on again
	ResumeAfter time.Duration
}

// Service counts what the routers log (the syslog receiver hands every
// message of a known router to Observe) and keeps the offenders.
type Service struct {
	Store  *fleet.Store
	Config func() Config
	// OnDetect hears of a new offender (webhooks, SPEC M10): how many
	// failures, on how many routers, over which services
	OnDetect func(ip string, failures, routers int, vias []string)
	// OnFlood hears once an hour how many more unconfirmed addresses there
	// were than OnDetect told of, and how many of them are not even listed
	OnFlood func(more, notListed int)
	// auto mode (ADR-0008): Blocker writes to the routers; Pause switches the
	// mode back to audit (the safety stop) and OnPaused tells why
	Blocker *Blocker
	Pause   func() error
	// (limit, back: see notify.AttackPaused)
	OnPaused func(reason string, limit int, back string)
	// Resume switches the mode to auto again, ResumeAfter after the safety
	// stop of new blocks an hour; OnResumed tells of it (attack review A14)
	Resume    func() error
	OnResumed func(detail string, blocked, confirmed int)
	// OwnLogin: Mayak itself logged in on this router as user around at
	// (its own record of its logins). A "logged in" message teaches the
	// address as Mayak's own only then (REVIEW R2); nil: never.
	OwnLogin func(ctx context.Context, device int64, user string, at time.Time) bool
	// RunAs: user is the run-as account of a run going on (or just ended)
	// on this router — Mayak's own login there (REVIEW R5); nil: none.
	RunAs func(device int64, user string) bool
	// Logins reads the logins a router has in its own log (ReaderOf): what the
	// messages told is asked of the router itself before a block, and before
	// an address becomes Mayak's own (queue 80, independent audit I2). nil:
	// nothing is confirmed, so nothing is blocked or learned.
	Logins func(ctx context.Context, device int64) ([]routeros.LoginRecord, error)
	// LogEvery: a router's log is read at most once in this time; default 5 s
	LogEvery time.Duration
	// AskAgain: how long after a look into the routers' logs that bore nothing
	// out the next failure of the address has them looked at again; default 2 min
	AskAgain time.Duration
	// Lookup resolves the routers known by name (tests); default: the system's
	Lookup func(ctx context.Context, host string) ([]string, error)
	// RetryEvery: how often the blocks that did not go through are looked at
	// (a router in a run, REVIEW R10; offline or failed, audit D1); default 30 s
	RetryEvery time.Duration
	// Every: how often the counts are written and the return of auto mode is
	// looked at; default 5 s
	Every time.Duration

	jobs     chan job
	jobsOnce sync.Once
	owns     chan ownLogin
	ownOnce  sync.Once
	logs     sync.Map // device -> *routerLog
	// audits: addresses whose failures are looked up in the routers' logs in
	// audit mode, only to count them right (queue 82)
	audits    chan job
	auditOnce sync.Once
	heardMu   sync.Mutex
	heard     map[int64]fleet.Heard // when it was last stored (noteHeard)
	// Two counts, apart (ADR-0008 "Trust"): win holds every message and
	// decides who is listed; sure holds the trusted ones only and decides
	// what is written to the routers. A flood of forged messages fills win
	// and never pushes a real failure out of sure.
	win  Window
	sure Window
	mu   sync.Mutex
	// queued: a block of this address waits for the worker or runs now —
	// not queued a second time
	queued map[string]bool
	// told: when the activity log last said that a router sent the pieces
	// of a login message (injection, attack review A6)
	told map[int64]time.Time
	// toldLog: when it last said that a router's own log did not bear out its
	// messages; asking: the addresses being asked for (askOwn)
	toldLog  map[toldKey]time.Time
	asking   map[askKey]bool
	auditing map[string]bool // waiting in audits
	loaded   time.Time
	manual   []netip.Prefix
	own      map[netip.Addr]bool      // the routers' and the server's addresses
	learned  map[netip.Addr]time.Time // Mayak's address as the routers see it (its own logins)
	accounts map[int64]account        // how Mayak logs in to each router
	routers  int                      // how many routers Mayak logs in to (SSH or REST)
	names    []string                 // the hosts of routers that are names
	resolved map[string][]netip.Addr  // their addresses, as last resolved (resolveNames)
	// ownOn: when each router's own log last showed a login of Mayak itself
	ownOn map[int64]time.Time
	life  context.Context // of Run: a reading does not end with who asked for it
	// resumeAt: when auto mode comes back after the safety stop (zero: it
	// does not); pausedAt: when that stop was. Kept over restarts.
	resumeAt, pausedAt time.Time
	// resumeMu: one change of the return at a time, in memory and stored
	// alike - else a cancel could be stored before the return it cancels
	resumeMu sync.Mutex
	said     int // how often a person set the mode (resumeMu)
	active   map[string]*fleet.Offender
	dirty    map[string]bool
	hour     flood           // unproven detections of the current hour (audit D17)
	untold   map[string]bool // listed, but not told of: told when confirmed
}

const (
	maxUsers    = 20
	maxUserName = 100 // characters kept of one name
)

// Observe reads one message of router device, as trusted (see ObserveFrom).
func (s *Service) Observe(ctx context.Context, device int64, at time.Time, message string) {
	s.ObserveFrom(ctx, device, at, message, true)
}

// ObserveSyslog reads one message of router device as the syslog receiver
// hands it over. sure: the way it came cannot be forged from outside - over
// TCP from the router's management address (UDP only with IDS_TRUST_UDP).
// That is not enough for trust: RouterOS cuts a message at a line break
// inside a user name and sends each piece as a message of its own, so a
// piece reads "login failure for user admin from <any address> via ssh"
// (seen on a CHR 7.24.4, attack review A6). A message is trusted when, on
// top of that, it is a CEF event whose own fields say what its text says
// (Proof, ADR-0011). What reads as a login message and is not proven is
// listed at most - and, from a sure sender, told in the activity log.
func (s *Service) ObserveSyslog(ctx context.Context, device int64, at time.Time, message string, p Proof, sure bool) {
	e, ok := Match(message)
	trusted := sure && ok && p.Proves(e)
	s.noteHeard(ctx, device, at, sure && p.CEF, trusted)
	if s.Config().Mode == "off" {
		return
	}
	if sure && (Cut(message) || ok && e.Kind != "denied" && p.CEF && !trusted) {
		s.injection(ctx, device, at)
	}
	if ok {
		s.observe(ctx, device, at, e, trusted)
	}
}

// ObserveFrom reads one message of router device. trusted: its sender is
// sure and the message proves itself (see ObserveSyslog) — the sender of
// anything else can be forged (ADR-0008 "Trust"; REVIEW S3, attack review
// A3-A5), and so can the message (A6). An untrusted message may do one
// thing: list an address for a person to look at. It never counts towards a
// block, never keeps a trusted count from blocking, and never teaches
// Mayak's own address.
func (s *Service) ObserveFrom(ctx context.Context, device int64, at time.Time, message string, trusted bool) {
	if s.Config().Mode == "off" {
		return
	}
	if e, ok := Match(message); ok {
		s.observe(ctx, device, at, e, trusted)
	}
}

func (s *Service) observe(ctx context.Context, device int64, at time.Time, e Event, trusted bool) {
	cfg := s.Config()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.load(ctx, false)
	switch {
	case e.Kind == "login":
		// Mayak itself — only when it really logged in there then: a
		// message alone could make an attacker's address "own" (REVIEW R2)
		// … and only from a trusted message: Mayak logs in all the time, so
		// a forged line always finds a real login to match (attack review A5)
		if trusted && s.mine(device, e) && s.OwnLogin != nil && s.OwnLogin(ctx, device, e.User, at) {
			// asked of the router itself first (queue 80); looked at again once an
			// hour, so an address stays Mayak's own as long as it is
			// - and on each router: its word counts once that is known there (V4)
			if prev, known := s.learned[e.IP]; !known || at.Sub(prev) > time.Hour || at.Sub(s.ownOn[device]) > time.Hour {
				s.askOwn(ownLogin{device: device, ip: e.IP, user: e.User, via: e.Via, at: at})
			}
		}
		return
	case e.Kind == "denied" && !cfg.Denied:
		return
	case e.Kind == "failure" && s.mine(device, e):
		return // Mayak's own login: a wrong stored password, not an attack
	}
	if s.allowed(e.IP) != "" {
		return
	}
	if r := []rune(e.User); len(r) > maxUserName { // from the message: may be as long as it
		e.User = string(r[:maxUserName])
	}
	// an IPv6 source is counted - listed, blocked - under its /64 (A14)
	ip := s.counted(e.IP)
	key := ip.String()
	threshold := max(cfg.Threshold, 1)
	o := s.active[key]
	if o != nil && o.Until <= at.UnixMilli() {
		o = nil
		s.sure.Rearm(ip, time.Time{}) // listed anew by the failures that go on (V3)
	}
	// the trusted count runs whether the address is listed or not: a listing
	// made of forged messages must not keep it from being blocked (A4)
	var proof Burst
	sure := false
	if trusted {
		proof, sure = s.sure.Add(ip, device, e.User, e.Via, at, threshold, cfg.Window)
	}
	if o != nil {
		o.Failures++
		o.LastSeen = max(o.LastSeen, at.UnixMilli())
		add(o, device, e)
		s.dirty[key] = true
	} else {
		burst, trip := s.win.Add(ip, device, e.User, e.Via, at, threshold, cfg.Window)
		if !trip && !sure {
			return
		}
		if !trip { // listed before, its time over, and the trusted failures went on
			burst = proof
		}
		tell := true
		if !sure {
			list := false
			if list, tell = s.unproven(ctx, at); !list {
				return
			}
		}
		o = &fleet.Offender{IP: key, FirstSeen: at.UnixMilli(), LastSeen: at.UnixMilli(), Failures: burst.Failures,
			Devices: burst.Devices, Users: burst.Users, Vias: burst.Vias, State: "detected", Until: at.Add(cfg.Timeout).UnixMilli()}
		if len(o.Users) > maxUsers {
			o.Users = o.Users[:maxUsers]
		}
		o.Confirmed = sure
		s.active[key] = o
		if err := s.Store.SaveOffender(ctx, *o); err != nil {
			slog.Warn("ids: offender not stored", "err", err)
			s.dirty[key] = true
		}
		s.tally(ctx, at, 1, 0, 0)
		if !tell {
			s.untold[key] = true
		} else if s.OnDetect != nil {
			s.OnDetect(Label(ip), o.Failures, len(o.Devices), o.Vias)
		}
	}
	if !sure {
		return
	}
	if s.untold[key] { // listed in silence during a flood; now it is proven
		delete(s.untold, key)
		if s.OnDetect != nil {
			s.OnDetect(Label(ip), o.Failures, len(o.Devices), o.Vias)
		}
	}
	// the threshold in trusted messages: the only way to a write (A3)
	o.Confirmed = true
	if !o.Reported {
		o.Reported = true
		s.tally(ctx, at, 0, 1, 0)
	}
	j := job{ip: ip, timeout: cfg.Timeout, devices: proof.Devices, asked: time.Now(), from: at.Add(-cfg.Window)}
	switch {
	case o.State == "blocked":
	case cfg.Mode == "auto" && s.Blocker != nil:
		if s.queued[key] {
			break
		}
		// the router holds it for the timeout from now: listed as long
		o.Until = max(o.Until, at.Add(cfg.Timeout).UnixMilli())
		if s.enqueue(j) {
			s.queued[key] = true
		} else {
			s.askAgain(ip)
		}
	case !o.InLogs:
		// nothing is blocked, but the routers are asked all the same: audit mode
		// measures what auto mode would do (A14, queue 82)
		s.audit(key, j)
	}
	if err := s.Store.SaveOffender(ctx, *o); err != nil { // at once: the page says why it is blocked
		slog.Warn("ids: offender not stored", "err", err)
		s.dirty[key] = true
	}
}

// injection: router device sent the sign of a line break inside a user name
// - a "login failure" message that ends early (Cut), or a login message
// without the fields RouterOS writes after a real one. The activity log says
// so, at most once an hour for a router. Nothing else follows: every message
// is judged by itself, so whoever sends such names neither blocks an address
// nor switches the router's reports off (ADR-0011; 0.6.3 distrusted the
// router for the window, which let one login hold its blocks back).
func (s *Service) injection(ctx context.Context, device int64, at time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.load(ctx, false)
	if last, ok := s.told[device]; ok && at.Sub(last) < time.Hour {
		return
	}
	s.told[device] = at
	name := "router #" + strconv.FormatInt(device, 10)
	if d, err := s.Store.GetDevice(ctx, nil, device); err == nil {
		name = d.Name
	}
	slog.Warn("ids: pieces of a login message - a line break inside a user name?", "device", name)
	s.Store.LogAt(ctx, nil, s.Store.SitesOfDevices(ctx, []int64{device}), "ids-injection", name,
		"a login message of this router came cut, or without the fields RouterOS writes after a real one (outcome=, src=): "+
			"a line break inside a user name makes RouterOS cut a \"login failure\" message into pieces, and a piece can name any address. "+
			"Such messages are listed at most and never block (ADR-0011)")
}

func add(o *fleet.Offender, device int64, e Event) {
	if !slices.Contains(o.Devices, device) {
		o.Devices = append(o.Devices, device)
	}
	if e.User != "" && !slices.Contains(o.Users, e.User) && len(o.Users) < maxUsers {
		o.Users = append(o.Users, e.User)
	}
	if !slices.Contains(o.Vias, e.Via) {
		o.Vias = append(o.Vias, e.Via)
	}
}

// account: how Mayak logs in to one router.
type account struct {
	source bool // its word counts for a block (Device.IDSSource)
	users  map[string]bool
	vias   map[string]bool // what RouterOS logs for its methods: ssh, rest-api
}

// mine: the login is Mayak's own — one of the accounts it uses on that
// router, over the way it logs in there (s.mu held). The same name on
// another router or over Winbox is somebody else's: "admin" guessed over
// Winbox is counted even where Mayak polls as admin over SSH.
func (s *Service) mine(device int64, e Event) bool {
	if a, ok := s.accounts[device]; ok && a.users[strings.ToLower(e.User)] && a.vias[e.Via] {
		return true
	}
	// the run-as account of a run on this router (REVIEW R5); a run-as
	// login goes over the device's method, so only SSH or the REST API
	return e.User != "" && (e.Via == "ssh" || e.Via == "rest-api") && s.RunAs != nil && s.RunAs(device, e.User)
}

// allowed: why ip is never counted, or "" (s.mu held).
func (s *Service) allowed(ip netip.Addr) string {
	if _, ok := s.learned[ip]; ok {
		return "own"
	}
	return Allowed(ip, s.manual, s.own)
}

// counted: what a failure from ip is counted under (s.mu held). An IPv6
// source is counted under its /64 - a host or a site has the whole network
// to try from, so by address every attempt is a first one (attack review
// A14). Unless that /64 holds an address that is never counted (Mayak's
// own, a router's, a whitelist entry): blocking the network would cut that
// address off, so its neighbours are counted one by one.
func (s *Service) counted(ip netip.Addr) netip.Addr {
	if !ip.Is6() || ip.Is4In6() {
		return ip
	}
	n, err := ip.Prefix(64)
	if err != nil || s.netAllowed(n) {
		return ip
	}
	return n.Addr()
}

// IsNet: the offender is an IPv6 /64, kept under its network address (an
// IPv6 address whose last 64 bits are zero).
func IsNet(ip netip.Addr) bool {
	if !ip.Is6() || ip.Is4In6() {
		return false
	}
	b := ip.As16()
	for _, x := range b[8:] {
		if x != 0 {
			return false
		}
	}
	return true
}

// Label: how an offender is shown - "2001:db8:a:b::/64" for a network.
func Label(ip netip.Addr) string {
	if IsNet(ip) {
		return ip.String() + "/64"
	}
	return ip.String()
}

// netAllowed: n holds an address that is never counted (s.mu held).
func (s *Service) netAllowed(n netip.Prefix) bool {
	for ip := range s.learned {
		if n.Contains(ip) {
			return true
		}
	}
	for ip := range s.own {
		if n.Contains(ip) {
			return true
		}
	}
	for _, p := range s.manual {
		if p.Overlaps(n) {
			return true
		}
	}
	return false
}

// allowedKey: why the offender kept under ip - an address, or the network
// address of a /64 - must not be listed or blocked, or "" (s.mu held).
func (s *Service) allowedKey(ip netip.Addr) string {
	if why := s.allowed(ip); why != "" {
		return why
	}
	if IsNet(ip) && s.netAllowed(netip.PrefixFrom(ip, 64)) {
		return "own"
	}
	return ""
}

// tally counts a new offender for the overview's numbers an hour (s.mu held).
func (s *Service) tally(ctx context.Context, at time.Time, listed, reported, inLogs int) {
	if err := s.Store.CountOffender(ctx, at.UnixMilli(), listed, reported, inLogs); err != nil {
		slog.Warn("ids: offender not counted", "err", err)
	}
}

// autoLimit: the safety stop when no number is set - new blocks an hour for
// a fleet of routers (ADR-0008 "Scale"): 2 a router, never under 20 or over 240.
func autoLimit(routers int) int {
	return min(max(2*routers, 20), 240)
}

// Limit: how many new blocks an hour auto mode writes before its safety
// stop; auto: worked out from the number of routers, not set by hand.
func (s *Service) Limit() (n int, auto bool) {
	if n := s.Config().MaxPerHour; n > 0 {
		return n, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.load(context.Background(), false)
	return autoLimit(s.routers), true
}

// DevicesChanged: the routers, their addresses and accounts are read again
// before they are next needed, not up to a minute later.
func (s *Service) DevicesChanged() {
	s.mu.Lock()
	s.loaded = time.Time{}
	s.mu.Unlock()
}

// load reads the whitelist, the accounts and the addresses again — at most
// once a minute unless forced (s.mu held).
func (s *Service) load(ctx context.Context, force bool) {
	if !force && time.Since(s.loaded) < time.Minute {
		return
	}
	s.loaded = time.Now()
	if s.learned == nil {
		s.learned, s.active, s.dirty, s.queued = map[netip.Addr]time.Time{}, map[string]*fleet.Offender{}, map[string]bool{}, map[string]bool{}
		s.ownOn = map[int64]time.Time{}
		s.told, s.untold = map[int64]time.Time{}, map[string]bool{}
		s.toldLog, s.asking, s.auditing = map[toldKey]time.Time{}, map[askKey]bool{}, map[string]bool{}
		// Mayak's own addresses of the last learnedFor (REVIEW R5)
		if list, err := s.Store.Learned(ctx, time.Now().Add(-learnedFor).UnixMilli()); err == nil {
			for ip, at := range list {
				if a, err := netip.ParseAddr(ip); err == nil {
					s.learned[a] = time.UnixMilli(at)
				}
			}
		}
		if list, err := s.Store.Offenders(ctx, time.Now().UnixMilli()); err == nil {
			for i := range list {
				list[i].Reported = list[i].Confirmed || list[i].InLogs || list[i].State == "blocked"
				s.active[list[i].IP] = &list[i]
			}
		}
		// the safety stop that was on when the server stopped (A14)
		if stored, err := s.Store.StoredSettings(ctx); err == nil {
			var resume, paused int64
			if n, _ := fmt.Sscanf(stored[resumeKey], "%d,%d", &resume, &paused); n == 2 && resume > 0 {
				s.resumeAt, s.pausedAt = time.UnixMilli(resume), time.UnixMilli(paused)
			}
		}
	}
	if list, err := s.Store.Whitelist(ctx); err == nil {
		s.manual = s.manual[:0]
		for _, e := range list {
			if p, err := ParseCIDR(e.CIDR); err == nil { // reads what was stored in a form that covers nothing, too (V8)
				s.manual = append(s.manual, p)
			}
		}
	}
	own := map[netip.Addr]bool{}
	if list, err := s.Store.LoginAccounts(ctx); err == nil {
		s.accounts = map[int64]account{}
		s.routers, s.names = 0, nil
		for _, l := range list {
			if l.Method == "ssh" || l.Method == "rest" {
				s.routers++
			}
			// a REST router is exported over SSH for its backups: both are its
			// own logins (REVIEW R5)
			a := account{source: l.Source, users: map[string]bool{}, vias: map[string]map[string]bool{"ssh": {"ssh": true}, "rest": {"rest-api": true, "ssh": true}}[l.Method]}
			for _, u := range l.Users {
				a.users[u] = true
			}
			s.accounts[l.DeviceID] = a
			// every address the router is known under: its hosts, by name too, and
			// what its interfaces have - a branch managed over a tunnel attacks,
			// or mistypes, from its public one (queue 85, V2)
			for _, h := range append([]string{l.Host, l.Host2}, l.Addrs...) {
				if ip, err := netip.ParseAddr(h); err == nil {
					own[ip.WithZone("").Unmap()] = true
				} else if h != "" {
					s.names = append(s.names, h)
					for _, ip := range s.resolved[h] {
						own[ip] = true
					}
				}
			}
		}
	}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if p, err := netip.ParsePrefix(a.String()); err == nil {
				own[p.Addr().Unmap()] = true
			}
		}
	}
	s.own = own
	if heard, err := s.Store.HeardAll(ctx); err == nil {
		s.ownOn = map[int64]time.Time{}
		for id, h := range heard {
			if h.OwnAt > 0 {
				s.ownOn[id] = time.UnixMilli(h.OwnAt)
			}
		}
	}
	s.sweepAllowed(ctx) // a router was added, or got another address
}

// resolveNames looks up the routers known by name, now and every few
// minutes: their addresses are never counted either. A name that does not
// resolve now keeps the addresses it had.
func (s *Service) resolveNames(ctx context.Context) {
	lookup := s.Lookup
	if lookup == nil {
		lookup = net.DefaultResolver.LookupHost
	}
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	last := map[string]time.Time{}
	for {
		s.mu.Lock()
		s.load(ctx, false)
		names := slices.Clone(s.names)
		s.mu.Unlock()
		changed := false
		for _, n := range names {
			if ctx.Err() != nil {
				return
			}
			if at, ok := last[n]; ok && time.Since(at) < 5*time.Minute {
				continue
			}
			last[n] = time.Now()
			lctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			list, err := lookup(lctx, n)
			cancel()
			if err != nil {
				continue
			}
			var ips []netip.Addr
			for _, a := range list {
				if ip, err := netip.ParseAddr(a); err == nil {
					ips = append(ips, ip.WithZone("").Unmap())
				}
			}
			slices.SortFunc(ips, netip.Addr.Compare)
			s.mu.Lock()
			if !slices.Equal(s.resolved[n], ips) && len(ips) > 0 {
				if s.resolved == nil {
					s.resolved = map[string][]netip.Addr{}
				}
				s.resolved[n], changed = ips, true
			}
			s.mu.Unlock()
		}
		if changed {
			s.Reload(ctx)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// Reload: the whitelist or the devices changed — read them now and forget
// the offenders and counts they now allow; a blocked one is released on the
// routers.
func (s *Service) Reload(ctx context.Context) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.load(ctx, true)
}

// sweepAllowed forgets the offenders that are allowed by now - an address,
// or an IPv6 network with an allowed address in it - and releases the
// blocked ones on the routers (s.mu held).
func (s *Service) sweepAllowed(ctx context.Context) {
	for key := range s.active {
		ip, err := netip.ParseAddr(key)
		if err == nil && s.allowedKey(ip) != "" {
			delete(s.active, key)
			delete(s.dirty, key)
			s.win.Forget(ip)
			s.sure.Forget(ip)
			if err := s.Store.DeleteOffender(ctx, key); err != nil {
				slog.Warn("ids: offender not removed", "err", err)
			}
			if s.Blocker != nil { // by what was sent to the routers, not by the state shown: a block may be on its way, or lost (independent audit I1)
				s.takeOff(ctx, ip)
			}
		}
	}
}

// learnedFor: how long an address Mayak logged in from stays its own
// (never counted, never blocked) after the last such login (REVIEW R5).
const learnedFor = 30 * 24 * time.Hour

// AutoReady says why auto mode may not run now ("" = it may): it needs a
// whitelist (the admins' own networks) and Mayak's own address as the
// routers see it, learned from its logins — the worst outcome of blocking
// is cutting Mayak or its admins off the routers (ADR-0008, REVIEW R5).
func (s *Service) AutoReady(ctx context.Context) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.load(ctx, true)
	switch {
	case len(s.manual) == 0:
		return "auto mode needs a whitelist first: add the networks you manage the routers from (Security → Whitelist)"
	case len(s.learned) == 0:
		return "auto mode needs Mayak's own address as the routers see it, and it is not known yet: it is learned from the routers' \"logged in\" messages of Mayak's accounts (syslog topic account), sent over TCP from the router's own address — a message over UDP can be forged and teaches nothing"
	}
	return ""
}

// Learned: Mayak's addresses as the routers see them (from its own
// logins), shown on the Security page.
func (s *Service) Learned() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.load(context.Background(), false)
	out := []string{}
	for ip := range s.learned {
		out = append(out, ip.String())
	}
	slices.Sort(out)
	return out
}

// Run writes the offenders' new counts every few seconds, forgets the ones
// whose time is over and old counts, and prunes the table every hour.
func (s *Service) Run(ctx context.Context) {
	s.mu.Lock()
	s.life = ctx
	s.mu.Unlock()
	go guard.Loop(ctx, "login watch: routers by name", s.resolveNames)
	go guard.Loop(ctx, "login watch: own addresses", s.learnOwn)
	go guard.Loop(ctx, "login watch: audit", s.auditLoop)
	if s.Blocker != nil {
		s.queue()
		go guard.Loop(ctx, "login watch: writes", s.work)
	}
	tick := time.NewTicker(cmp.Or(s.Every, 5*time.Second))
	defer tick.Stop()
	var pruned, swept time.Time
	do := func(what string, f func()) { guard.Do("login watch: "+what, f) } // one step's error does not end the others (audit D6)
	for {
		select {
		case <-ctx.Done():
			s.flush(context.WithoutCancel(ctx))
			return
		case <-tick.C:
		}
		do("the return to auto", func() { s.resumeDue(ctx) })
		do("counts", func() { s.flush(ctx) })
		do("devices", func() { // a router added, or with a new address: at most a minute later
			s.mu.Lock()
			defer s.mu.Unlock()
			s.load(ctx, false)
		})
		cfg := s.Config()
		s.win.Sweep(time.Now(), cfg.Window)
		s.sure.Sweep(time.Now(), cfg.Window)
		// releases that could not reach a router (offline, paused): tried
		// again on the routers seen online (REVIEW R4)
		if s.Blocker != nil && time.Since(swept) > 10*time.Minute {
			swept = time.Now()
			if ids, err := s.Store.PendingReleaseDevices(ctx); err != nil {
				slog.Warn("ids: pending releases", "err", err)
			} else {
				s.ReleasePending(ids)
			}
		}
		if time.Since(pruned) > time.Hour {
			pruned = time.Now()
			if err := s.Store.PruneOffenders(ctx, time.Now().Add(-30*24*time.Hour).UnixMilli()); err != nil {
				slog.Warn("ids: prune", "err", err)
			}
			if err := s.Store.PruneOffenderHours(ctx, time.Now().Add(-measureKept).UnixMilli()); err != nil {
				slog.Warn("ids: prune", "err", err)
			}
			if err := s.Store.PruneLearned(ctx, time.Now().Add(-learnedFor).UnixMilli()); err != nil {
				slog.Warn("ids: prune", "err", err)
			}
		}
	}
}

func (s *Service) flush(ctx context.Context) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.floodOver(ctx, time.Now())
	now := time.Now().UnixMilli()
	for key := range s.dirty {
		if o := s.active[key]; o != nil {
			if err := s.Store.SaveOffender(ctx, *o); err != nil {
				slog.Warn("ids: offender not stored", "err", err)
				continue
			}
		}
		delete(s.dirty, key)
	}
	for key, o := range s.active {
		if o.Until <= now && !s.dirty[key] {
			delete(s.active, key)
			if ip, err := netip.ParseAddr(key); err == nil {
				s.sure.Rearm(ip, time.Time{}) // as in observe (V3)
			}
		}
	}
	for key := range s.untold {
		if s.active[key] == nil {
			delete(s.untold, key)
		}
	}
}
