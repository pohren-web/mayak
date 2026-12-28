// Package vpnwatch counts the VPN logins a router refused (queue 164, SPEC
// M9.4), as its log tells them. It only shows and tells: nothing is blocked
// and no router is written to or asked. RouterOS writes such a refusal in
// another way than a failed login to the router itself, with the account but
// without the address (seen on a CHR 7.24.4, test/chr/old-vpn.test.js):
//
//	pptp,info       TCP connection established from 192.0.2.7
//	pptp,ppp,error  <2>: user anna authentication failed
//
// The address is taken from the line before, when only one address knocked
// within a few seconds; else it is not said. A client chooses its user name
// and may put a line break in it (ADR-0011): what is counted here is a hint
// for a person, never a ground for a block.
package vpnwatch

import (
	"context"
	"log/slog"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"mayak/internal/fleet"
)

const (
	// Window: failures within it are counted together for the webhooks.
	Window = 15 * time.Minute
	// quiet: after this long without a failure the next attack is told anew.
	quiet = time.Hour
	// knock: a connection this long before a refusal may be the one refused.
	knock   = 15 * time.Second
	nameMax = 64
	keep    = 30 * 24 * time.Hour
)

var (
	refusedRe = regexp.MustCompile(`^(?:<[^>]*>: )?user (.*) authentication failed(?: - .*)?$`)
	knockRe   = regexp.MustCompile(`^(?:TCP connection established|first L2TP UDP packet received) from (\S+)$`)
	kinds     = []string{"pptp", "l2tp", "sstp", "ovpn", "pppoe"}
)

// Refused reads one line of a router's log: a refused PPP login.
func Refused(topics, message string) (kind, name string, ok bool) {
	t := strings.Split(topics, ",")
	if !slices.Contains(t, "ppp") || !slices.Contains(t, "error") {
		return "", "", false
	}
	m := refusedRe.FindStringSubmatch(strings.TrimSpace(message))
	if m == nil {
		return "", "", false
	}
	kind, name = "ppp", m[1]
	for _, k := range kinds {
		if slices.Contains(t, k) {
			kind = k
			break
		}
	}
	if len(name) > nameMax {
		name = strings.ToValidUTF8(name[:nameMax], "") + "…"
	}
	return kind, name, true
}

// knocked: the address of a VPN connection that was just opened.
func knocked(message string) (string, bool) {
	m := knockRe.FindStringSubmatch(strings.TrimSpace(message))
	if m == nil {
		return "", false
	}
	a, err := netip.ParseAddr(m[1])
	if err != nil {
		return "", false
	}
	return a.Unmap().String(), true
}

// Attack: so many refusals within Window on one router.
type Attack struct {
	DeviceID int64
	Failures int
	Names    int    // different accounts tried
	Address  string // "" = not known, or several
}

type Service struct {
	Store     *fleet.Store
	Threshold func() int // refusals within Window; 0 = the webhooks are not told
	OnAttack  func(Attack)

	mu     sync.Mutex
	by     map[int64]*router
	pruned time.Time
}

type router struct {
	knocks []knockAt
	tries  []try
	told   bool
}

type knockAt struct {
	at   time.Time
	addr string
}

type try struct {
	at         time.Time
	name, addr string
}

// Observe reads lines of known routers, oldest first.
func (s *Service) Observe(ctx context.Context, rows []fleet.LogRow) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.by == nil {
		s.by = map[int64]*router{}
	}
	for _, row := range rows {
		if row.DeviceID == nil || row.Topics == nil {
			continue
		}
		id, at := *row.DeviceID, time.UnixMilli(row.TS)
		if addr, ok := knocked(row.Message); ok {
			r := s.of(id)
			r.knocks = append(r.knocks[max(0, len(r.knocks)-99):], knockAt{at, addr})
			continue
		}
		kind, name, ok := Refused(*row.Topics, row.Message)
		if !ok {
			continue
		}
		r := s.of(id)
		addr := r.from(at)
		if err := s.Store.AddVPNFailure(ctx, id, at, kind, name, addr); err != nil {
			slog.Warn("vpn logins: not stored", "err", err)
		}
		s.count(id, r, try{at, name, addr})
	}
	if now := time.Now(); now.Sub(s.pruned) > time.Hour {
		s.pruned = now
		if err := s.Store.PruneVPNFailures(ctx, now.Add(-keep)); err != nil {
			slog.Warn("vpn logins: old ones not removed", "err", err)
		}
	}
}

func (s *Service) of(id int64) *router {
	r := s.by[id]
	if r == nil {
		r = &router{}
		s.by[id] = r
	}
	return r
}

// from: the one address that knocked just before; "" when several did.
func (r *router) from(at time.Time) string {
	addr := ""
	for _, k := range r.knocks {
		if d := at.Sub(k.at); d < 0 || d > knock {
			continue
		}
		if addr != "" && addr != k.addr {
			return ""
		}
		addr = k.addr
	}
	return addr
}

func (s *Service) count(id int64, r *router, t try) {
	if n := len(r.tries); n > 0 && t.at.Sub(r.tries[n-1].at) > quiet {
		r.told = false
	}
	r.tries = slices.DeleteFunc(r.tries, func(x try) bool { return t.at.Sub(x.at) > Window })
	r.tries = append(r.tries[max(0, len(r.tries)-999):], t)
	limit := s.Threshold()
	if limit <= 0 || r.told || len(r.tries) < limit || s.OnAttack == nil {
		return
	}
	r.told = true
	a := Attack{DeviceID: id, Failures: len(r.tries), Address: t.addr}
	names := map[string]bool{}
	for _, x := range r.tries {
		names[x.name] = true
		if x.addr != a.Address {
			a.Address = ""
		}
	}
	a.Names = len(names)
	s.OnAttack(a)
}
