package api

import (
	"net/netip"
	"slices"
	"sync"
	"time"
)

// Attacks on Mayak's own sign-in (queue 35): one address that fails to sign
// in auth.alert_failures times within signInWindow is told to the webhooks
// (event auth.failed) once per window. Kept in memory: a restart forgets
// the counts, as the sign-in throttle does.
const signInWindow = 15 * time.Minute

type signInWatch struct {
	mu   sync.Mutex
	by   map[string]*signInTries
	now  func() time.Time
	last time.Time // the last sweep of old addresses
}

type signInTries struct {
	at       []time.Time
	accounts []string // existing accounts tried, at most 5
	unknown  int      // tries with a name no account has (never told: it may be a password typed in the wrong field)
	told     time.Time
}

// fail counts a failed sign-in; it returns the tries to tell, or nil.
func (w *signInWatch) fail(ip, account string, known bool, threshold int) *signInTries {
	if threshold <= 0 || ip == "" {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	now := time.Now()
	if w.now != nil {
		now = w.now()
	}
	if w.by == nil {
		w.by = map[string]*signInTries{}
	}
	if now.Sub(w.last) > signInWindow { // forget addresses that went quiet
		for k, t := range w.by {
			if len(t.at) == 0 || now.Sub(t.at[len(t.at)-1]) > signInWindow {
				delete(w.by, k)
			}
		}
		w.last = now
	}
	t := w.by[ip]
	if t == nil {
		t = &signInTries{}
		w.by[ip] = t
	}
	keep := t.at[:0]
	for _, a := range t.at {
		if now.Sub(a) <= signInWindow {
			keep = append(keep, a)
		}
	}
	t.at = append(keep, now)
	if len(t.at) > 1000 {
		t.at = t.at[len(t.at)-1000:]
	}
	if known {
		if !slices.Contains(t.accounts, account) && len(t.accounts) < 5 {
			t.accounts = append(t.accounts, account)
		}
	} else {
		t.unknown++
	}
	if len(t.at) < threshold || (!t.told.IsZero() && now.Sub(t.told) <= signInWindow) {
		return nil
	}
	t.told = now
	c := *t
	c.at = slices.Clone(t.at)
	c.accounts = slices.Clone(t.accounts)
	t.accounts, t.unknown = nil, 0
	return &c
}

// signInFailed: one failed sign-in to Mayak, for the webhooks (queue 35).
// account is the name tried; known says whether such an account exists.
func (s *Server) signInFailed(ip, account string, known bool) {
	if s.Notify == nil || s.Settings == nil {
		return
	}
	t := s.signIns.fail(ip, account, known, s.Settings.Int("auth.alert_failures"))
	if t == nil {
		return
	}
	country := ""
	if a, err := netip.ParseAddr(ip); err == nil {
		country = s.GeoIP.Country(a)
	}
	s.Notify.SignInAttack(ip, country, len(t.at), t.accounts, t.unknown)
}
