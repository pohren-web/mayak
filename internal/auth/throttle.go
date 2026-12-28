package auth

// Login throttling (REVIEW SEC-3): sliding windows of failed sign-ins per
// user name and per client address, checked before any password hashing so a
// flood costs no CPU. In memory: a restart forgives, which is acceptable for a
// single-instance server.

import (
	"net/netip"
	"strings"
	"sync"
	"time"
)

type Throttle struct {
	Window  time.Duration // default 15 min
	PerUser int           // failures per user name within Window (default 5)
	PerIP   int           // failures per client address within Window (default 20)

	mu     sync.Mutex
	byUser map[string][]time.Time
	byIP   map[string][]time.Time
	byDev  map[string][]time.Time // user name + known device (A10, device.go)
	byKey  map[string][]time.Time // Take: checks inside a session (audit D18)
	noted  map[string]time.Time   // FirstRefusal: when a block was last written down
	busy   map[string]int         // Enter: passwords being checked right now (audit D26)
}

// NetKey: the address a failure is counted for - an IPv6 one as its /64: that
// is what one subscriber gets, with addresses to try from without end.
func NetKey(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	if a = a.Unmap().WithZone(""); a.Is6() {
		if p, err := a.Prefix(64); err == nil {
			return p.String()
		}
	}
	return a.String()
}

// Enter is BlockedFrom for a check that is about to begin: until leave is
// called it holds one of the tries, so requests sent at the same time cannot
// pass the limit together (audit D26). Count the failure before leaving.
func (t *Throttle) Enter(user, ip, device string) (leave func(), blocked bool, wait time.Duration) {
	if blocked, wait := t.BlockedFrom(user, ip, device); blocked {
		return func() {}, true, wait
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	since := time.Now().Add(-t.Window)
	name, addr := strings.ToLower(user), NetKey(ip)
	keys := []string{"user:" + name, "ip:" + addr}
	full := len(recent(t.byUser[name], since))+t.busy[keys[0]] >= t.PerUser || len(recent(t.byIP[addr], since))+t.busy[keys[1]] >= t.PerIP
	if device != "" {
		k := devKey(user, device)
		keys = []string{"dev:" + k}
		full = len(recent(t.byDev[k], since))+t.busy[keys[0]] >= t.PerUser
	}
	if full {
		return func() {}, true, time.Second // the checks going on decide
	}
	if t.busy == nil {
		t.busy = map[string]int{}
	}
	for _, k := range keys {
		t.busy[k]++
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			t.mu.Lock()
			defer t.mu.Unlock()
			for _, k := range keys {
				if t.busy[k]--; t.busy[k] <= 0 {
					delete(t.busy, k)
				}
			}
		})
	}, false, 0
}

func NewThrottle() *Throttle {
	return &Throttle{Window: 15 * time.Minute, PerUser: 5, PerIP: 20,
		byUser: map[string][]time.Time{}, byIP: map[string][]time.Time{}}
}

func recent(list []time.Time, since time.Time) []time.Time {
	i := 0
	for i < len(list) && list[i].Before(since) {
		i++
	}
	return list[i:]
}

// Blocked reports whether a sign-in for user from ip must be refused now, and
// when the oldest counted failure leaves the window.
func (t *Throttle) Blocked(user, ip string) (bool, time.Duration) {
	return t.BlockedFrom(user, ip, "")
}

func devKey(user, device string) string { return strings.ToLower(user) + string(rune(0)) + device }

// BlockedFrom is Blocked for a sign-in from a known device of the user
// (device: its id from Service.Device; "" for none). A known device has a
// counter of its own, PerUser failures, and the counters of the name and the
// address do not apply to it (attack review A10).
func (t *Throttle) BlockedFrom(user, ip, device string) (bool, time.Duration) {
	t.mu.Lock()
	defer t.mu.Unlock()
	ip = NetKey(ip)
	now := time.Now()
	since := now.Add(-t.Window)
	if device != "" {
		k := devKey(user, device)
		d := recent(t.byDev[k], since)
		if t.byDev != nil {
			keep(t.byDev, k, d)
		}
		if len(d) >= t.PerUser {
			return true, d[len(d)-t.PerUser].Add(t.Window).Sub(now)
		}
		return false, 0
	}
	user = strings.ToLower(user)
	u := recent(t.byUser[user], since)
	a := recent(t.byIP[ip], since)
	// Only Fail adds entries: a check for a name or address never seen must
	// not, or a spray of new names grows the maps without a bound (attack
	// review A8).
	keep(t.byUser, user, u)
	keep(t.byIP, ip, a)
	var wait time.Duration
	blocked := false
	if len(u) >= t.PerUser {
		blocked, wait = true, u[len(u)-t.PerUser].Add(t.Window).Sub(now)
	}
	if len(a) >= t.PerIP {
		if w := a[len(a)-t.PerIP].Add(t.Window).Sub(now); w > wait {
			wait = w
		}
		blocked = true
	}
	return blocked, wait
}

func keep(m map[string][]time.Time, k string, v []time.Time) {
	if len(v) == 0 {
		delete(m, k)
	} else {
		m[k] = v
	}
}

// FirstRefusal reports whether a refused sign-in is the first one of its block
// within the window - the one worth an activity log entry. A blocked address
// (or, below the address limit, a blocked user name) is written down once per
// window instead of once per request, which a client could send as fast as it
// likes (attack review A8). Call it only when Blocked said so.
func (t *Throttle) FirstRefusal(user, ip string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now()
	since := now.Add(-t.Window)
	ip = NetKey(ip)
	key := "user:" + strings.ToLower(user)
	if len(recent(t.byIP[ip], since)) >= t.PerIP {
		key = "ip:" + ip
	}
	if t.noted == nil {
		t.noted = map[string]time.Time{}
	}
	if at, ok := t.noted[key]; ok && at.After(since) {
		return false
	}
	t.noted[key] = now
	if len(t.noted) > 1000 { // a key exists only for a block, which takes failures; still, drop the old ones
		for k, at := range t.noted {
			if !at.After(since) {
				delete(t.noted, k)
			}
		}
	}
	return true
}

func (t *Throttle) Fail(user, ip string) { t.FailFrom(user, ip, "") }

// FailFrom counts a failed sign-in; from a known device (device != ""), only
// on that device's counter.
func (t *Throttle) FailFrom(user, ip, device string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now()
	if device != "" {
		if t.byDev == nil {
			t.byDev = map[string][]time.Time{}
		}
		k := devKey(user, device)
		t.byDev[k] = append(t.byDev[k], now)
		if len(t.byDev) > 10_000 {
			since := now.Add(-t.Window)
			for k, v := range t.byDev {
				if len(recent(v, since)) == 0 {
					delete(t.byDev, k)
				}
			}
		}
		return
	}
	user, ip = strings.ToLower(user), NetKey(ip)
	t.byUser[user] = append(t.byUser[user], now)
	t.byIP[ip] = append(t.byIP[ip], now)
	if len(t.byUser)+len(t.byIP) > 50_000 { // bound memory under a spray of names
		since := now.Add(-t.Window)
		for k, v := range t.byUser {
			if len(recent(v, since)) == 0 {
				delete(t.byUser, k)
			}
		}
		for k, v := range t.byIP {
			if len(recent(v, since)) == 0 {
				delete(t.byIP, k)
			}
		}
	}
}

// Success forgets the user's failures (not the address's).
func (t *Throttle) Success(user string) { t.SuccessFrom(user, "") }

// SuccessFrom also forgets the failures of the device it came from.
func (t *Throttle) SuccessFrom(user, device string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.byUser, strings.ToLower(user))
	if device != "" && t.byDev != nil {
		delete(t.byDev, devKey(user, device))
	}
}

// Take counts one try for key, before it is checked: tries sent at the same
// time cannot pass the limit together. ok: it may be checked (PerUser within
// Window); first: the first refusal of this block; wait: until the next try.
// A right answer gives the tries back (Untake).
func (t *Throttle) Take(key string) (ok, first bool, wait time.Duration) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.byKey == nil {
		t.byKey = map[string][]time.Time{}
	}
	now := time.Now()
	since := now.Add(-t.Window)
	if len(t.byKey) > 1000 {
		for k, v := range t.byKey {
			if len(recent(v, since)) == 0 {
				delete(t.byKey, k)
			}
		}
	}
	list := recent(t.byKey[key], since)
	if n := len(list) - t.PerUser; n >= 0 {
		if n == 0 { // one more marks the block as told; it does not lengthen it
			t.byKey[key] = append(list, list[len(list)-1])
			return false, true, list[0].Add(t.Window).Sub(now)
		}
		t.byKey[key] = list
		return false, false, list[0].Add(t.Window).Sub(now)
	}
	t.byKey[key] = append(list, now)
	return true, false, 0
}

func (t *Throttle) Untake(key string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.byKey, key)
}
