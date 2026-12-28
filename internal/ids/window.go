package ids

import (
	"net/netip"
	"slices"
	"sync"
	"time"
)

// Window counts the login failures of each source address over the whole
// fleet in a sliding window (SPEC M9.4: 5 in 10 minutes by default). It
// trips once per burst: when an address reaches the threshold; a source
// that keeps failing trips again after its count fell under it, or after
// Rearm - nothing came of the last time.
type Window struct {
	mu     sync.Mutex
	hits   map[netip.Addr][]hit
	tipped map[netip.Addr]bool
	retry  map[netip.Addr]time.Time // tipped ones that may trip once more, from then on (Rearm)
	max    int                      // tests: fewer than maxSources
}

type hit struct {
	at        time.Time
	device    int64
	user, via string
}

// Burst: what the window knows of one address when it trips.
type Burst struct {
	Failures int
	Devices  []int64  // in the order they were hit
	Users    []string // the names tried, in order
	Vias     []string // the services
}

// Add counts one failure; it returns the burst when the address reaches
// threshold failures within span.
func (w *Window) Add(ip netip.Addr, device int64, user, via string, at time.Time, threshold int, span time.Duration) (Burst, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.hits == nil {
		w.hits, w.tipped, w.retry = map[netip.Addr][]hit{}, map[netip.Addr]bool{}, map[netip.Addr]time.Time{}
	}
	if _, known := w.hits[ip]; !known {
		w.room()
	}
	list := append(fresh(w.hits[ip], at, span), hit{at, device, user, via})
	if len(list) > 4*threshold { // enough to know; a flood does not grow memory
		list = list[len(list)-4*threshold:]
	}
	w.hits[ip] = list
	if len(list) < threshold {
		w.tipped[ip] = false
		delete(w.retry, ip)
		return Burst{}, false
	}
	if from, ok := w.retry[ip]; w.tipped[ip] && (!ok || at.Before(from)) {
		return Burst{}, false
	}
	w.tipped[ip] = true
	delete(w.retry, ip)
	b := Burst{Failures: len(list), Devices: []int64{}, Users: []string{}, Vias: []string{}}
	for _, h := range list {
		if !slices.Contains(b.Devices, h.device) {
			b.Devices = append(b.Devices, h.device)
		}
		if h.user != "" && !slices.Contains(b.Users, h.user) {
			b.Users = append(b.Users, h.user)
		}
		if !slices.Contains(b.Vias, h.via) {
			b.Vias = append(b.Vias, h.via)
		}
	}
	return b, true
}

// Sweep drops the addresses with no failure within span (called now and
// then, so a scan from many addresses does not stay in memory).
func (w *Window) Sweep(now time.Time, span time.Duration) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for ip, list := range w.hits {
		if list = fresh(list, now, span); len(list) == 0 {
			delete(w.hits, ip)
			delete(w.tipped, ip)
			delete(w.retry, ip)
		} else {
			w.hits[ip] = list
		}
	}
}

// Forget drops an address (whitelisted or released by hand).
func (w *Window) Forget(ip netip.Addr) {
	w.mu.Lock()
	defer w.mu.Unlock()
	delete(w.hits, ip)
	delete(w.tipped, ip)
	delete(w.retry, ip)
}

// Rearm lets an address that tripped trip once more with its first failure
// from then on, though its count never fell under the threshold (queue 85,
// V3: who failed without a pause was looked at once, whatever came of it).
func (w *Window) Rearm(ip netip.Addr, from time.Time) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.tipped[ip] {
		w.retry[ip] = from
	}
}

// RearmAll: Rearm of every address.
func (w *Window) RearmAll(from time.Time) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for ip, on := range w.tipped {
		if on {
			w.retry[ip] = from
		}
	}
}

func fresh(list []hit, now time.Time, span time.Duration) []hit {
	i := 0
	for i < len(list) && now.Sub(list[i].at) >= span {
		i++
	}
	return list[i:]
}
