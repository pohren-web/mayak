package api

// Live traffic (SPEC M3.8): the device page asks every 2 s while it is
// visible; the interface counters are read now and the rates are the
// difference to the previous read. Reads only (the poll's own counter read),
// so any role that sees the device. The router is asked at most once in
// liveMinGap however many people watch it, and at most liveMaxDevices
// routers are watched at once (a wall of open tabs is not a load test).

import (
	"context"
	"net/http"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"mayak/internal/auth"
	"mayak/internal/fleet"
	"mayak/internal/poller"
)

const (
	liveMinGap     = 1500 * time.Millisecond // answered from memory below this
	liveWatchFor   = 10 * time.Second        // a device counts as watched this long after a request
	liveMaxDevices = 20
)

type liveAnswer struct {
	ReadAt     string            `json:"readAt"` // UTC
	Interval   int               `json:"interval"`
	Interfaces []poller.LiveRate `json:"interfaces"`
}

type liveState struct {
	last     atomic.Int64 // unix ns of the last request, by anyone (read without mu)
	mu       sync.Mutex   // held during a read of the router
	readAt   time.Time    // last read of the router
	counters map[string][2]uint64
	answer   liveAnswer
}

type liveWatch struct {
	mu      sync.Mutex
	devices map[int64]*liveState
}

// state of a device, or nil when liveMaxDevices others are watched now.
func (lw *liveWatch) state(id int64, now time.Time) *liveState {
	lw.mu.Lock()
	defer lw.mu.Unlock()
	if lw.devices == nil {
		lw.devices = map[int64]*liveState{}
	}
	watched := 0
	for k, st := range lw.devices {
		if now.Sub(time.Unix(0, st.last.Load())) > liveWatchFor {
			delete(lw.devices, k) // a page closed: its counters are forgotten
			continue
		}
		if k != id {
			watched++
		}
	}
	st, ok := lw.devices[id]
	if !ok {
		if watched >= liveMaxDevices {
			return nil
		}
		st = &liveState{}
		lw.devices[id] = st
	}
	st.last.Store(now.UnixNano())
	return st
}

func (s *Server) liveTraffic(w http.ResponseWriter, r *http.Request, u *auth.User) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	if _, ok := query(w, r); !ok {
		return
	}
	d, err := s.Store.GetDevice(r.Context(), u, id)
	if err != nil {
		s.fail(w, err)
		return
	}
	reader, ok := s.Prober.(poller.TrafficReader)
	if !ok {
		writeError(w, http.StatusNotImplemented, "this provider reads no live traffic")
		return
	}
	t := fleet.TargetOf(d)
	if d.RouterOS != nil {
		t.RouterOS = *d.RouterOS
	}
	switch {
	case s.Live && poller.IsDemo(t):
		writeError(w, http.StatusConflict, "demo device: never contacted in live mode")
		return
	case !d.Enabled:
		writeError(w, http.StatusConflict, "the device is disabled or paused: it is not contacted")
		return
	case d.Method == "snmp":
		writeError(w, http.StatusConflict, "live traffic is not read over SNMP")
		return
	}
	now := time.Now()
	st := s.live.state(id, now)
	if st == nil {
		writeError(w, http.StatusTooManyRequests, "live traffic is shown for at most 20 routers at once; close another device page")
		return
	}
	st.mu.Lock() // one read at a time per router; who waits gets its answer
	defer st.mu.Unlock()
	if !st.readAt.IsZero() && time.Since(st.readAt) < liveMinGap {
		writeJSON(w, http.StatusOK, st.answer)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	c, err := reader.ReadCounters(ctx, t)
	if err != nil {
		writeError(w, http.StatusBadGateway, "the router did not answer: "+err.Error())
		return
	}
	at := time.Now()
	rates := poller.LiveRates(st.counters, c, at.Sub(st.readAt))
	if st.readAt.IsZero() || at.Sub(st.readAt) > liveWatchFor { // too long ago to be a live rate
		rates = poller.LiveRates(nil, c, 0)
	}
	sort.Slice(rates, func(i, j int) bool { return rates[i].Name < rates[j].Name })
	st.counters, st.readAt = c, at
	st.answer = liveAnswer{ReadAt: at.UTC().Format(time.DateTime), Interval: 2, Interfaces: rates}
	writeJSON(w, http.StatusOK, st.answer)
}
