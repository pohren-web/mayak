package poller

// Live traffic of a simulated router (SPEC M3.8): its ports run at the rates
// the poll shows for them (Probe), the counters grow by them between two
// reads. Kept apart from Probe so that a page open on a device does not
// change what the poll measures.

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sync"
	"time"

	"mayak/internal/fleet"
)

type mockCounters struct {
	at time.Time
	c  map[string][2]uint64
}

var mockLive sync.Map // device id -> mockCounters

func (Mock) ReadCounters(_ context.Context, t fleet.Target) (map[string][2]uint64, error) {
	first := t.Host
	if t.First != "" {
		first = t.First
	}
	seed := fnv1a32(fmt.Sprintf("%d:%s", t.ID, first))
	if hasTag(t, "sim-down-"+t.Host) || seed%17 == 0 || mockCut(t.ID) {
		return nil, errors.New("simulated: no response")
	}
	if booted, rebooted := mockBooted(t.ID); rebooted && booted < 5*time.Second {
		return nil, errors.New("simulated: rebooting")
	}
	b := mockBoards[pickIdx(len(mockBoards), int64(seed))]
	running := int(math.Max(1, math.Round(float64(b.ports)*0.4)))
	now := time.Now()
	ms, s := now.UnixMilli(), float64(seed)
	rates := map[string][2]float64{"bridge-local": {0, 0}}
	for i := 1; i <= b.ports; i++ {
		name := fmt.Sprintf("ether%d", i)
		if b.ports > 8 && i > b.ports-2 {
			name = fmt.Sprintf("sfp-sfpplus%d", i-(b.ports-2))
		}
		up := i <= running && !(i == 1 && hasTag(t, "sim-uplink-down"))
		if !up {
			rates[name] = [2]float64{0, 0}
			continue
		}
		si := s + float64(i)
		rx, tx := wobble(2e6, 4e6, si, ms), wobble(1e6, 3e6, si, ms)
		if i == 1 && !hasTag(t, "sim-no-wan") {
			rx, tx = rx+2e5, tx+5e4
		}
		rates[name] = [2]float64{rx, tx}
	}
	if hasTag(t, "sim-lte") || hasTag(t, "sim-lte-weak") { // the modem of Probe (SPEC M4.8)
		rates["lte1"] = [2]float64{wobble(3e6, 2e6, s+40, ms), wobble(5e5, 3e5, s+41, ms)}
	}
	prev, had := mockLive.Load(t.ID)
	next := mockCounters{at: now, c: map[string][2]uint64{}}
	for name, r := range rates {
		c := [2]uint64{uint64(seed % 1e6 * 1000), uint64(seed % 1e6 * 500)}
		if had {
			p := prev.(mockCounters)
			if pc, ok := p.c[name]; ok {
				dt := now.Sub(p.at).Seconds()
				c = [2]uint64{pc[0] + uint64(r[0]*dt/8), pc[1] + uint64(r[1]*dt/8)}
			}
		}
		next.c[name] = c
	}
	mockLive.Store(t.ID, next)
	out := make(map[string][2]uint64, len(next.c))
	for k, v := range next.c {
		out[k] = v
	}
	return out, nil
}
