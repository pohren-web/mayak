package poller

// Live traffic (SPEC M3.8): while a device page is open, the interface
// counters are read every 2 s and the rates are the difference of two reads.
// The same reads the poll makes for its own rates (`/interface print stats`
// over SSH, GET /interface over REST: checked for no trace on a CHR), over
// the device's polling session: no new login, nothing written.

import (
	"context"
	"errors"
	"time"

	"mayak/internal/fleet"
	"mayak/internal/routeros"
)

// TrafficReader reads the byte counters of a device's interfaces now:
// name -> {rx, tx}.
type TrafficReader interface {
	ReadCounters(ctx context.Context, t fleet.Target) (map[string][2]uint64, error)
}

// LiveRate is one interface's rate between two reads; nil until two reads
// are known, or when a counter went back (a reset, a reboot).
type LiveRate struct {
	Name  string   `json:"name"`
	RxBps *float64 `json:"rx_bps"`
	TxBps *float64 `json:"tx_bps"`
}

// LiveRates: the rates of every interface of cur, from prev read dt ago.
func LiveRates(prev, cur map[string][2]uint64, dt time.Duration) []LiveRate {
	out := make([]LiveRate, 0, len(cur))
	secs := dt.Seconds()
	for name, c := range cur {
		r := LiveRate{Name: name}
		if p, ok := prev[name]; ok && secs > 0 && c[0] >= p[0] && c[1] >= p[1] {
			rx, tx := float64(c[0]-p[0])*8/secs, float64(c[1]-p[1])*8/secs
			r.RxBps, r.TxBps = &rx, &tx
		}
		out = append(out, r)
	}
	return out
}

// ReadCounters reads a live device's interface counters (not a demo device,
// not SNMP).
func (l *Live) ReadCounters(ctx context.Context, t fleet.Target) (map[string][2]uint64, error) {
	if IsDemo(t) {
		return nil, errors.New("demo device: never contacted in live mode")
	}
	if t.Method == "snmp" {
		return nil, errors.New("live traffic is not read over SNMP")
	}
	if unpinnedSecond(t) {
		return nil, errUnpinnedSecond
	}
	as, err := l.proofOf(t)
	if err != nil {
		return nil, err
	}
	if t.Method == "rest" {
		return countersREST(ctx, l.restClient(t, as))
	}
	c := l.session(t, as)
	run := refusing(l.extrasOf(t.ID), t.RouterOS, func(cmd string) (string, error) { return c.Run(ctx, cmd) })
	return countersSSH(run)
}

func countersSSH(run func(string) (string, error)) (map[string][2]uint64, error) {
	out, err := run(":put [/interface print stats as-value]")
	if err != nil {
		return nil, err
	}
	return routeros.Counters(routeros.ParseAsValue(out)), nil
}

func countersREST(ctx context.Context, c *routeros.REST) (map[string][2]uint64, error) {
	var recs []routeros.Record
	if err := c.Get(ctx, "/interface?.proplist=name,rx-byte,tx-byte", &recs); err != nil {
		return nil, err
	}
	return routeros.Counters(recs), nil
}
