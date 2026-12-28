// Package alerts watches the polled metrics against their thresholds (SPEC
// M3.7): an alert fires after N samples in a row above the limit and
// recovers after N samples in a row at or under it — one spike or one dip
// tells nothing. The limits are the global ones (Settings page) unless the
// device has its own; 0 switches one off. An alert that fired is kept in the
// database until it recovers, so a restart neither repeats it nor forgets to
// tell the recovery. Only online polls are samples.
package alerts

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"math"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"mayak/internal/fleet"
	"mayak/internal/poller"
)

// Limits: the global thresholds and how many samples in a row count.
type Limits struct {
	Values  map[string]int // metric -> limit, 0 = off
	Samples int
	// Lists: address list -> the entries at or above which it is an alert
	// (SPEC M17.6); judged at every count (every few minutes), not N in a row
	Lists map[string]int
	// Links: the routers ping out of their uplinks (SPEC M16.3)
	Links bool
}

// ListPrefix: the metric name of an address list's count ("addrlist:ddos").
const ListPrefix = fleet.ListPrefix

type Watcher struct {
	Store  *fleet.Store
	Pub    poller.Publisher
	Limits func() Limits

	mu     sync.Mutex
	loaded bool
	state  map[key]*run
	links  map[key][]fleet.LinkProbe // device and interface -> its last probes that were answered
}

type key struct {
	device int64
	metric string
}

// run: the samples in a row on the other side of the limit, and whether the
// alert is on.
type run struct {
	n     int
	fired bool
	seen  time.Time // of an uplink's: when it was last measured, or read from the database
}

func (w *Watcher) load(ctx context.Context) {
	if w.loaded {
		return
	}
	w.state = map[key]*run{}
	active, err := w.Store.Alerts(ctx)
	if err != nil {
		slog.Warn("alerts: the active ones not read", "err", err)
		return // tried again at the next sample
	}
	for _, a := range active {
		w.state[key{a.DeviceID, a.Metric}] = &run{fired: true, seen: now()}
	}
	w.loaded = true
}

// Limit: the device's own limit, else the global one; 0 = off.
func Limit(t fleet.Target, global map[string]int, metric string) int {
	if v, ok := t.Thresholds[metric]; ok {
		return v
	}
	return global[metric]
}

func value(snap fleet.Snapshot, metric string) *float64 {
	switch metric {
	case "cpu":
		return snap.CPU
	case "memory":
		return snap.Memory
	case "temperature":
		return snap.Temperature
	}
	return nil
}

// Observe takes one recorded poll (poller.Poller.Watch).
func (w *Watcher) Observe(ctx context.Context, t fleet.Target, snap fleet.Snapshot) {
	if snap.Status != "online" {
		return
	}
	lim := w.Limits()
	samples := max(lim.Samples, 1)
	w.mu.Lock()
	defer w.mu.Unlock()
	w.load(ctx)
	if w.state == nil {
		return
	}
	for _, m := range fleet.AlertMetrics {
		limit, v := Limit(t, lim.Values, m.Name), value(snap, m.Name)
		w.judge(ctx, t, m.Name, v, limit, v != nil && *v > float64(limit), samples)
	}
	w.observeLists(ctx, t, snap, fleet.ListLimits(t.Thresholds, lim.Lists))
	w.observeState(ctx, t, snap, lim.Values, samples)
	w.endLinks(ctx, t, snap, lim)
}

// observeState: the state of the router itself (queue 63, 65). Free storage
// comes with every poll and is judged like the metrics, N in a row; the
// clock, the bad blocks and the pools are read every few minutes and judged
// at once.
func (w *Watcher) observeState(ctx context.Context, t fleet.Target, snap fleet.Snapshot, global map[string]int, samples int) {
	if s := snap.Storage; s != nil {
		limit, free := Limit(t, global, "storage"), float64(s.Free/1024)
		w.judge(ctx, t, "storage", &free, limit, free < float64(limit), samples)
		if s.BadBlocks != nil {
			limit := Limit(t, global, "bad-blocks")
			w.judge(ctx, t, "bad-blocks", s.BadBlocks, limit, *s.BadBlocks > float64(limit), 1)
		}
	}
	if c := snap.Clock; c != nil && c.Offset != nil {
		limit, off := Limit(t, global, "clock"), float64(*c.Offset)
		w.judge(ctx, t, "clock", &off, limit, math.Abs(off) > float64(limit), 1)
	}
	if snap.Pools == nil {
		return
	}
	limit, there := Limit(t, global, "pool"), map[string]bool{}
	for _, p := range snap.Pools {
		used := float64(p.Percent())
		there[fleet.PoolPrefix+p.Name] = true
		w.judge(ctx, t, fleet.PoolPrefix+p.Name, &used, limit, used >= float64(limit), 1)
	}
	for k, r := range w.state {
		if k.device == t.ID && strings.HasPrefix(k.metric, fleet.PoolPrefix) && !there[k.metric] {
			if r.fired {
				w.recover(ctx, t, k.metric, nil, limit, "no DHCP server uses the pool any more")
			}
			delete(w.state, k)
		}
	}
}

// judge one reading: over the limit (or not) for samples in a row.
func (w *Watcher) judge(ctx context.Context, t fleet.Target, metric string, v *float64, limit int, over bool, samples int) {
	k := key{t.ID, metric}
	r := w.state[k]
	if r == nil {
		r = &run{}
		w.state[k] = r
	}
	switch {
	case limit <= 0: // switched off: an open alert ends now
		if r.fired {
			w.recover(ctx, t, metric, v, limit, "the threshold was switched off")
		}
		*r = run{}
	case v == nil: // not read this time: no sample
	case over == r.fired: // on the same side as before: the run starts again
		r.n = 0
	default:
		if r.n++; r.n < samples {
			return
		}
		*r = run{fired: over}
		if over {
			w.fire(ctx, t, metric, *v, limit, samples)
		} else {
			w.recover(ctx, t, metric, v, limit, "")
		}
	}
}

// observeLists: an address list at or above its limit (the device's own, else
// the global one) is an alert at once
// (a count every few minutes is not a noisy sample); under it again, the
// alert ends. A list no longer named ends its alert too.
func (w *Watcher) observeLists(ctx context.Context, t fleet.Target, snap fleet.Snapshot, limits map[string]int) {
	for k, r := range w.state {
		name, isList := strings.CutPrefix(k.metric, ListPrefix)
		if k.device != t.ID || !isList || !r.fired {
			continue
		}
		if _, ok := limits[name]; !ok {
			w.recover(ctx, t, k.metric, nil, 0, "the list is no longer counted")
			delete(w.state, k)
		}
	}
	if snap.AddressLists == nil {
		return
	}
	for name, limit := range limits {
		n, ok := snap.AddressLists[name]
		if !ok {
			continue
		}
		k := key{t.ID, ListPrefix + name}
		r := w.state[k]
		if r == nil {
			r = &run{}
			w.state[k] = r
		}
		v := float64(n)
		switch {
		case !r.fired && n >= limit:
			r.fired = true
			w.fire(ctx, t, k.metric, v, limit, 1)
		case r.fired && n < limit:
			r.fired = false
			w.recover(ctx, t, k.metric, &v, limit, "")
		}
	}
}

// linkUnseen: an uplink's alert ends when the uplink was not measured this
// long (it is down, the provider is silent, the router may not ping): what
// it says is old by then, and those states are told on their own.
const linkUnseen = time.Hour

var now = time.Now // the tests' clock

// ObserveLinks takes one round of a router's uplink probes (SPEC M16.3,
// poller.Poller.WatchLinks). Judged are the last N probes together (N: the
// samples in a row of the settings): one probe is a few requests, and with
// a lost one or two of them it says little. Over the limit it is an alert;
// it ends after N probes in a row at which it was not. A probe nobody
// answered is not judged - that is told as uplink.silent -, and the count
// starts again after it.
func (w *Watcher) ObserveLinks(ctx context.Context, t fleet.Target, probes map[string]fleet.LinkProbe) {
	lim := w.Limits()
	n := max(lim.Samples, 1)
	w.mu.Lock()
	defer w.mu.Unlock()
	w.load(ctx)
	if w.state == nil {
		return
	}
	if w.links == nil {
		w.links = map[key][]fleet.LinkProbe{}
	}
	for k := range w.links {
		if p, probed := probes[k.metric]; k.device == t.ID && (!probed || p.State == "silent") {
			delete(w.links, k)
		}
	}
	for iface, p := range probes {
		if p.State != "answers" || p.Sent == nil || p.Received == nil || *p.Sent == 0 {
			continue
		}
		k := key{t.ID, iface}
		last := append(w.links[k], p)
		if len(last) > n {
			last = last[len(last)-n:]
		}
		w.links[k] = last
		values := linkValues(last)
		for _, m := range fleet.LinkMetrics {
			w.judgeLink(ctx, t, m.Name+":"+iface, p.Comment, values[m.Name], Limit(t, lim.Values, m.Name), len(last), n)
		}
	}
}

// linkValues: loss, delay and jitter over the probes together.
func linkValues(probes []fleet.LinkProbe) map[string]*float64 {
	var sent, received, replies, pairs int
	var rtt, jitter float64
	for _, p := range probes {
		sent, received = sent+*p.Sent, received+*p.Received
		if p.RTT != nil {
			rtt, replies = rtt+*p.RTT*float64(*p.Received), replies+*p.Received
		}
		if p.Jitter != nil {
			jitter, pairs = jitter+*p.Jitter*float64(p.Pairs), pairs+p.Pairs
		}
	}
	out := map[string]*float64{}
	put := func(metric string, sum float64, n int) {
		if n > 0 {
			v := math.Round(10*sum/float64(n)) / 10
			out[metric] = &v
		}
	}
	put("uplink-loss", 100*float64(sent-received), sent)
	put("uplink-rtt", rtt, replies)
	put("uplink-jitter", jitter, pairs)
	return out
}

// judgeLink: v over the last `have` probes, `want` of which it takes. A
// limit that is off ends its alert at the next poll (endLinks).
func (w *Watcher) judgeLink(ctx context.Context, t fleet.Target, metric, comment string, v *float64, limit, have, want int) {
	if limit <= 0 {
		return
	}
	k := key{t.ID, metric}
	r := w.state[k]
	if r == nil {
		r = &run{}
		w.state[k] = r
	}
	r.seen = now()
	switch over := v != nil && *v > float64(limit); {
	case v == nil: // the router did not tell it
	case !r.fired:
		if over && have >= want {
			r.fired, r.n = true, 0
			w.fire(ctx, t, metric, *v, limit, want, link(metric, comment))
		}
	case over:
		r.n = 0
	default:
		if r.n++; r.n >= want {
			r.fired, r.n = false, 0
			w.recover(ctx, t, metric, v, limit, "", link(metric, comment))
		}
	}
}

// link: what an uplink's event says besides the metric.
func link(metric, comment string) map[string]any {
	_, iface, _ := fleet.LinkMetric(metric)
	return map[string]any{"interface": iface, "comment": comment}
}

// endLinks ends the alerts of uplinks that are none any more, are switched
// off, or are not measured, and those of a limit that is off.
func (w *Watcher) endLinks(ctx context.Context, t fleet.Target, snap fleet.Snapshot, lim Limits) {
	for k, r := range w.state {
		if k.device != t.ID {
			continue
		}
		metric, name, isLink := fleet.LinkMetric(k.metric)
		if !isLink {
			continue
		}
		why, comment := "", ""
		if snap.Interfaces != nil {
			i := slices.IndexFunc(snap.Interfaces, func(i fleet.IfaceSnap) bool { return i.Name == name })
			if i >= 0 {
				comment = snap.Interfaces[i].Comment
			}
			switch {
			case i < 0:
				why = "the interface is gone"
			case !snap.Interfaces[i].Uplink:
				why = "the interface is no uplink any more"
			case snap.Interfaces[i].Disabled:
				why = "the interface was switched off on the router"
			}
		}
		switch {
		case !lim.Links || t.Method == "snmp":
			why = "the uplinks are not pinged any more"
		case Limit(t, lim.Values, metric) <= 0:
			why = "the threshold was switched off"
		case why == "" && now().Sub(r.seen) > linkUnseen:
			why = "not measured for an hour"
		}
		if why == "" {
			continue
		}
		if r.fired {
			w.recover(ctx, t, k.metric, nil, 0, why, link(k.metric, comment))
		}
		delete(w.state, k)
		delete(w.links, key{t.ID, name})
	}
}

// fire and recover: more goes into the event as it is.
func (w *Watcher) fire(ctx context.Context, t fleet.Target, metric string, v float64, limit, samples int, more ...map[string]any) {
	if err := w.Store.SetAlert(ctx, t.ID, metric, v, limit); err != nil {
		slog.Warn("alerts: not stored", "device", t.Name, "metric", metric, "err", err)
	}
	p := map[string]any{"type": "metric-alert", "deviceId": t.ID, "metric": metric, "state": "exceeded",
		"value": v, "threshold": limit, "samples": samples}
	for _, m := range more {
		maps.Copy(p, m)
	}
	w.publish(t, p)
}

func (w *Watcher) recover(ctx context.Context, t fleet.Target, metric string, v *float64, limit int, why string, more ...map[string]any) {
	if err := w.Store.ClearAlert(ctx, t.ID, metric); err != nil {
		slog.Warn("alerts: not cleared", "device", t.Name, "metric", metric, "err", err)
	}
	p := map[string]any{"type": "metric-alert", "deviceId": t.ID, "metric": metric, "state": "recovered", "threshold": limit}
	if v != nil {
		p["value"] = *v
	}
	if why != "" {
		p["reason"] = why
	}
	for _, m := range more {
		maps.Copy(p, m)
	}
	w.publish(t, p)
}

func (w *Watcher) publish(t fleet.Target, payload map[string]any) {
	if w.Pub != nil {
		w.Pub.Publish(poller.Event{SiteID: t.SiteID, Payload: payload})
	}
}

// Describe: "CPU 95 %" — for summaries.
func Describe(metric string, v any) string {
	if name, ok := strings.CutPrefix(metric, ListPrefix); ok {
		if f, ok := v.(float64); ok {
			return fmt.Sprintf("address list %s: %.0f entries", name, f)
		}
		return "address list " + name
	}
	f, known := v.(float64)
	if name, ok := strings.CutPrefix(metric, fleet.PoolPrefix); ok {
		if known {
			return fmt.Sprintf("DHCP pool %s: %.0f %% in use", name, f)
		}
		return "DHCP pool " + name
	}
	if name, iface, ok := fleet.LinkMetric(metric); ok {
		for _, m := range fleet.LinkMetrics {
			if m.Name == name && known {
				return fmt.Sprintf("uplink %s: %s %s %s", iface, m.Label, strconv.FormatFloat(f, 'f', -1, 64), m.Unit)
			}
			if m.Name == name {
				return fmt.Sprintf("uplink %s: %s", iface, m.Label)
			}
		}
	}
	for _, m := range fleet.StateMetrics {
		if m.Name != metric {
			continue
		}
		switch {
		case !known && metric == "clock":
			return "clock"
		case !known:
			return m.Label
		case metric == "clock" && f < 0:
			return fmt.Sprintf("clock %.0f s behind", -f)
		case metric == "clock":
			return fmt.Sprintf("clock %.0f s ahead", f)
		}
		return fmt.Sprintf("%s %s %s", m.Label, strconv.FormatFloat(f, 'f', -1, 64), m.Unit)
	}
	for _, m := range fleet.AlertMetrics {
		if m.Name == metric {
			if f, ok := v.(float64); ok {
				return fmt.Sprintf("%s %.0f %s", m.Label, f, m.Unit)
			}
			return m.Label
		}
	}
	return metric
}

// Unit of a metric ("%", "°C").
func Unit(metric string) string {
	if strings.HasPrefix(metric, ListPrefix) {
		return "entries"
	}
	if strings.HasPrefix(metric, fleet.PoolPrefix) {
		return "%"
	}
	if name, _, ok := fleet.LinkMetric(metric); ok {
		for _, m := range fleet.LinkMetrics {
			if m.Name == name {
				return m.Unit
			}
		}
	}
	for _, m := range fleet.StateMetrics {
		if m.Name == metric {
			return m.Unit
		}
	}
	for _, m := range fleet.AlertMetrics {
		if m.Name == metric {
			return m.Unit
		}
	}
	return ""
}
