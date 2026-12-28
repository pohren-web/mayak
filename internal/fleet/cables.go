package fleet

// What the network map remembers (queue 107, 108; ADR-0012): the cables
// between the devices of Mayak, how long each worked and at which speed. The
// map itself is made of what the polls stored last, so a cable that is cut
// would be missing from it - the one thing it has to show. Nothing is asked
// of a router here.
//
// A cable does not work when an end does not answer or says its port has no
// link. An end that is not read now (paused, no credentials, Mayak behind)
// says nothing either way.

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"slices"
	"time"

	"mayak/internal/auth"
)

const (
	// goneAfter: both ends work and neither names the other for so long:
	// plugged in elsewhere. Neighbours are heard every 30 s to 60 s, the
	// tables behind the map are read every 10 minutes.
	goneAfter = 25 * time.Minute
	// watchGap: rounds further apart are two runs
	watchGap = 5 * time.Minute
)

func cableState(devs map[int64]*topoDev, a, aPort, b, bPort string) (down, noLink, unsure bool) {
	for _, e := range [][2]string{{a, aPort}, {b, bPort}} {
		id, ok := devOf(e[0])
		d := devs[id]
		if !ok || d == nil {
			continue
		}
		switch d.node.Status {
		case "offline":
			down = true
		case "online":
			if i, known := d.ports[e[1]]; known && !i.running && !wirelessTypes[i.typ] {
				down, noLink = true, true
			}
		default:
			unsure = true
		}
	}
	return down, noLink, unsure && !down
}

type cableRow struct {
	id, a, b          int64
	aPort, bPort      string
	speed             string
	wireless, standby bool
	from, to          int64
	ended             string
}

func (c cableRow) is(aPort, bPort string) bool {
	return (c.aPort == aPort || c.aPort == "" || aPort == "") && (c.bPort == bPort || c.bPort == "" || bPort == "")
}

func (s *Store) cableRows(ctx context.Context, where string, args ...any) ([]cableRow, error) {
	rows, err := s.DB.QueryContext(ctx, "SELECT id, a_id, b_id, a_port, b_port, speed, wireless, standby, from_ts, to_ts, ended FROM map_cables WHERE "+where+" ORDER BY to_ts, id", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []cableRow
	for rows.Next() {
		var c cableRow
		if err := rows.Scan(&c.id, &c.a, &c.b, &c.aPort, &c.bPort, &c.speed, &c.wireless, &c.standby, &c.from, &c.to, &c.ended); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// cablePair: the two devices of a link, the smaller id first; turned: that is
// the B end of the link.
func cablePair(l *TopoLink) (a, b int64, turned, ok bool) {
	a, okA := devOf(l.A)
	b, okB := devOf(l.B)
	if a > b {
		return b, a, true, okA && okB
	}
	return a, b, false, okA && okB
}

func portsOf(p *TopoPort, turned bool) (string, string) {
	if turned {
		return p.B, p.A
	}
	return p.A, p.B
}

// RecordCables compares the map of now with what is remembered.
func (s *Store) RecordCables(ctx context.Context) error {
	top, devs, err := s.topology(ctx, nil, nil, false, false)
	if err != nil {
		return err
	}
	at := now().UnixMilli()
	open, err := s.cableRows(ctx, "ended = ''")
	if err != nil {
		return err
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	exec := func(q string, args ...any) {
		if err == nil {
			_, err = tx.ExecContext(ctx, q, args...)
		}
	}
	used := map[int64]bool{}
	find := func(a, b int64, aPort, bPort string) *cableRow {
		var part *cableRow
		for i := range open {
			c := &open[i]
			if c.a != a || c.b != b || used[c.id] || !c.is(aPort, bPort) {
				continue
			}
			if c.aPort == aPort && c.bPort == bPort {
				return c
			}
			if part == nil {
				part = c
			}
		}
		return part
	}
	for i := range top.Links {
		l := &top.Links[i]
		a, b, turned, ok := cablePair(l)
		if !ok {
			continue
		}
		for j := range l.Ports {
			p := &l.Ports[j]
			aPort, bPort := portsOf(p, turned)
			c := find(a, b, aPort, bPort)
			if c != nil {
				used[c.id] = true
				aPort, bPort = cmp.Or(aPort, c.aPort), cmp.Or(bPort, c.bPort)
			}
			switch {
			case p.unsure:
			case p.Down:
				if c != nil {
					exec("UPDATE map_cables SET ended = 'down' WHERE id = ?", c.id)
				}
			case c != nil && !l.Wireless && RateMbps(c.speed) != RateMbps(p.Speed) && RateMbps(c.speed) > 0 && RateMbps(p.Speed) > 0:
				exec("UPDATE map_cables SET ended = 'speed', to_ts = ? WHERE id = ?", at, c.id)
				c = nil
				fallthrough
			case c == nil:
				exec("INSERT INTO map_cables (a_id, b_id, a_port, b_port, speed, wireless, standby, from_ts, to_ts) VALUES (?,?,?,?,?,?,?,?,?)",
					a, b, aPort, bPort, p.Speed, l.Wireless, p.Standby, at, at)
			default:
				exec("UPDATE map_cables SET to_ts = ?, a_port = ?, b_port = ?, speed = CASE WHEN speed = '' THEN ? ELSE speed END, standby = ? WHERE id = ?",
					at, aPort, bPort, p.Speed, p.Standby, c.id)
			}
		}
	}
	// what the map no longer has
	for _, c := range open {
		if used[c.id] {
			continue
		}
		switch down, _, unsure := cableState(devs, devKey(c.a), c.aPort, devKey(c.b), c.bPort); {
		case unsure:
		case down:
			exec("UPDATE map_cables SET ended = 'down' WHERE id = ?", c.id)
		case at-c.to > goneAfter.Milliseconds():
			exec("UPDATE map_cables SET ended = 'gone' WHERE id = ?", c.id)
		}
	}
	exec("DELETE FROM map_watch WHERE from_ts > ?", at) // of a clock that was ahead
	res, werr := tx.ExecContext(ctx, "UPDATE map_watch SET to_ts = ?1 WHERE from_ts = (SELECT MAX(from_ts) FROM map_watch) AND to_ts >= ?1 - ?2", at, watchGap.Milliseconds())
	if err = errors.Join(err, werr); err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		exec("INSERT OR REPLACE INTO map_watch (from_ts, to_ts) VALUES (?, ?)", at, at)
	}
	if err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) pruneCables(ctx context.Context, before int64) error {
	if _, err := s.DB.ExecContext(ctx, "DELETE FROM map_cables WHERE ended <> '' AND to_ts < ?", before); err != nil {
		return err
	}
	_, err := s.DB.ExecContext(ctx, "DELETE FROM map_watch WHERE to_ts < ?", before)
	return err
}

// remember adds to a map what does not work: since when, and the cables that
// are no longer in it because of that. A cable is not missing when another
// one works in a port of it by now: it was plugged in elsewhere.
func (s *Store) remember(ctx context.Context, top *Topology, devs map[int64]*topoDev) error {
	at := map[int64]int{}
	for i, n := range top.Nodes {
		if n.Managed {
			at[n.DeviceID] = i
		}
	}
	since, err := s.offlineSince(ctx)
	if err != nil {
		return err
	}
	for id, i := range at {
		n := &top.Nodes[i]
		if n.Status != "offline" {
			continue
		}
		n.Since = since[id]
		// what was in its tables when they were last read
		if err := s.DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM map_hosts WHERE device_id = ?1 AND last_seen >= (SELECT MAX(last_seen) FROM map_hosts WHERE device_id = ?1) - ?2",
			id, goneAfter.Milliseconds()).Scan(&n.Lost); err != nil {
			return err
		}
	}
	// the last run of each cable, unless it works
	rows, err := s.cableRows(ctx, "id IN (SELECT MAX(id) FROM map_cables GROUP BY a_id, b_id, a_port, b_port)")
	if err != nil {
		return err
	}
	type pair struct{ a, b int64 }
	last, newest := map[pair][]cableRow{}, map[pair]int64{}
	started := map[[2]string]int64{} // port → when its newest cable was first seen
	for _, c := range rows {
		for _, e := range [][2]string{{devKey(c.a), c.aPort}, {devKey(c.b), c.bPort}} {
			if e[1] != "" {
				started[e] = max(started[e], c.from)
			}
		}
		k := pair{c.a, c.b}
		newest[k] = max(newest[k], c.from)
		last[k] = append(slices.DeleteFunc(last[k], func(x cableRow) bool { return x.is(c.aPort, c.bPort) }), c)
	}
	links := map[pair]int{}
	busy := map[[2]string]bool{} // the ports of the cables that work
	for _, l := range top.Links {
		for _, p := range l.Ports {
			if !p.Down {
				busy[[2]string{l.A, p.A}], busy[[2]string{l.B, p.B}] = p.A != "", p.B != ""
			}
		}
	}
	for i := range top.Links {
		l := &top.Links[i]
		a, b, turned, ok := cablePair(l)
		if !ok {
			continue
		}
		links[pair{a, b}] = i
		for j := range l.Ports {
			p := &l.Ports[j]
			if !p.Down {
				continue
			}
			for _, d := range []int64{a, b} {
				if v := since[d]; v != 0 && devs[d] != nil && devs[d].node.Status == "offline" && (p.Since == 0 || v < p.Since) {
					p.Since = v
				}
			}
			aPort, bPort := portsOf(p, turned)
			for _, c := range last[pair{a, b}] {
				if c.is(aPort, bPort) && (c.ended == "down" || c.ended == "") {
					p.Since, p.Cable = c.to, c.id
				}
			}
		}
	}
	for k, list := range last {
		i, linked := links[k]
		for _, c := range list {
			if c.ended != "down" && c.ended != "" {
				continue
			}
			down, noLink, _ := cableState(devs, devKey(k.a), c.aPort, devKey(k.b), c.bPort)
			endA, endB := [2]string{devKey(k.a), c.aPort}, [2]string{devKey(k.b), c.bPort}
			if !down || busy[endA] || busy[endB] || started[endA] > c.to || started[endB] > c.to {
				continue
			}
			if (c.aPort == "" || c.bPort == "") && newest[k] > c.to {
				continue // which port it is in at one end nobody says: the newer one is it
			}
			_, okA := at[k.a]
			_, okB := at[k.b]
			if !okA || !okB {
				continue // a device of another view
			}
			p := TopoPort{A: c.aPort, B: c.bPort, Standby: c.standby, Speed: c.speed, Down: true, NoLink: noLink, Since: c.to, Cable: c.id}
			if !linked {
				top.Links = append(top.Links, TopoLink{A: devKey(k.a), B: devKey(k.b), Wireless: c.wireless})
				i, linked = len(top.Links)-1, true
				links[k] = i
			}
			l := &top.Links[i]
			_, _, turned, _ := cablePair(l)
			if turned {
				p.A, p.B = p.B, p.A
			}
			if slices.ContainsFunc(l.Ports, func(x TopoPort) bool {
				xa, xb := portsOf(&x, turned)
				return x.Cable == c.id || c.is(xa, xb)
			}) {
				continue
			}
			l.Ports = append(l.Ports, p)
			l.Cables = len(l.Ports)
		}
	}
	return nil
}

func (s *Store) offlineSince(ctx context.Context) (map[int64]int64, error) {
	rows, err := s.DB.QueryContext(ctx, "SELECT device_id, MAX(from_ts) FROM outages WHERE iface = '' AND ended = 0 GROUP BY device_id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]int64{}
	for rows.Next() {
		var id, from int64
		if err := rows.Scan(&id, &from); err != nil {
			return nil, err
		}
		out[id] = from
	}
	return out, rows.Err()
}

// ForgetCable: it was taken away on purpose; the map stops missing it.
func (s *Store) ForgetCable(ctx context.Context, u *auth.User, id int64) (a, b *Device, err error) {
	list, err := s.cableRows(ctx, "id = ?", id)
	if err != nil {
		return nil, nil, err
	}
	if len(list) == 0 {
		return nil, nil, fail(ErrNotFound, "not found")
	}
	c := list[0]
	if a, err = s.GetDevice(ctx, u, c.a); err != nil {
		return nil, nil, err
	}
	if b, err = s.GetDevice(ctx, u, c.b); err != nil {
		return nil, nil, err
	}
	// "" too: found not working before the next round ended it
	res, err := s.DB.ExecContext(ctx, "UPDATE map_cables SET ended = 'forgotten' WHERE id = ? AND ended IN ('down', '')", id)
	if err != nil {
		return nil, nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, nil, fail(ErrConflict, "this cable is not missing")
	}
	return a, b, nil
}

// ---- the past of a map

// MapRun: a time something did not work; To = the end, or the last time it was
// seen so when it goes on.
type MapRun struct {
	Node  string `json:"node"`
	Port  string `json:"port,omitempty"` // an uplink; "": the device
	Kind  string `json:"kind"`           // offline | down | silent
	From  int64  `json:"from"`
	To    int64  `json:"to"`
	Ended bool   `json:"ended"`
}

// MapCable: a time a cable worked.
type MapCable struct {
	ID       int64  `json:"id"`
	A        string `json:"a"`
	B        string `json:"b"`
	APort    string `json:"aPort"`
	BPort    string `json:"bPort"`
	Speed    string `json:"speed"`
	Wireless bool   `json:"wireless,omitempty"`
	Standby  bool   `json:"standby,omitempty"`
	From     int64  `json:"from"`
	To       int64  `json:"to"`
	Ended    string `json:"ended"`
}

// MapLoad: what went through a port, bits a second by steps from the start of
// the history; null: not known.
type MapLoad struct {
	Node string     `json:"node"`
	Port string     `json:"port"`
	Rx   []*float64 `json:"rx"`
	Tx   []*float64 `json:"tx"`
}

type MapHistory struct {
	From   int64      `json:"from"` // epoch ms
	To     int64      `json:"to"`
	Step   int64      `json:"step"`  // ms, of the loads
	Since  int64      `json:"since"` // cables are remembered from here on; 0: not yet
	Runs   []MapRun   `json:"runs"`
	Cables []MapCable `json:"cables"`
	Blind  [][2]int64 `json:"blind"` // Mayak was not looking
	Loads  []MapLoad  `json:"loads"`
}

// HistorySpans: how far back, by hours, and from which rows the loads come.
var HistorySpans = map[string]struct {
	Span time.Duration
	tier tier
}{"24": {24 * time.Hour, traffic5m}, "168": {7 * 24 * time.Hour, traffic1h}, "720": {30 * 24 * time.Hour, traffic1h}}

// MaxMapLoads: ports whose load a history carries at most.
const MaxMapLoads = 600

// MapHistory of the devices of a view that u sees.
func (s *Store) MapHistory(ctx context.Context, u *auth.User, siteID *int64, none bool, hours string, loads bool) (*MapHistory, error) {
	where, args := u.DeviceFilter("d")
	switch {
	case none:
		where += " AND d.site_id IS NULL"
	case siteID != nil:
		where += " AND d.site_id = ?"
		args = append(args, *siteID)
	}
	span := HistorySpans[hours]
	at := now()
	h := &MapHistory{From: bucket(at.Add(-span.Span), span.tier.step), To: at.UnixMilli(), Step: span.tier.step.Milliseconds(),
		Runs: []MapRun{}, Cables: []MapCable{}, Blind: [][2]int64{}, Loads: []MapLoad{}}
	visible := "SELECT d.id FROM devices d WHERE " + where

	rows, err := s.DB.QueryContext(ctx, "SELECT device_id, iface, kind, from_ts, to_ts, ended FROM outages WHERE (ended = 0 OR to_ts >= ?) AND device_id IN ("+visible+") ORDER BY from_ts, id", append([]any{h.From}, args...)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var r MapRun
		if err := rows.Scan(&id, &r.Port, &r.Kind, &r.From, &r.To, &r.Ended); err != nil {
			return nil, err
		}
		r.Node = devKey(id)
		h.Runs = append(h.Runs, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	list, err := s.cableRows(ctx, "(ended = '' OR to_ts >= ?) AND a_id IN ("+visible+") AND b_id IN ("+visible+")", slices.Concat([]any{h.From}, args, args)...)
	if err != nil {
		return nil, err
	}
	ports := map[[2]string]bool{}
	for _, c := range list {
		h.Cables = append(h.Cables, MapCable{c.id, devKey(c.a), devKey(c.b), c.aPort, c.bPort, c.speed, c.wireless, c.standby, c.from, c.to, c.ended})
		// both ends: the one that answers tells when the other does not
		ports[[2]string{devKey(c.a), c.aPort}] = c.aPort != ""
		ports[[2]string{devKey(c.b), c.bPort}] = c.bPort != ""
	}
	var first sql.NullInt64
	if err := s.DB.QueryRowContext(ctx, "SELECT MIN(from_ts) FROM map_watch").Scan(&first); err != nil {
		return nil, err
	}
	h.Since = first.Int64

	// between two runs of the rounds, and after the last one
	wrows, err := s.DB.QueryContext(ctx, "SELECT from_ts, to_ts FROM map_watch WHERE to_ts >= ? ORDER BY from_ts", h.From)
	if err != nil {
		return nil, err
	}
	defer wrows.Close()
	last := int64(0)
	if first.Valid && first.Int64 < h.From {
		last = h.From
	}
	for wrows.Next() {
		var from, to int64
		if err := wrows.Scan(&from, &to); err != nil {
			return nil, err
		}
		if last != 0 && from > last {
			h.Blind = append(h.Blind, [2]int64{last, from})
		}
		last = to
	}
	if err := wrows.Err(); err != nil {
		return nil, err
	}
	if last != 0 && h.To-last > watchGap.Milliseconds() {
		h.Blind = append(h.Blind, [2]int64{last, h.To})
	}
	if !loads {
		return h, nil
	}

	urows, err := s.DB.QueryContext(ctx, "SELECT device_id, name FROM interfaces WHERE uplink = 1 AND disabled = 0 AND device_id IN ("+visible+")", args...)
	if err != nil {
		return nil, err
	}
	defer urows.Close()
	for urows.Next() {
		var id int64
		var name string
		if err := urows.Scan(&id, &name); err != nil {
			return nil, err
		}
		ports[[2]string{devKey(id), name}] = true
	}
	if err := urows.Err(); err != nil {
		return nil, err
	}
	keys := [][2]string{}
	for k, known := range ports {
		if known {
			keys = append(keys, k)
		}
	}
	slices.SortFunc(keys, func(a, b [2]string) int { return cmp.Or(cmp.Compare(a[0], b[0]), cmp.Compare(a[1], b[1])) })
	if len(keys) > MaxMapLoads {
		return h, nil // the page says there are none
	}
	n := int((h.To-h.From)/h.Step) + 1
	for _, k := range keys {
		id, _ := devOf(k[0])
		l := MapLoad{Node: k[0], Port: k[1], Rx: make([]*float64, n), Tx: make([]*float64, n)}
		if err := s.loadRows(ctx, span.tier, id, k[1], h, &l); err != nil {
			return nil, err
		}
		h.Loads = append(h.Loads, l)
	}
	return h, nil
}

func (s *Store) loadRows(ctx context.Context, t tier, id int64, port string, h *MapHistory, l *MapLoad) error {
	rows, err := s.DB.QueryContext(ctx, "SELECT ts, rx * 8000.0 / ms, tx * 8000.0 / ms FROM "+t.table+
		" WHERE device_id = ? AND iface = (SELECT id FROM iface_names WHERE name = ?) AND ts >= ? AND ms > 0", id, port, h.From)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var ts int64
		var rx, tx float64
		if err := rows.Scan(&ts, &rx, &tx); err != nil {
			return err
		}
		if i := int((ts - h.From) / h.Step); i >= 0 && i < len(l.Rx) {
			rx, tx = float64(int64(rx)), float64(int64(tx))
			l.Rx[i], l.Tx[i] = &rx, &tx
		}
	}
	return rows.Err()
}
