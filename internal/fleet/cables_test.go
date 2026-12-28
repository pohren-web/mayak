package fleet

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"mayak/internal/auth"
)

// The cables the map remembers (queue 107, 108): what is missing stays drawn
// with the time, what was plugged in elsewhere does not, and the past can be
// told.
func TestMapCables(t *testing.T) {
	ctx := context.Background()
	at := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	real := now
	now = func() time.Time { return at }
	t.Cleanup(func() { now = real })

	s := mapStore(t, "INSERT INTO sites (id, name) VALUES (1, 'A'), (2, 'B')",
		`INSERT INTO devices (id, name, host, site_id, method, status) VALUES
			(1, 'gw', '10.0.0.1', 1, 'ssh', 'online'), (2, 'sw', '10.0.0.2', 1, 'ssh', 'online'), (3, 'far', '10.9.0.1', 2, 'ssh', 'online')`,
		`INSERT INTO interfaces (device_id, name, type, mac, speed, running, rx_bps, tx_bps) VALUES
			(1, 'ether2', 'ether', 'AA:00:00:00:00:01', '1Gbps', 1, 10, 20), (1, 'ether3', 'ether', '', '1Gbps', 1, 0, 0), (1, 'ether4', 'ether', '', '1Gbps', 0, 0, 0),
			(2, 'ether1', 'ether', 'AA:00:00:00:00:02', '1Gbps', 1, 20, 10), (3, 'ether1', 'ether', 'AA:00:00:00:00:03', '1Gbps', 1, 0, 0)`)
	run := func(q string, args ...any) {
		t.Helper()
		if _, err := s.DB.ExecContext(ctx, q, args...); err != nil {
			t.Fatal(q, err)
		}
	}
	plug := func(port string) {
		run("DELETE FROM device_neighbors")
		if port != "" {
			run(`INSERT INTO device_neighbors (device_id, interface, address, mac, identity, platform, found_by, remote_port) VALUES
				(1, ?, '10.0.0.2', 'AA:00:00:00:00:02', 'sw', 'MikroTik', 'lldp', 'ether1'), (2, 'ether1', '10.0.0.1', 'AA:00:00:00:00:01', 'gw', 'MikroTik', 'lldp', ?)`, port, port)
		}
	}
	rounds := func(minutes int) {
		t.Helper()
		for range minutes {
			at = at.Add(time.Minute)
			if err := s.RecordCables(ctx); err != nil {
				t.Fatal(err)
			}
		}
	}
	site := int64(1)
	lines := func() string {
		t.Helper()
		top, err := s.Topology(ctx, nil, &site, false, false)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, l := range top.Links {
			for _, p := range l.Ports {
				x := fmt.Sprintf("%s/%s-%s/%s", l.A, p.A, l.B, p.B)
				if p.Down {
					x += fmt.Sprintf(" down nolink=%v since=%s", p.NoLink, time.UnixMilli(p.Since).UTC().Format("15:04"))
				}
				out = append(out, x)
			}
		}
		return strings.Join(out, "; ")
	}
	want := func(when, w string) {
		t.Helper()
		if got := lines(); got != w {
			t.Fatalf("%s:\n got %s\nwant %s", when, got, w)
		}
	}
	past := func() string {
		t.Helper()
		h, err := s.MapHistory(ctx, root, &site, false, "24", false)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, c := range h.Cables {
			out = append(out, fmt.Sprintf("%s-%s %s %s..%s %q", c.APort, c.BPort, c.Speed, time.UnixMilli(c.From).UTC().Format("15:04"), time.UnixMilli(c.To).UTC().Format("15:04"), c.Ended))
		}
		return strings.Join(out, "; ")
	}

	plug("ether2")
	rounds(5) // 12:05
	want("works", "d:1/ether2-d:2/ether1")

	// pulled out: the switch is reached another way
	plug("")
	run("UPDATE interfaces SET running = 0 WHERE name IN ('ether2', 'ether1') AND device_id < 3")
	want("before the next round", "d:1/ether2-d:2/ether1 down nolink=true since=12:05")
	rounds(3)
	want("cut", "d:1/ether2-d:2/ether1 down nolink=true since=12:05")

	// back, at 100M; the slower speed is a run of its own
	plug("ether2")
	run("UPDATE interfaces SET running = 1, speed = '100Mbps' WHERE name IN ('ether2', 'ether1') AND device_id < 3")
	rounds(2) // 12:10
	run("UPDATE interfaces SET speed = '1Gbps'")
	rounds(1)
	if got, w := past(), `ether2-ether1 1Gbps 12:01..12:05 "down"; ether2-ether1 100Mbps 12:09..12:11 "speed"; ether2-ether1 1Gbps 12:11..12:11 ""`; got != w {
		t.Fatalf("history:\n got %s\nwant %s", got, w)
	}

	// the switch loses its power: its tables are of before, the line is down
	run("UPDATE devices SET status = 'offline' WHERE id = 2")
	run("INSERT INTO outages (device_id, iface, kind, from_ts, to_ts, ended) VALUES (2, '', 'offline', ?, ?, 0)", at.UnixMilli(), at.UnixMilli())
	rounds(2)
	want("no power", "d:1/ether2-d:2/ether1 down nolink=false since=12:11")
	top, err := s.Topology(ctx, nil, &site, false, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range top.Nodes {
		if n.Key == "d:2" && n.Since != at.Add(-2*time.Minute).UnixMilli() {
			t.Errorf("not answering since %d", n.Since)
		}
	}

	// not read any more: nothing is said about the line
	run("UPDATE devices SET status = 'auth-failed' WHERE id = 2")
	want("not read", "d:1/ether2-d:2/ether1")

	// plugged in at another port of gw: nothing is missing
	run("UPDATE devices SET status = 'online' WHERE id = 2")
	run("UPDATE outages SET ended = 1")
	run("UPDATE interfaces SET running = 0 WHERE name = 'ether2'")
	plug("ether3")
	rounds(1)
	want("another port", "d:1/ether3-d:2/ether1")

	// taken away on purpose
	plug("")
	run("UPDATE interfaces SET running = 0 WHERE name = 'ether3'")
	rounds(1)
	top, err = s.Topology(ctx, nil, &site, false, false)
	if err != nil || len(top.Links) != 1 {
		t.Fatal(top.Links, err)
	}
	id := top.Links[0].Ports[0].Cable
	b := &auth.User{Role: "admin", SiteScope: []int64{2}}
	if _, _, err := s.ForgetCable(ctx, b, id); err == nil {
		t.Error("an admin of another site forgot the cable")
	}
	if _, _, err := s.ForgetCable(ctx, root, id); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.ForgetCable(ctx, root, id); err == nil {
		t.Error("forgotten twice")
	}
	want("forgotten", "")

	// scope, and the time Mayak was not looking
	at = at.Add(time.Hour)
	rounds(1)
	h, err := s.MapHistory(ctx, b, nil, false, "24", true)
	if err != nil {
		t.Fatal(err)
	}
	if len(h.Cables) != 0 || len(h.Runs) != 0 || len(h.Loads) != 0 {
		t.Errorf("another site's history: %+v", h)
	}
	if len(h.Blind) != 1 || h.Blind[0][1]-h.Blind[0][0] != (61*time.Minute).Milliseconds() || h.Since == 0 {
		t.Errorf("not looking: %v since %d", h.Blind, h.Since)
	}
	if err := s.pruneCables(ctx, at.Add(time.Hour).UnixMilli()); err != nil {
		t.Fatal(err)
	}
	if p := past(); p != "" {
		t.Error("not pruned:", p)
	}
}

// The traffic of a view's cables in the past.
func TestMapHistoryLoads(t *testing.T) {
	ctx := context.Background()
	at := time.Now().UTC().Truncate(5 * time.Minute)
	ts := at.Add(-time.Hour).UnixMilli()
	s := mapStore(t, "INSERT INTO devices (id, name, host, method, status) VALUES (1, 'gw', '10.0.0.1', 'ssh', 'online'), (2, 'sw', '10.0.0.2', 'ssh', 'online')",
		"INSERT INTO iface_names (id, name) VALUES (1, 'ether2')",
		fmt.Sprintf("INSERT INTO map_cables (a_id, b_id, a_port, b_port, speed, from_ts, to_ts) VALUES (1, 2, 'ether2', '', '1Gbps', %d, %d)", ts, ts),
		fmt.Sprintf("INSERT INTO traffic_5m (device_id, iface, ts, rx, tx, ms, rx_peak, tx_peak) VALUES (1, 1, %d, 1000, 2000, 1000, 0, 0)", ts))
	h, err := s.MapHistory(ctx, root, nil, false, "24", true)
	if err != nil {
		t.Fatal(err)
	}
	if len(h.Loads) != 1 || h.Loads[0].Node != "d:1" || h.Loads[0].Port != "ether2" {
		t.Fatalf("%+v", h.Loads)
	}
	i := (ts - h.From) / h.Step
	if v := h.Loads[0].Rx[i]; v == nil || *v != 8000 || *h.Loads[0].Tx[i] != 16000 || h.Loads[0].Rx[i+1] != nil {
		t.Errorf("rx %v tx %v", h.Loads[0].Rx[i], h.Loads[0].Tx[i])
	}
}
