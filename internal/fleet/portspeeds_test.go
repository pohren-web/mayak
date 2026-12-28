package fleet

import (
	"context"
	"testing"
	"time"
)

func TestRateMbps(t *testing.T) {
	for in, want := range map[string]float64{"10Mbps": 10, "100Mbps": 100, "1Gbps": 1000, "2.5Gbps": 2500, "10G": 10000, "100M": 100,
		"": 0, "auto": 0, "1Tbps": 0, "Gbps": 0, "1.Gbps": 0} {
		if got := RateMbps(in); got != want {
			t.Errorf("RateMbps(%q) = %v, want %v", in, got, want)
		}
	}
}

// Queue 41: the report lists running ports at 10/100 Mbit/s and uplinks
// below their usual speed (the highest one lately, lowered after 30 days);
// not ports that are down or disabled, nor offline devices.
func TestPortSpeeds(t *testing.T) {
	ctx := context.Background()
	s := testStore(t)
	addDevice(t, s, "r1", nil)
	defer func(f func() time.Time) { now = f }(now)
	clock := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	poll := func(ifaces ...IfaceSnap) {
		t.Helper()
		ts, err := s.PollTargets(ctx)
		if err != nil || len(ts) != 1 {
			t.Fatal(ts, err)
		}
		now = func() time.Time { return clock }
		if _, err := s.RecordPoll(ctx, ts[0], Snapshot{Status: "online", Interfaces: ifaces}); err != nil {
			t.Fatal(err)
		}
	}
	wan := func(speed string) IfaceSnap {
		return IfaceSnap{Name: "ether1", Uplink: true, Running: true, Speed: speed, Comment: "ISP"}
	}
	lan := []IfaceSnap{
		{Name: "ether2", Running: true, Speed: "100Mbps"},
		{Name: "ether3", Running: true, Speed: "10Mbps"},
		{Name: "ether4", Running: true, Speed: "1Gbps"},
		{Name: "ether5", Running: false, Speed: "10Mbps"},
		{Name: "ether6", Running: true, Disabled: true, Speed: "10Mbps"},
		{Name: "wlan1", Running: true},
	}
	ports := func() map[string]PortSpeed {
		t.Helper()
		rows, err := s.PortSpeeds(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]PortSpeed{}
		for _, r := range rows {
			out[r.Port] = r
		}
		return out
	}
	poll(append([]IfaceSnap{wan("1Gbps")}, lan...)...)
	got := ports()
	if len(got) != 2 || !got["ether2"].Slow || !got["ether3"].Slow || got["ether3"].Mbps != 10 {
		t.Fatalf("slow LAN ports only: %+v", got)
	}
	clock = clock.Add(time.Hour)
	poll(append([]IfaceSnap{wan("100Mbps")}, lan...)...)
	got = ports()
	if w := got["ether1"]; !w.Uplink || w.Usual == nil || *w.Usual != "1Gbps" || !w.Slow {
		t.Fatalf("the uplink below its usual speed: %+v", got["ether1"])
	}
	rows, _ := s.PortSpeeds(ctx, nil)
	if rows[0].Port != "ether1" || rows[1].Port != "ether3" {
		t.Fatalf("uplinks first, then the slowest: %+v", rows)
	}
	// 2.5G is faster than 1G: the usual speed goes up and 1G is below it
	clock = clock.Add(time.Hour)
	poll(wan("2.5Gbps"))
	clock = clock.Add(time.Hour)
	poll(wan("1Gbps"))
	if w := ports()["ether1"]; w.Usual == nil || *w.Usual != "2.5Gbps" || w.Slow {
		t.Fatalf("below 2.5G: %+v", w)
	}
	// 31 days at 1G: that is its usual speed now
	clock = clock.Add(31 * 24 * time.Hour)
	poll(wan("1Gbps"))
	if _, listed := ports()["ether1"]; listed {
		t.Fatal("the usual speed came down after 30 days")
	}
	// an offline device is not judged on its last ports
	ts, _ := s.PollTargets(ctx)
	if _, err := s.RecordPoll(ctx, ts[0], Snapshot{Status: "offline"}); err != nil {
		t.Fatal(err)
	}
	if len(ports()) != 0 {
		t.Fatal("an offline device listed")
	}
}
