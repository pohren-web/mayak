package fleet

import (
	"context"
	"slices"
	"testing"
	"time"
)

// SPEC M17.2: a word of the setting counts as a word of the comment, in any
// case; digits and signs may touch it, letters may not.
func TestUplinkMatcher(t *testing.T) {
	m := UplinkMatcher(DefaultUplinkWords)
	for _, c := range []string{"WAN", "wan1", "ISP-Kyivstar", "to ISP", "main_wan", "Uplink (WAN)", "2-isp"} {
		if !m(c) {
			t.Errorf("%q is not an uplink comment", c)
		}
	}
	for _, c := range []string{"", "display", "swan", "LAN", "wanted", "crisp"} {
		if m(c) {
			t.Errorf("%q taken for an uplink comment", c)
		}
	}
	if !UplinkMatcher("provider, Kyivstar")("Kyivstar fibre") || UplinkMatcher("provider")("WAN") {
		t.Error("the words of the setting are not the ones matched")
	}
	if !UplinkMatcher("bad word!")("WAN") {
		t.Error("an invalid setting does not fall back to the default words")
	}
	for in, want := range map[string]string{" wan ,ISP,, x-1 ": "wan, ISP, x-1"} {
		if got, ok := NormalizeUplinkWords(in); !ok || got != want {
			t.Errorf("%q → %q %v", in, got, ok)
		}
	}
	for _, bad := range []string{"", ",", "a b", "ok, no!"} {
		if _, ok := NormalizeUplinkWords(bad); ok {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestMarkUplinks(t *testing.T) {
	ifaces := []IfaceSnap{{Name: "ether1", Comment: "WAN"}, {Name: "ether2", Comment: "LAN"}, {Name: "lte1"}}
	MarkUplinks(ifaces, nil, UplinkMatcher(DefaultUplinkWords))
	if !ifaces[0].Uplink || ifaces[1].Uplink || ifaces[2].Uplink {
		t.Fatalf("by comment: %+v", ifaces)
	}
	MarkUplinks(ifaces, []string{"lte1"}, UplinkMatcher(DefaultUplinkWords))
	if ifaces[0].Uplink || !ifaces[2].Uplink {
		t.Fatalf("picked: %+v", ifaces)
	}
	MarkUplinks(ifaces, []string{}, UplinkMatcher(DefaultUplinkWords))
	if ifaces[0].Uplink || ifaces[2].Uplink {
		t.Fatalf("none picked: %+v", ifaces)
	}
	// no comment names a provider: the members of the list "WAN" (defconf)
	byList := []IfaceSnap{{Name: "ether1", Lists: []string{"WAN"}}, {Name: "pppoe-out1", Lists: []string{"wan-backup"}},
		{Name: "bridge", Lists: []string{"LAN"}}, {Name: "lte1"}}
	MarkUplinks(byList, nil, UplinkMatcher(DefaultUplinkWords))
	if !byList[0].Uplink || !byList[1].Uplink || byList[2].Uplink || byList[3].Uplink {
		t.Fatalf("by list: %+v", byList)
	}
	// a comment that names one wins: the lists are not looked at
	byList[3].Comment = "ISP Kyivstar"
	MarkUplinks(byList, nil, UplinkMatcher(DefaultUplinkWords))
	if byList[0].Uplink || byList[1].Uplink || !byList[3].Uplink {
		t.Fatalf("comment first: %+v", byList)
	}
	// picked by hand: neither
	MarkUplinks(byList, []string{}, UplinkMatcher(DefaultUplinkWords))
	if slices.ContainsFunc(byList, func(i IfaceSnap) bool { return i.Uplink }) {
		t.Fatalf("none picked, lists ignored: %+v", byList)
	}
}

// Bytes add up per clock hour with the seconds they cover; the peak is the
// highest rate; 24 hours and 7 days count whole hours; a non-uplink and a
// poll without counters add nothing; a picked name that is gone still shows.
func TestUplinkTraffic(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	id := addDevice(t, s, "gw", nil)
	tgt := targetOf(t, s, id)
	base := time.Date(2026, 11, 21, 10, 0, 0, 0, time.UTC)
	defer func(f func() time.Time) { now = f }(now)
	u64 := func(v uint64) *uint64 { return &v }
	f64 := func(v float64) *float64 { return &v }
	poll := func(at time.Time, rx, tx uint64, rxBps float64) {
		now = func() time.Time { return at }
		snap := Snapshot{Status: "online", Interfaces: []IfaceSnap{
			{Name: "ether1", Comment: "WAN", Running: true, Addresses: []string{"198.51.100.2/30"}, RxBytes: u64(rx), TxBytes: u64(tx), Secs: 60, RxBps: f64(rxBps), TxBps: f64(1)},
			{Name: "ether2", Comment: "LAN", Running: true, RxBytes: u64(1e9), TxBytes: u64(1e9), Secs: 60},
			{Name: "ether3", Comment: "ISP 2", Running: false}, // no counters
		}}
		MarkUplinks(snap.Interfaces, tgt.Uplinks, UplinkMatcher(DefaultUplinkWords))
		if ok, err := s.RecordPoll(ctx, tgt, snap); !ok || err != nil {
			t.Fatal(ok, err)
		}
	}
	poll(base.Add(-8*24*time.Hour), 999, 999, 9e9) // older than 7 days
	poll(base.Add(-2*24*time.Hour), 4000, 400, 50)
	poll(base.Add(5*time.Minute), 1000, 100, 200)
	poll(base.Add(6*time.Minute), 3000, 300, 100)
	now = func() time.Time { return base.Add(30 * time.Minute) }

	v, err := s.Uplinks(ctx, nil, id, DefaultUplinkWords)
	if err != nil {
		t.Fatal(err)
	}
	if len(v.Uplinks) != 2 || v.Uplinks[0].Name != "ether1" || v.Uplinks[1].Name != "ether3" || v.Picked != nil {
		t.Fatalf("uplinks: %+v", v.Uplinks)
	}
	e1 := v.Uplinks[0]
	if !e1.Running || len(e1.Addresses) != 1 || e1.Addresses[0] != "198.51.100.2/30" || e1.Comment == nil || *e1.Comment != "WAN" {
		t.Fatalf("ether1: %+v", e1)
	}
	if e1.Day.RxBytes != 4000 || e1.Day.TxBytes != 400 || e1.Day.Covered != 120 || *e1.Day.RxPeak != 200 {
		t.Fatalf("24 hours: %+v", e1.Day)
	}
	if want := float64(4000) * 8 / 120; *e1.Day.RxAvgBps != want {
		t.Fatalf("average %v, want %v", *e1.Day.RxAvgBps, want)
	}
	if e1.Week.RxBytes != 8000 || len(e1.Hours) != 2 || e1.Hours[1].Ts != "2026-11-21 10:00:00" || e1.Hours[1].RxBytes != 4000 {
		t.Fatalf("7 days: %+v %+v", e1.Week, e1.Hours)
	}
	// each hour with the rates the charts draw: its average over the seconds polled, and its peak
	if h := e1.Hours[1]; h.Covered != 120 || h.RxAvgBps == nil || *h.RxAvgBps != float64(4000)*8/120 || *h.TxAvgBps != float64(400)*8/120 || *h.RxPeak != 200 || *h.TxPeak != 1 {
		t.Fatalf("hour: %+v", h)
	}
	if h := e1.Hours[0]; h.Covered != 60 || *h.RxAvgBps != float64(4000)*8/60 || *h.RxPeak != 50 {
		t.Fatalf("hour two days ago: %+v", h)
	}
	if e3 := v.Uplinks[1]; e3.Running || e3.Day.Covered != 0 || e3.Day.RxAvgBps != nil {
		t.Fatalf("ether3: %+v", e3)
	}
	var lan int
	s.DB.QueryRow("SELECT COUNT(*) FROM uplink_traffic WHERE iface='ether2'").Scan(&lan)
	if lan != 0 {
		t.Fatal("a non-uplink's traffic was kept")
	}

	if err := s.SetUplinks(ctx, nil, id, []string{"lte1", "ether2", "lte1"}); err != nil {
		t.Fatal(err)
	}
	if tgt = targetOf(t, s, id); len(tgt.Uplinks) != 2 {
		t.Fatalf("picked: %v", tgt.Uplinks)
	}
	poll(base.Add(7*time.Minute), 10, 10, 1)
	v, _ = s.Uplinks(ctx, nil, id, DefaultUplinkWords)
	if len(v.Uplinks) != 2 || v.Uplinks[0].Name != "ether2" || v.Uplinks[1].Name != "lte1" || v.Uplinks[1].Present {
		t.Fatalf("picked uplinks: %+v", v.Uplinks)
	}
	if err := s.SetUplinks(ctx, nil, id, nil); err != nil {
		t.Fatal(err)
	}
	if tgt = targetOf(t, s, id); tgt.Uplinks != nil {
		t.Fatalf("back to comments: %v", tgt.Uplinks)
	}
	if err := s.SetUplinks(ctx, nil, id, []string{"a\nb"}); err == nil {
		t.Fatal("a name with a line break accepted")
	}

	// a year and a month later the oldest hours go; deleting the device takes the rest
	now = func() time.Time { return base.Add((UplinkDays - 7) * 24 * time.Hour) }
	if err := s.PruneUplinkTraffic(ctx); err != nil {
		t.Fatal(err)
	}
	var left int
	s.DB.QueryRow("SELECT COUNT(*) FROM uplink_traffic").Scan(&left)
	if left != 3 {
		t.Fatalf("%d hours left after pruning, want 3", left)
	}
	if err := s.DeleteDevice(ctx, id); err != nil {
		t.Fatal(err)
	}
	s.DB.QueryRow("SELECT COUNT(*) FROM uplink_traffic").Scan(&left)
	if left != 0 {
		t.Fatalf("%d hours left after deleting the device", left)
	}
}
