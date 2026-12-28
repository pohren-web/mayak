package fleet

import (
	"context"
	"testing"
)

// SPEC M4.8: the LTE signal is history in the sensor tiers, keyed by the
// interface's default-name; the radio as last read stays on the device
// until the next read (nil = not read this time).
func TestLTEHistoryAndLastRead(t *testing.T) {
	s, ctx := testStore(t), context.Background()
	id := addDevice(t, s, "r1", nil)
	radio := func(name string, rsrp float64) []LTESnap {
		return []LTESnap{{Port: "lte1", Name: name, Registration: "registered", Operator: "25503", Technology: "LTE",
			CellID: "44436007", RSRP: f64(rsrp), RSRQ: f64(-12), SINR: f64(9)}}
	}
	at(t, "2026-09-01 10:00:00")
	record(t, s, id, Snapshot{Status: "online", CPU: f64(1), LTE: radio("lte1", -100)})
	at(t, "2026-09-01 10:01:00")
	record(t, s, id, Snapshot{Status: "online", CPU: f64(1)}) // not read: kept
	d, err := s.GetDevice(ctx, nil, id)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.LTE) != 1 || d.LTE[0].Operator != "25503" || *d.LTE[0].RSRP != -100 || d.LTE[0].RSSI != nil {
		t.Fatalf("last read: %+v", d.LTE)
	}
	at(t, "2026-09-01 10:02:00")
	record(t, s, id, Snapshot{Status: "online", CPU: f64(1), LTE: radio("provider", -110)}) // renamed: the same history
	var sum float64
	var n int
	s.DB.QueryRow("SELECT sum, n FROM sensor_5m WHERE device_id=? AND sensor=(SELECT id FROM sensor_names WHERE name='lte.lte1.rsrp')", id).Scan(&sum, &n)
	if sum != -210 || n != 2 {
		t.Fatalf("rsrp row: sum %v n %d", sum, n)
	}
	if c := count(t, s, "SELECT COUNT(*) FROM sensor_names WHERE name='lte.lte1.rssi'"); c != 0 {
		t.Fatal("RSSI not reported is no reading")
	}
	at(t, "2026-09-01 10:30:00")
	pts, err := s.Points(ctx, id, "sensor:lte.lte1.rsrp", "6h")
	if err != nil || len(pts) != 1 || pts[0].Value != -105 {
		t.Fatalf("points %+v %v", pts, err)
	}
	for _, bad := range []string{"sensor:lte.ether1.rsrp", "sensor:lte.lte1.imsi", "sensor:lte.lte1", "sensor:lte..rsrp"} {
		if SensorName(bad) != "" {
			t.Fatalf("%s accepted", bad)
		}
	}
	record(t, s, id, Snapshot{Status: "online", CPU: f64(1), LTE: []LTESnap{}})
	if d, _ = s.GetDevice(ctx, nil, id); len(d.LTE) != 0 {
		t.Fatalf("%+v", d.LTE)
	}
}
