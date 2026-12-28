package fleet

import (
	"context"
	"testing"
)

// SPEC M3.5: SFP readings are history in the sensor tiers, keyed by the
// port's default-name; the modules as last read stay on the device until
// the next read (nil = not read this time).
func TestSFPHistoryAndLastRead(t *testing.T) {
	s, ctx := testStore(t), context.Background()
	id := addDevice(t, s, "r1", nil)
	mod := func(name string, rx float64) []SFPSnap {
		return []SFPSnap{{Port: "sfp-sfpplus1", Name: name, Vendor: "MikroTik", RxPower: f64(rx), TxPower: f64(-2), Temp: f64(40)},
			{Port: "sfp-sfpplus2", Name: "sfp-sfpplus2", RxLoss: true, TxPower: f64(-2.5)}}
	}
	at(t, "2026-09-01 10:00:00")
	record(t, s, id, Snapshot{Status: "online", CPU: f64(1), SFP: mod("uplink", -3)})
	at(t, "2026-09-01 10:01:00")
	record(t, s, id, Snapshot{Status: "online", CPU: f64(1)}) // not read: kept
	d, err := s.GetDevice(ctx, nil, id)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.SFP) != 2 || d.SFP[0].Name != "uplink" || *d.SFP[0].RxPower != -3 || d.SFP[1].RxPower != nil || !d.SFP[1].RxLoss {
		t.Fatalf("last read: %+v", d.SFP)
	}
	// renamed port: the same history
	at(t, "2026-09-01 10:02:00")
	record(t, s, id, Snapshot{Status: "online", CPU: f64(1), SFP: mod("to-core", -5)})
	var sum, lo, hi float64
	var n int
	s.DB.QueryRow("SELECT sum, n, min, max FROM sensor_5m WHERE device_id=? AND sensor=(SELECT id FROM sensor_names WHERE name='sfp.sfp-sfpplus1.rx')", id).Scan(&sum, &n, &lo, &hi)
	if sum != -8 || n != 2 || lo != -5 || hi != -3 {
		t.Fatalf("rx row: sum %v n %d min %v max %v", sum, n, lo, hi)
	}
	if c := count(t, s, "SELECT COUNT(*) FROM sensor_names WHERE name='sfp.sfp-sfpplus2.rx'"); c != 0 {
		t.Fatal("no light is no reading: a hole, not a number")
	}
	at(t, "2026-09-01 10:30:00")
	pts, err := s.Points(ctx, id, "sensor:sfp.sfp-sfpplus1.rx", "6h")
	if err != nil || len(pts) != 1 || pts[0].Value != -4 {
		t.Fatalf("points %+v %v", pts, err)
	}
	avail, err := s.AvailableMetrics(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	has := map[string]bool{}
	for _, m := range avail {
		has[m] = true
	}
	if !has["sensor:sfp.sfp-sfpplus1.rx"] || !has["sensor:sfp.sfp-sfpplus2.tx"] {
		t.Fatalf("available %v", avail)
	}
	for _, bad := range []string{"sensor:sfp.ether1.rx", "sensor:sfp.sfp1.power", "sensor:sfp.sfp1", "sensor:sfp..rx"} {
		if SensorName(bad) != "" {
			t.Fatalf("%s accepted", bad)
		}
	}
	// a read without modules clears the list
	record(t, s, id, Snapshot{Status: "online", CPU: f64(1), SFP: []SFPSnap{}})
	if d, _ = s.GetDevice(ctx, nil, id); len(d.SFP) != 0 {
		t.Fatalf("%+v", d.SFP)
	}
}
