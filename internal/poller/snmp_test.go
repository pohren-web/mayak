package poller

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mayak/internal/fleet"
	"mayak/internal/routeros"
)

// Shaped like the real Chateau LTE6 ax (RouterOS 7.24.4): RAM at hrStorage row
// 65536, sensors at gauge rows 17/7101/7201 (fixtures *-oid.txt, health.txt).
// v0.2.0 read hrStorage row 1 and scalar health OIDs — wrong on this board.
func TestSnapshotFromSNMPLikeARealRouter(t *testing.T) {
	d := snmpData{
		scalars: map[string]any{
			oidSysUpTime:     uint32(63812800), // 1w9h15m28s in hundredths
			oidLicVersion:    []byte("7.24.4"),
			oidBoardName:     []byte("S53UG+5HaxD2HaxD&FG621-EA"),
			oidLicSoftwareID: []byte("ABCD-1234"),
			oidSysName:       []byte("tower-west"),
			oidFirmware:      []byte("7.15.2"),
			oidFirmwareNext:  []byte("7.24.4"),
		},
		cpuLoads: []int64{2, 6, 4, 4},
		storage: map[string]map[string]any{
			oidStorageType: {"131072": ".1.3.6.1.2.1.25.2.1.4", "65536": ".1.3.6.1.2.1.25.2.1.2"},
			oidStorageSize: {"131072": 131072, "65536": 1048576},
			oidStorageUsed: {"131072": 36190, "65536": 387936},
		},
		gauges: map[string]map[string]any{
			oidGaugeName:  {"17": []byte("cpu-temperature"), "7101": []byte("board-temperature1"), "7201": []byte("psu1-voltage"), "7301": []byte("fan1-speed"), "7401": []byte("psu1-state")},
			oidGaugeValue: {"17": 48, "7101": 34, "7201": 119, "7301": 5640, "7401": 1},
			oidGaugeUnit:  {"17": 1, "7101": 1, "7201": 3, "7301": 2, "7401": 6},
		},
		ifaces: map[string]map[string]any{
			oidIfDescr:       {"5": []byte("ether1"), "6": []byte("ether2"), "10": []byte("lte1"), "3": []byte("bridge")},
			oidIfType:        {"5": 6, "6": 6, "10": 1, "3": 209},
			oidIfPhysAddress: {"5": []byte{2, 0, 0, 0, 0, 1}},
			oidIfAdminStatus: {"5": 1, "6": 1, "10": 2, "3": 1},
			oidIfOperStatus:  {"5": 1, "6": 2, "10": 2, "3": 1},
		},
	}
	s := snapshotFromSNMP(d)
	check := func(name string, got *float64, want float64) {
		if got == nil || *got != want {
			t.Errorf("%s = %v, want %v", name, got, want)
		}
	}
	if s.Status != "online" || *s.Uptime != "1w9h15m28s" || *s.RouterOS != "7.24.4" || *s.Board != "S53UG+5HaxD2HaxD&FG621-EA" {
		t.Fatalf("identity: %+v", s)
	}
	if s.FirmwareCurrent == nil || *s.FirmwareCurrent != "7.15.2" || s.FirmwareUpgrade == nil || *s.FirmwareUpgrade != "7.24.4" {
		t.Errorf("firmware: %v %v", s.FirmwareCurrent, s.FirmwareUpgrade)
	}
	if s.Identity == nil || *s.Identity != "tower-west" {
		t.Errorf("identity (sysName): %v", s.Identity)
	}
	// every gauge with a known unit, volts in volts; the state (unit 6) left out
	hs := func(n, v, u string) fleet.HealthSensor { return fleet.HealthSensor{Name: n, Value: v, Type: u} }
	want := []fleet.HealthSensor{hs("cpu-temperature", "48", "C"), hs("board-temperature1", "34", "C"), hs("psu1-voltage", "11.9", "V"), hs("fan1-speed", "5640", "RPM")}
	if fmt.Sprint(s.Health) != fmt.Sprint(want) {
		t.Errorf("health %v, want %v", s.Health, want)
	}
	check("cpu (average of cores)", s.CPU, 4)
	check("memory (RAM row found by type)", s.Memory, 37)
	check("temperature (cpu-temperature)", s.Temperature, 48)
	check("voltage (dV gauge)", s.Voltage, 11.9)
	if len(s.Interfaces) != 4 || s.Interfaces[0].Name != "bridge" || s.Interfaces[3].Name != "lte1" {
		t.Fatalf("interfaces not in index order: %+v", s.Interfaces)
	}
	e1 := s.Interfaces[1]
	if e1.Name != "ether1" || e1.Type != "ether" || !e1.Running || e1.Disabled || e1.MAC != "02:00:00:00:00:01" {
		t.Errorf("ether1: %+v", e1)
	}
	if lte := s.Interfaces[3]; !lte.Disabled || lte.Running {
		t.Errorf("lte1: %+v", lte)
	}
}

// Older boards publish only the scalar health OIDs (deci-units).
func TestSnapshotFromSNMPScalarHealthFallback(t *testing.T) {
	s := snapshotFromSNMP(snmpData{scalars: map[string]any{oidSysUpTime: uint32(100), oidHlTemperature: 415, oidHlVoltage: 241}})
	if s.Temperature == nil || *s.Temperature != 41.5 || s.Voltage == nil || *s.Voltage != 24.1 {
		t.Fatalf("fallback: %v %v", s.Temperature, s.Voltage)
	}
	if s.Memory != nil || s.CPU != nil {
		t.Fatal("values invented without data")
	}
}

// The OIDs the poller asks for are the ones a real RouterOS 7.24.4 router
// reports with `print oid` (fixtures *-oid.txt).
func TestOIDsMatchTheRealRouter(t *testing.T) {
	dir := filepath.Join("..", "..", "test", "fixtures", "routeros", "7.24.4", "chateau-lte6-ax")
	read := func(name string) string {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	res := routeros.ParseKV(read("resource-oid.txt"))
	for key, want := range map[string]string{
		"uptime": oidSysUpTime, "total-memory": oidStorageSize + ".65536", "used-memory": oidStorageUsed + ".65536",
	} {
		if res[key] != want {
			t.Errorf("resource %s: router says %s, poller uses %s", key, res[key], want)
		}
	}
	if lic := routeros.ParseKV(read("license-oid.txt")); lic["software-id"] != oidLicSoftwareID {
		t.Errorf("software-id: router says %s, poller uses %s", lic["software-id"], oidLicSoftwareID)
	}
	health := routeros.ParseDetail(read("health-oid.txt"))
	if len(health) != 3 {
		t.Fatalf("%d health rows", len(health))
	}
	for _, row := range health {
		for col, prefix := range map[string]string{"name": oidGaugeName, "value": oidGaugeValue, "type": oidGaugeUnit} {
			if !strings.HasPrefix(row.Fields[col], prefix+".") {
				t.Errorf("health %s OID %s is not under %s", col, row.Fields[col], prefix)
			}
		}
	}
	ifaces := routeros.ParseDetail(read("interface-oid.txt"))
	for col, prefix := range map[string]string{"name": oidIfDescr, "mac-address": oidIfPhysAddress, "admin-status": oidIfAdminStatus, "oper-status": oidIfOperStatus,
		"bytes-in": oidIfHCIn, "bytes-out": oidIfHCOut} {
		if !strings.HasPrefix(ifaces[0].Fields[col], prefix+".") {
			t.Errorf("interface %s OID %s is not under %s", col, ifaces[0].Fields[col], prefix)
		}
	}
}

// RouterBOARD firmware from the real router's /system routerboard output
// (SPEC M6.6); a CHR has no routerboard: nothing.
func TestFirmwareFromRealRouterboard(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "test", "fixtures", "routeros", "7.24.4", "chateau-lte6-ax", "routerboard.txt"))
	if err != nil {
		t.Fatal(err)
	}
	cur, next := firmware(routeros.ParseKV(string(b)))
	if cur == nil || *cur != "7.24.4" || next == nil || *next != "7.24.4" {
		t.Fatalf("firmware: %v %v", cur, next)
	}
	if cur, next := firmware(map[string]string{}); cur != nil || next != nil {
		t.Error("firmware without a routerboard")
	}
}

// SPEC M3.6: the 64-bit counters by interface name; two polls make a rate,
// a counter past 2^32 included, a counter that went back none.
func TestSNMPTrafficCounters(t *testing.T) {
	d := snmpData{ifaces: map[string]map[string]any{
		oidIfDescr: {"5": []byte("ether1"), "6": []byte("ether2"), "7": []byte("lo")},
		oidIfHCIn:  {"5": uint64(5_000_000_000), "6": uint64(100)},
		oidIfHCOut: {"5": uint64(1_000), "6": uint64(200)},
	}}
	c := snmpCounters(d)
	if len(c) != 2 || c["ether1"] != [2]uint64{5_000_000_000, 1_000} {
		t.Fatalf("%v", c)
	}
	x := &extras{}
	t0 := time.Unix(1000, 0)
	ifaces := []fleet.IfaceSnap{{Name: "ether1"}, {Name: "ether2"}}
	x.rates(ifaces, c, t0)
	d.ifaces[oidIfHCIn]["5"], d.ifaces[oidIfHCOut]["5"] = uint64(5_000_000_000+125_000_000), uint64(1_000+12_500_000)
	d.ifaces[oidIfHCIn]["6"] = uint64(50) // went back: a reboot
	ifaces = []fleet.IfaceSnap{{Name: "ether1"}, {Name: "ether2"}}
	x.rates(ifaces, snmpCounters(d), t0.Add(10*time.Second))
	if ifaces[0].RxBps == nil || *ifaces[0].RxBps != 100e6 || *ifaces[0].TxBps != 10e6 || *ifaces[0].RxBytes != 125_000_000 {
		t.Fatalf("ether1: %+v", ifaces[0])
	}
	if ifaces[1].RxBps != nil {
		t.Fatalf("ether2 counter went back, still a rate: %v", *ifaces[1].RxBps)
	}
}

// SNMP first (SPEC M3.6): between full polls one SNMP read is laid over the
// interfaces of the last full poll — state and traffic from SNMP, comments,
// lists and addresses as the full poll read them; identity and version left
// as they are; another serial number hands over to the full poll.
func TestSNMPBetweenFullPolls(t *testing.T) {
	d := func(rx uint64, ether2Up int) snmpData {
		return snmpData{scalars: map[string]any{oidSysUpTime: uint32(100), oidLicVersion: []byte("7.24.4"), oidSerial: []byte("HF1234")},
			cpuLoads: []int64{10},
			ifaces: map[string]map[string]any{
				oidIfDescr:       {"1": []byte("ether1"), "2": []byte("ether2")},
				oidIfAdminStatus: {"1": 1, "2": 1},
				oidIfOperStatus:  {"1": 1, "2": ether2Up},
				oidIfHCIn:        {"1": rx, "2": uint64(0)},
				oidIfHCOut:       {"1": uint64(0), "2": uint64(0)},
				oidIfHighSpeed:   {"1": uint(1000), "2": uint(100)},
				oidIfType:        {"1": 6, "2": 6},
			}}
	}
	x := &extras{}
	rate := 5.0
	x.keepFull([]fleet.IfaceSnap{{Name: "ether1", Comment: "WAN ISP", Lists: []string{"WAN"}, Addresses: []string{"203.0.113.2/30"}, Running: true, RxBps: &rate},
		{Name: "ether2", Running: true}})
	if f := x.lastFull(); f[0].RxBps != nil || f[0].Comment != "WAN ISP" {
		t.Fatalf("kept: %+v", f[0])
	}
	target := fleet.Target{ID: 1, Serial: "HF1234"}
	t0 := time.Unix(1000, 0)
	if _, ok := snmpBetween(x, target, d(1000, 1), x.lastFull(), t0); !ok {
		t.Fatal("first SNMP poll handed over")
	}
	snap, ok := snmpBetween(x, target, d(1000+1_250_000, 2), x.lastFull(), t0.Add(10*time.Second))
	if !ok || snap.Status != "online" || snap.Via == nil || *snap.Via != "snmp" || snap.CPU == nil || *snap.CPU != 10 {
		t.Fatalf("snap: %+v", snap)
	}
	if snap.RouterOS != nil || snap.Serial != nil || snap.Identity != nil || snap.Addresses != nil {
		t.Fatalf("identity fields must be left as the full poll read them: %+v", snap)
	}
	e1, e2 := snap.Interfaces[0], snap.Interfaces[1]
	if e1.Comment != "WAN ISP" || len(e1.Lists) != 1 || e1.Addresses[0] != "203.0.113.2/30" || e1.RxBps == nil || *e1.RxBps != 1e6 {
		t.Fatalf("ether1: %+v", e1)
	}
	if e2.Running || e2.Speed != "" {
		t.Fatalf("ether2 went down over SNMP, still running or with a speed: %+v", e2)
	}
	if e1.Speed != "1Gbps" {
		t.Fatalf("ether1 speed from ifHighSpeed: %q", e1.Speed)
	}
	// another device at the address: the full poll checks it
	if _, ok := snmpBetween(x, fleet.Target{ID: 1, Serial: "OTHER"}, d(2_000_000, 1), x.lastFull(), t0.Add(20*time.Second)); ok {
		t.Fatal("another serial number was taken as this device")
	}
}

func TestSNMPFirstOf(t *testing.T) {
	on := func(fleet.Target) bool { return true }
	l := &Live{SNMPFirst: on}
	for _, c := range []struct {
		t    fleet.Target
		want bool
	}{
		{fleet.Target{Method: "ssh", CommunityEnc: "x"}, true},
		{fleet.Target{Method: "rest", CommunityEnc: "x"}, true},
		{fleet.Target{Method: "ssh"}, false},                     // no community
		{fleet.Target{Method: "snmp", CommunityEnc: "x"}, false}, // SNMP only anyway
	} {
		if got := l.snmpFirstOf(c.t); got != c.want {
			t.Errorf("%+v: %v", c.t, got)
		}
	}
	if (&Live{}).snmpFirstOf(fleet.Target{Method: "ssh", CommunityEnc: "x"}) {
		t.Error("nil SNMPFirst must mean never")
	}
}

func TestSNMPRate(t *testing.T) {
	for in, want := range map[int64]string{1000: "1Gbps", 100: "100Mbps", 10: "10Mbps", 2500: "2.5Gbps", 10000: "10Gbps", 0: "", -1: "", 25000: "25Gbps", 1234: "1234Mbps"} {
		if got := snmpRate(in); got != want {
			t.Errorf("%d: %q, want %q", in, got, want)
		}
	}
}

// queue 38: the rates read in the slow cycle go to the running ports only,
// and stay until read again
func TestSpeedsApplied(t *testing.T) {
	x := &extras{}
	ifs := func() []fleet.IfaceSnap {
		return []fleet.IfaceSnap{{Name: "ether1", Running: true}, {Name: "ether2"}, {Name: "bridge", Running: true}}
	}
	a := ifs()
	x.apply(a)
	if a[0].Speed != "" {
		t.Fatal("a speed before any read")
	}
	x.speedsRead(map[string]string{"ether1": "1Gbps", "ether2": "100Mbps"})
	x.speedsRead(nil) // not read this time: the last read stays
	b := ifs()
	x.apply(b)
	if b[0].Speed != "1Gbps" || b[1].Speed != "" || b[2].Speed != "" {
		t.Fatalf("%+v", b)
	}
}
