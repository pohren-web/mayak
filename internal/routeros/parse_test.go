package routeros

// Golden tests on output recorded from a real Chateau LTE6 ax, RouterOS
// 7.24.4 (test/fixtures/routeros/7.24.4/chateau-lte6-ax, masked). The same
// facts are checked across the three output forms RouterOS offers, so a
// parser that drifts from the others is caught.

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const chateau = "7.24.4/chateau-lte6-ax"

func fixture(t *testing.T, device, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "test", "fixtures", "routeros", filepath.FromSlash(device), name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// 1w9h15m28s
const chateauUptime = 7*24*time.Hour + 9*time.Hour + 15*time.Minute + 28*time.Second

// :serialize guessed RouterOS 7.25 to be the number 7.250000 (CHR in CI,
// 2026-11-02): such a version is refused, never shown as "7.250000".
func TestResourceFromJSONRefusesAVersionThatIsANumber(t *testing.T) {
	var m map[string]any
	if err := json.Unmarshal([]byte(fixture(t, chateau, "resource.json")), &m); err != nil {
		t.Fatal(err)
	}
	m["version"] = 7.25
	b, _ := json.Marshal(m)
	if r, err := ResourceFromJSON(string(b)); err == nil {
		t.Fatalf("accepted, version %q", r.Version)
	}
	r, err := ResourceFromAsValue("version=7.25 (stable);uptime=1h;cpu-load=1;cpu-count=1;free-memory=1;total-memory=2")
	if err != nil {
		t.Fatal(err)
	}
	if r.Version != "7.25" || r.Channel != "stable" {
		t.Fatalf("as-value: version %q channel %q", r.Version, r.Channel)
	}
}

func TestResourceAgreesAcrossTextAsValueAndJSON(t *testing.T) {
	text, err := ResourceFromText(fixture(t, chateau, "resource.txt"))
	if err != nil {
		t.Fatal("text:", err)
	}
	asValue, err := ResourceFromAsValue(fixture(t, chateau, "resource-as-value.txt"))
	if err != nil {
		t.Fatal("as-value:", err)
	}
	fromJSON, err := ResourceFromJSON(fixture(t, chateau, "resource.json"))
	if err != nil {
		t.Fatal("json:", err)
	}
	for name, r := range map[string]Resource{"text": text, "as-value": asValue, "json": fromJSON} {
		if r.Uptime != chateauUptime {
			t.Errorf("%s: uptime %v, want %v", name, r.Uptime, chateauUptime)
		}
		if r.Version != "7.24.4" || r.Channel != "stable" {
			t.Errorf("%s: version %q channel %q", name, r.Version, r.Channel)
		}
		if r.BoardName != "S53UG+5HaxD2HaxD&FG621-EA" || r.Arch != "arm64" {
			t.Errorf("%s: board %q arch %q", name, r.BoardName, r.Arch)
		}
		if r.CPULoad != 4 || r.CPUCount != 4 {
			t.Errorf("%s: cpu load %d count %d", name, r.CPULoad, r.CPUCount)
		}
		if pct, ok := r.MemoryUsedPct(); !ok || pct != 37 {
			t.Errorf("%s: memory used %d%%, want 37%%", name, pct)
		}
	}
	// exact byte counts in the structured forms; the text form is rounded to 0.1 MiB
	for name, r := range map[string]Resource{"as-value": asValue, "json": fromJSON} {
		if r.FreeMemory != 676454400 || r.TotalMemory != 1073741824 {
			t.Errorf("%s: memory %d/%d", name, r.FreeMemory, r.TotalMemory)
		}
	}
	if d := math.Abs(float64(text.FreeMemory - asValue.FreeMemory)); d > 0.05*(1<<20) {
		t.Errorf("text free-memory %d is %v bytes off", text.FreeMemory, d)
	}
}

func TestDurationForms(t *testing.T) {
	cases := map[string]time.Duration{
		"1w9h15m28s":          chateauUptime, // text print
		"1w09:15:28":          chateauUptime, // print as-value
		"1970-01-08 09:15:28": chateauUptime, // :serialize to=json
		"09:15:28":            9*time.Hour + 15*time.Minute + 28*time.Second,
		"3d02:01:00":          3*24*time.Hour + 2*time.Hour + time.Minute,
		"45m":                 45 * time.Minute,
		"1s500ms":             1500 * time.Millisecond,
		"7ms222us":            7222 * time.Microsecond, // ping, RouterOS 7
		"303us":               303 * time.Microsecond,
	}
	for in, want := range cases {
		got, err := ParseDuration(in)
		if err != nil || got != want {
			t.Errorf("ParseDuration(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "soon", "1x", "12:00", "99999999999999999999w", "20000w", "9999999:00:00",
		"0000-01-01 0:00:00", "1969-12-31 23:59:59", "9999-01-01 00:00:00"} {
		if _, err := ParseDuration(bad); err == nil {
			t.Errorf("ParseDuration(%q) accepted", bad)
		}
	}
	if s := FormatDuration(chateauUptime); s != "1w9h15m28s" {
		t.Errorf("FormatDuration = %q", s)
	}
}

func TestBytes(t *testing.T) {
	for in, want := range map[string]float64{"645.1MiB": 645.1 * (1 << 20), "128.0MiB": 128 << 20, "96137216": 96137216, "1.5GiB": 1.5 * (1 << 30), "512KiB": 512 << 10} {
		if got, err := ParseBytes(in); err != nil || math.Abs(got-want) > 1 {
			t.Errorf("ParseBytes(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
}

// RouterOS 7 prints /system health as a table, and the sensors are not called
// "temperature"/"voltage" (the v0.2.0 parsers looked for those: BUG-12).
func TestHealthTable(t *testing.T) {
	rows := ParseTable(fixture(t, chateau, "health.txt"))
	if len(rows) != 3 {
		t.Fatalf("%d rows: %v", len(rows), rows)
	}
	want := []Record{
		{"name": "cpu-temperature", "value": "48", "type": "C"},
		{"name": "board-temperature1", "value": "34", "type": "C"},
		{"name": "psu1-voltage", "value": "11.9", "type": "V"},
	}
	for i := range want {
		for k, v := range want[i] {
			if rows[i][k] != v {
				t.Errorf("row %d %s = %q, want %q", i, k, rows[i][k], v)
			}
		}
	}
	s := Sensors(rows)
	if v, ok := s.Temperature(); !ok || v != 48 {
		t.Errorf("temperature %v %v", v, ok)
	}
	if v, ok := s.Voltage(); !ok || v != 11.9 {
		t.Errorf("voltage %v %v", v, ok)
	}
}

func TestRouterboardKV(t *testing.T) {
	kv := ParseKV(fixture(t, chateau, "routerboard.txt"))
	for k, v := range map[string]string{"routerboard": "yes", "model": "S53UG+5HaxD2HaxD&FG621-EA", "serial-number": "SN000000001", "current-firmware": "7.24.4", "upgrade-firmware": "7.24.4"} {
		if kv[k] != v {
			t.Errorf("%s = %q, want %q", k, kv[k], v)
		}
	}
}

var chateauInterfaces = []Interface{
	{Name: "ether1", Type: "ether", Comment: "FirstFibre", Running: true},
	{Name: "ether2", Type: "ether", Comment: "Fibre2", Running: true},
	{Name: "ether3", Type: "ether", Slave: true},
	{Name: "ether4", Type: "ether", Slave: true},
	{Name: "ether5", Type: "ether", Slave: true},
	{Name: "bridge", Type: "bridge", Comment: "defconf", Running: true},
	{Name: "lo", Type: "loopback", Running: true},
	{Name: "lte1", Type: "lte", Disabled: true},
	{Name: "wifi1", Type: "wifi", Running: true, Slave: true},
	{Name: "wifi2", Type: "wifi", Slave: true},
}

// `running` is a flag column in `print detail`, not running=true: the v0.2.0
// SSH parser showed every port as down (BUG-12). Both forms must agree.
func TestInterfacesDetailAndAsValueAgree(t *testing.T) {
	detail := InterfacesFromDetail(fixture(t, chateau, "interface-detail.txt"))
	asValue := InterfacesFromAsValue(fixture(t, chateau, "interface-as-value.txt"))
	byName := func(list []Interface) map[string]Interface {
		m := map[string]Interface{}
		for _, i := range list {
			m[i.Name] = i
		}
		return m
	}
	d, a := byName(detail), byName(asValue)
	if len(detail) != len(chateauInterfaces) || len(asValue) != len(chateauInterfaces) {
		t.Fatalf("detail %d, as-value %d interfaces, want %d", len(detail), len(asValue), len(chateauInterfaces))
	}
	for _, want := range chateauInterfaces {
		for form, got := range map[string]Interface{"detail": d[want.Name], "as-value": a[want.Name]} {
			got.MAC = ""
			if got != want {
				t.Errorf("%s %s: got %+v, want %+v", form, want.Name, got, want)
			}
		}
		if d[want.Name].MAC == "" || d[want.Name].MAC != a[want.Name].MAC {
			t.Errorf("%s: MAC detail %q as-value %q", want.Name, d[want.Name].MAC, a[want.Name].MAC)
		}
	}
}

// Values may contain spaces without quotes; lines wrap; flags sit in columns.
func TestDetailValuesWithSpacesAndWrappedLines(t *testing.T) {
	items := ParseDetail(fixture(t, chateau, "interface-detail.txt"))
	ether1 := items[0]
	if ether1.Fields["last-link-down-time"] != "2026-09-22 05:18:22" || ether1.Fields["link-downs"] != "4" {
		t.Errorf("ether1 fields: %v", ether1.Fields)
	}
	if ether1.Fields["mtu"] != "1500" || ether1.Fields["default-name"] != "ether1" {
		t.Errorf("ether1 wrapped fields: %v", ether1.Fields)
	}
	if bridge := items[5]; bridge.Fields["mtu"] != "auto" || bridge.Comment != "defconf" {
		t.Errorf("bridge: %+v", bridge)
	}

	addrs := ParseDetail(fixture(t, chateau, "ip-address-detail.txt"))
	if len(addrs) != 3 {
		t.Fatalf("%d addresses", len(addrs))
	}
	if addrs[0].Flags["dynamic"] || addrs[0].Fields["address"] != "192.168.88.1/24" || addrs[0].Fields["interface"] != "bridge" {
		t.Errorf("address 0: %+v", addrs[0])
	}
	if !addrs[1].Flags["dynamic"] || addrs[1].Fields["interface"] != "ether2" || addrs[1].Fields["actual-interface"] != "ether2" {
		t.Errorf("address 1: %+v", addrs[1])
	}
}

func TestSplitVersion(t *testing.T) {
	for in, want := range map[string][2]string{"7.24.4 (stable)": {"7.24.4", "stable"}, "7.24.4  ( stable )": {"7.24.4", "stable"}, "7.25beta2 (testing)": {"7.25beta2", "testing"}, "7.23.5": {"7.23.5", ""},
		// a neighbour table entry of RouterOS 7.24 (a real fleet): the build time follows
		"7.22.1 (stable) 2026-03-23 14:35:15": {"7.22.1", "stable"}, " 6.49.18 (long-term) 2025-02-27 12:26:26 ": {"6.49.18", "long-term"},
		// RouterOS 7.25 (the same fleet): the build time with no channel
		"7.25.3 2026-12-07 12:09:26": {"7.25.3", ""}, "7.25.3 2026-12-07": {"7.25.3", ""}, "1.0.11.40": {"1.0.11.40", ""}} {
		v, c := SplitVersion(in)
		if v != want[0] || c != want[1] {
			t.Errorf("SplitVersion(%q) = %q %q", in, v, c)
		}
	}
}

// SPEC M16.9: a MikroTik neighbour may report no platform; its version
// tells it (as RouterOS 7.24 announces a cAP on a real fleet).
func TestIsRouterOSVersion(t *testing.T) {
	for _, s := range []string{"7.22.1 (stable) 2026-03-23 14:35:15", "7.24.5 (stable)", "7.25beta2 (testing)", "6.49.18 (long-term)", "7.16 (stable)", "7.21rc3 (development)",
		"7.25.3 2026-12-07 12:09:26", "7.26beta1 2027-01-10 08:00:00"} {
		if !IsRouterOSVersion(s) {
			t.Errorf("%q: not RouterOS", s)
		}
	}
	for _, s := range []string{"", "7.22.1", "1.2.3 (stable)", "15.2(4)E10", "Cisco IOS Software, 15.2", "7.22.1 (beta)", "7.x (stable)", "Linux 5.10 (stable)",
		"1.0.11.40 2026-12-07 12:09:26", "7.25.3 build 2026-12-07", "7.25.3 2026-12-07 12:09:26 extra"} {
		if IsRouterOSVersion(s) {
			t.Errorf("%q: taken for RouterOS", s)
		}
	}
	if v := CleanVersion("7.22.1 (stable) 2026-03-23 14:35:15"); v != "7.22.1 (stable)" {
		t.Fatal(v)
	}
	if v := CleanVersion(" 15.2(4)E10 "); v != "15.2(4)E10" {
		t.Fatal(v)
	}
	if v := CleanVersion("7.25.3 2026-12-07 12:09:26"); v != "7.25.3" {
		t.Fatal(v)
	}
	n := NeighborsFromRecords([]Record{{"interface": "ether2,bridge", "identity": "MikroTik-CAP-AC", "board": "RBcAPGi-5acD2nD",
		"version": "7.22.1 (stable) 2026-03-23 14:35:15", "mac-address": "48:A9:8A:00:00:01"}})
	if n[0].Version != "7.22.1 (stable)" || n[0].Platform != "" || n[0].Interface != "ether2" {
		t.Fatalf("%+v", n[0])
	}
}

func TestAddressesFromAsValue(t *testing.T) {
	// the form of `:put [/ip address print as-value]`: records separated by .id
	out := ".id=*1;actual-interface=bridge;address=192.168.88.1/24;disabled=false;dynamic=false;interface=bridge;invalid=false;network=192.168.88.0;" +
		".id=*2;actual-interface=ether2;address=203.0.113.10/25;disabled=false;dynamic=true;interface=ether2;invalid=false;network=203.0.113.0;" +
		".id=*3;address=10.9.9.1/24;disabled=true;interface=ether3;invalid=false;network=10.9.9.0;" +
		".id=*4;address=10.8.8.1/24;disabled=false;interface=ether4;invalid=true;network=10.8.8.0"
	got := AddressesFromAsValue(out)
	if len(got) != 2 || got[0] != "192.168.88.1" || got[1] != "203.0.113.10" {
		t.Fatalf("addresses %v", got)
	}
	if got := AddressesFromAsValue(""); got == nil || len(got) != 0 {
		t.Fatalf("empty output: %v (want an empty, non-nil list: collected, none)", got)
	}
	v6 := ".id=*1;address=2001:db8::1/64;advertise=true;disabled=false;interface=bridge;invalid=false"
	if got := AddressesFromAsValue(v6); len(got) != 1 || got[0] != "2001:db8::1" {
		t.Fatalf("IPv6: %v", got)
	}

	// uplinks (SPEC M17.2): the same records by interface, with the prefix
	by := AddressesByInterface(append(ParseAsValue(out), ParseAsValue(v6)...))
	if len(by) != 2 || len(by["bridge"]) != 2 || by["bridge"][0] != "192.168.88.1/24" || by["bridge"][1] != "2001:db8::1/64" || by["ether2"][0] != "203.0.113.10/25" {
		t.Fatalf("by interface: %v", by)
	}
}

func TestDevicePageParsers(t *testing.T) {
	// /ip service in RouterOS 7: configured services plus dynamic entries for
	// the connections in use; list values continue after ';'
	svc := ParseAsValue(".id=*1;available-from=10.0.0.0/8;192.168.0.0/16;disabled=false;dynamic=false;name=ssh;port=22;" +
		".id=*2;disabled=true;dynamic=false;name=telnet;port=23;" +
		".id=*3;connection=true;dynamic=true;local=10.0.0.1:22;name=ssh;proto=tcp;remote=10.0.0.9:50000")
	got := ServicesFromRecords(svc)
	if len(got) != 2 || got[0] != (Service{Name: "ssh", Port: 22, From: "10.0.0.0/8,192.168.0.0/16"}) || !got[1].Disabled {
		t.Fatalf("services %+v", got)
	}

	vlans := ParseAsValue(".id=*1;bridge=bridge;current-tagged=bridge;ether1;current-untagged=ether2;disabled=false;tagged=bridge,ether1;untagged=ether2;vlan-ids=10;" +
		".id=*2;bridge=bridge;current-tagged=bridge;ether1;ether3;current-untagged=;disabled=false;vlan-ids=20-22;" +
		".id=*3;bridge=bridge;current-tagged=;current-untagged=ether3;disabled=false;vlan-ids=30")
	roles := VLANRoles(vlans)
	check := func(port, role string, ids ...int) {
		t.Helper()
		r := roles[port]
		if r.Role != role || fmt.Sprint(r.IDs) != fmt.Sprint(ids) {
			t.Errorf("%s: %+v, want %s %v", port, r, role, ids)
		}
	}
	check("ether1", "trunk", 10, 20, 21, 22)
	check("ether2", "access", 10)
	check("ether3", "hybrid", 20, 21, 22, 30)
	if _, ok := roles["ether9"]; ok {
		t.Error("a port without VLAN entries got a role")
	}

	n := NeighborsFromRecords(ParseAsValue(".id=*1;address=10.0.0.2;board=RB5009UPr+S+;identity=core-sw;interface=ether1,bridge;mac-address=02:00:00:00:00:02;platform=MikroTik;version=7.24.4"))
	if len(n) != 1 || n[0].Interface != "ether1" || n[0].Identity != "core-sw" {
		t.Fatalf("neighbors %+v", n)
	}
	c := Counters(ParseAsValue(".id=*1;name=ether1;rx-byte=1000;tx-byte=2000;.id=*2;name=ether2;rx-byte=x;tx-byte=5"))
	if len(c) != 1 || c["ether1"] != [2]uint64{1000, 2000} {
		t.Fatalf("counters %v", c)
	}
}

// The same readers on the real router: /ip service of 7.24.4 lists the
// configured services plus dynamic entries (open connections, resolver,
// DHCP, reverse proxy); this router has no neighbours and no bridge VLANs.
func TestDevicePageOnRealRouter(t *testing.T) {
	got := ServicesFromRecords(ParseAsValue(fixture(t, chateau, "ip-service-as-value.txt")))
	var names []string
	byName := map[string]Service{}
	for _, s := range got {
		names = append(names, s.Name)
		byName[s.Name] = s
	}
	if fmt.Sprint(names) != "[ftp ssh telnet www www-ssl reverse-proxy winbox api api-ssl]" {
		t.Fatalf("services %v (dynamic entries must be left out)", names)
	}
	const mgmt = "192.168.88.0/24,203.0.113.100/32,203.0.113.10/32,203.0.113.101/32,192.0.2.10/32,198.51.100.100/32"
	for _, name := range []string{"ssh", "www-ssl", "winbox"} {
		if s := byName[name]; s.Disabled || s.From != mgmt {
			t.Errorf("%s: %+v", name, s)
		}
	}
	if s := byName["telnet"]; !s.Disabled || s.Port != 23 || s.From != "" {
		t.Errorf("telnet: %+v", s)
	}
	c := Counters(ParseAsValue(fixture(t, chateau, "interface-stats-as-value.txt")))
	if len(c) != 10 || c["ether1"] != [2]uint64{102158787054, 8273901890} || c["wifi2"] != [2]uint64{5935826784, 26123467759} {
		t.Errorf("counters %v", c)
	}
	for _, f := range []string{"ip-neighbor-as-value.txt", "bridge-vlan-as-value.txt"} {
		if recs := ParseAsValue(fixture(t, chateau, f)); len(recs) != 0 {
			t.Errorf("%s: %d records from empty output", f, len(recs))
		}
	}
}

// BGP sessions recorded on a CHR 7.24.4 peering with a test speaker: the same
// session up and after the peer dropped, over SSH (as-value) and REST.
func TestBGPSessionsUpAndDown(t *testing.T) {
	const dir = "7.24.4/chr-bgp"
	var upJSON, downJSON []Record
	for name, dst := range map[string]*[]Record{"session-up.json": &upJSON, "session-down.json": &downJSON} {
		if err := json.Unmarshal([]byte(fixture(t, dir, name)), dst); err != nil {
			t.Fatal(name, err)
		}
	}
	up := [][]BGPSession{BGPSessionsFromRecords(ParseAsValue(fixture(t, dir, "session-up-as-value.txt"))), BGPSessionsFromRecords(upJSON)}
	down := [][]BGPSession{BGPSessionsFromRecords(ParseAsValue(fixture(t, dir, "session-down-as-value.txt"))), BGPSessionsFromRecords(downJSON)}
	for i, form := range []string{"as-value", "json"} {
		u, d := up[i], down[i]
		if len(u) != 1 || len(d) != 1 {
			t.Fatalf("%s: %d up, %d down sessions", form, len(u), len(d))
		}
		s := u[0]
		if s.Name != "to-peer-1" || s.Instance != "lab" || s.RemoteAddress != "10.0.2.2" || s.RemoteAS != "65001" || s.LocalAS != "65000" ||
			!s.Established || s.Uptime <= 0 || s.Prefixes == nil || *s.Prefixes != 0 || s.LastStarted == "" {
			t.Errorf("%s up: %+v", form, s)
		}
		if x := d[0]; x.Name != "to-peer-1" || x.Established || x.Uptime != 0 || x.RemoteAS != "65001" || x.LastStarted != s.LastStarted {
			t.Errorf("%s down: %+v", form, x)
		}
	}
	for in, want := range map[string]time.Duration{"00:00:32.250": 32 * time.Second, "750ms": 750 * time.Millisecond, "32s250ms": 32250 * time.Millisecond,
		"1d02:03:04.500": 26*time.Hour + 3*time.Minute + 4*time.Second, "": 0, "soon": 0} {
		if got := BGPUptime(in); got != want {
			t.Errorf("BGPUptime(%q) = %v, want %v", in, got, want)
		}
	}
	if s := BGPSessionsFromRecords(ParseAsValue("")); len(s) != 0 {
		t.Fatalf("no BGP: %v", s)
	}
}

// SPEC M3.4: every sensor of /system health is kept as the router names it -
// fans in RPM and power-supply states (no type) too; a row that is not a
// plain name and value is left out, and a long table is cut.
func TestSensorList(t *testing.T) {
	got := Sensors(ParseTable(fixture(t, chateau, "health.txt"))).List()
	want := []Sensor{{"cpu-temperature", "48", "C"}, {"board-temperature1", "34", "C"}, {"psu1-voltage", "11.9", "V"}}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("chateau: %v", got)
	}
	// a router with fans and two power supplies (CCR-shaped; no CCR in the lab)
	ccr := Sensors{
		{"name": "fan1-speed", "value": "5640", "type": "RPM"},
		{"name": "psu1-state", "value": "ok", "type": ""},
		{"name": "psu2-state", "value": "fail", "type": ""},
		{"name": "Bad Name", "value": "1", "type": "C"},
		{"name": "x", "value": "<script>", "type": "C"},
		{"name": "y", "value": "", "type": "C"},
		{"name": "z", "value": "1", "type": "far too long"},
	}.List()
	if len(ccr) != 3 || ccr[0].Type != "RPM" || ccr[2] != (Sensor{"psu2-state", "fail", ""}) {
		t.Fatalf("ccr: %v", ccr)
	}
	many := Sensors{}
	for i := 0; i < 50; i++ {
		many = append(many, Record{"name": fmt.Sprintf("t%d", i), "value": "1", "type": "C"})
	}
	if n := len(many.List()); n != maxSensors {
		t.Fatalf("%d sensors kept, want %d", n, maxSensors)
	}
	if l := (Sensors{}).List(); l == nil || len(l) != 0 {
		t.Fatalf("no sensors: %v", l)
	}
}

func TestIdentity(t *testing.T) {
	for in, want := range map[string]string{
		"office-sw-2\r\n":       "office-sw-2",
		"  Склад 2 \n":          "Склад 2",
		"":                      "",
		"a\x1bb":                "",
		strings.Repeat("x", 65): "",
		strings.Repeat("x", 64): strings.Repeat("x", 64),
	} {
		if got := Identity(in); got != want {
			t.Errorf("Identity(%q) = %q, want %q", in, got, want)
		}
	}
}
