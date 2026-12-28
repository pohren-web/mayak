package poller

// Built-in device simulator — a faithful port of the v0.2.0 src/mikrotik/mock.js
// (same hash, same derived values), so the UI, WebSocket and charts can be
// exercised without touching a real fleet.

import (
	"context"
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"mayak/internal/fleet"
	"mayak/internal/routeros"
)

type Mock struct {
	// AddressLists: the lists counted (SPEC M17.6); a router tagged
	// sim-big-list has 100 000 entries in each, the others a few
	AddressLists func(fleet.Target) []string
	// Log: the logins in the routers' own logs (queue 80); nil: none
	Log *MockLog
	// Fleet: all devices polled, for the simulated cabling (mock_map.go); nil: none
	Fleet func() []fleet.Target
}

// mockLast: when each simulated device was last polled (byte counters).
var mockLast sync.Map

// mockSince: seconds since the device's previous poll (0 for the first).
func mockSince(id int64, now time.Time) float64 {
	prev, had := mockLast.Swap(id, now)
	if !had {
		return 0
	}
	return now.Sub(prev.(time.Time)).Seconds()
}

type mockBoard struct {
	board, arch string
	poe         bool
	ports       int
}

// mockCertBase: the simulated certificates end at fixed times, counted from
// the start of the simulator — a certificate does not move with every poll.
var mockCertBase = time.Now().Truncate(time.Second)

var mockBoards = []mockBoard{
	{"hAP ax^2", "arm64", false, 5},
	{"RB5009UPr+S+IN", "arm64", true, 8},
	{"CRS326-24G-2S+", "arm", false, 26},
	{"CRS320-8P-8B-4S+", "arm", true, 16},
	{"cAP ax", "arm64", false, 2},
	{"wAP ax", "arm64", false, 1},
}

var mockVersions = []struct{ v, ch string }{
	{"7.24.4", "stable"}, {"7.24.1", "stable"}, {"7.23.5", "long-term"}, {"7.23.4", "long-term"},
}

// fnv1a32 over UTF-16 code units, like the JS version (ASCII input in practice).
func fnv1a32(s string) uint32 {
	h := uint32(2166136261)
	for _, r := range s {
		h ^= uint32(r)
		h *= 16777619
	}
	return h
}

// pickIdx mirrors pick(arr, seed) for a possibly negative seed.
func pickIdx(n int, seed int64) int { return int(((seed % int64(n)) + int64(n)) % int64(n)) }

func wobble(base, amp, seed float64, t int64) float64 {
	return math.Max(0, base+amp*math.Sin(float64(t)/60000+seed)+(rand.Float64()-0.5)*amp*0.3)
}

func f(v float64) *float64 { return &v }
func sp(v string) *string  { return &v }
func bp(v bool) *bool      { return &v }

func (m Mock) Probe(_ context.Context, t fleet.Target) fleet.Snapshot {
	// one router at either of its addresses (SPEC M17.8): the same simulated
	// router, told apart by its first address; sim-down-<address> makes one
	// address silent
	first := t.Host
	if t.First != "" {
		first = t.First
	}
	if hasTag(t, "sim-down-"+t.Host) {
		return fleet.Snapshot{Status: "offline", Error: "simulated: no response at " + t.Host}
	}
	seed := fnv1a32(fmt.Sprintf("%d:%s", t.ID, first))
	s := float64(seed)
	if seed%17 == 0 {
		return fleet.Snapshot{Status: "offline", Error: "simulated: no response"}
	}
	if mockCut(t.ID) {
		return fleet.Snapshot{Status: "offline", Error: "simulated: no response since a command cut the uplink"}
	}
	if t.Username != "" {
		routeros.NoteLogin(t.Host, t.Username) // the simulated router let the polling account in
	}
	booted, rebooted := mockBooted(t.ID)
	if rebooted && booted < 5*time.Second {
		return fleet.Snapshot{Status: "offline", Error: "simulated: rebooting"}
	}
	b := mockBoards[pickIdx(len(mockBoards), int64(seed))]
	if w, ok := mockWired(t); ok { // SPEC M12: a switch is a switch there
		b = w
	}
	ver := mockVersions[pickIdx(len(mockVersions), int64(seed>>3))]
	ver.v, ver.ch = mockVersion(t.ID, seed)
	now := time.Now().UnixMilli()
	half := float64(int32(seed) >> 1) // JS `seed >> 1` is a signed 32-bit shift

	snap := fleet.Snapshot{
		Status: "online", RouterOS: sp(ver.v), Channel: sp(ver.ch), Board: sp(b.board), Arch: sp(b.arch),
		Serial:     sp(fmt.Sprintf("MOCK%08X", seed)),
		SoftwareID: sp(fmt.Sprintf("%d-%d", seed%9000+1000, seed%9000+1000)),
		DevMode:    sp("basic"), ReadOnly: bp(seed%11 == 0),
		CPU:    f(math.Round(wobble(float64(seed%5), 6, s, now))),
		Memory: f(math.Round(wobble(float64(30+seed%40), 8, half, now))),
		Uptime: sp(fmt.Sprintf("%dd %dh %dm", 1+seed%30, seed%24, seed%60)),
	}
	if rebooted {
		snap.Uptime = sp(fmt.Sprintf("%dm%ds", int(booted.Minutes()), int(booted.Seconds())%60))
	}
	// RouterBOARD firmware: the installed RouterOS brings its own; some boards
	// were never upgraded
	snap.BGP = mockBGP(t)
	flagged := hasTag(t, "sim-flagged") // device-mode flagged (SPEC M9.3)
	snap.DevFlagged = &flagged
	snap.FirmwareCurrent, snap.FirmwareUpgrade = sp(ver.v), sp(ver.v)
	if seed%5 == 0 {
		snap.FirmwareCurrent = sp("7.15.2")
	}
	if b.arch == "arm64" {
		snap.Temperature = f(math.Round(wobble(float64(52+seed%12), 4, s, now)))
	}
	if b.poe {
		snap.Voltage = f(math.Round(wobble(53, 2, s, now)*10) / 10)
	} else if seed%3 == 0 {
		snap.Voltage = f(23.7)
	}

	// identity and /system health (SPEC M3.4): some routers still carry the
	// factory name; some have fans and two power supplies, one of them off
	snap.Identity = sp(t.Name)
	if seed%6 == 0 {
		snap.Identity = sp("MikroTik")
	}
	snap.Health = []fleet.HealthSensor{}
	if snap.Temperature != nil {
		snap.Health = append(snap.Health, fleet.HealthSensor{Name: "cpu-temperature", Value: fmt.Sprint(*snap.Temperature), Type: "C"})
	}
	if snap.Voltage != nil {
		snap.Health = append(snap.Health, fleet.HealthSensor{Name: "psu1-voltage", Value: fmt.Sprint(*snap.Voltage), Type: "V"})
	}
	if seed%4 == 0 {
		psu2 := "ok"
		if seed%8 == 0 {
			psu2 = "fail"
		}
		snap.Health = append(snap.Health,
			fleet.HealthSensor{Name: "fan1-speed", Value: fmt.Sprint(4800 + seed%600), Type: "RPM"},
			fleet.HealthSensor{Name: "fan2-speed", Value: fmt.Sprint(4700 + seed%500), Type: "RPM"},
			fleet.HealthSensor{Name: "psu1-state", Value: "ok"},
			fleet.HealthSensor{Name: "psu2-state", Value: psu2})
	}

	snap.SFP = []fleet.SFPSnap{} // SFP optics (SPEC M3.5): read below, on the boards with cages
	running := int(math.Max(1, math.Round(float64(b.ports)*0.4)))
	secs := mockSince(t.ID, time.Now()) // uplink traffic (SPEC M17.2): bytes since the previous poll
	for i := 1; i <= b.ports; i++ {
		up := i <= running
		if i == 1 && hasTag(t, "sim-uplink-down") {
			up = false
		}
		if hasTag(t, fmt.Sprintf("sim-port-down-ether%d", i)) { // queue 90
			up = false
		}
		sfp := b.ports > 8 && i > b.ports-2
		iface := fleet.IfaceSnap{Name: fmt.Sprintf("ether%d", i), Type: "ether", Running: up}
		if sfp {
			iface.Name, iface.Type = fmt.Sprintf("sfp-sfpplus%d", i-(b.ports-2)), "sfp"
			snap.SFP = append(snap.SFP, mockSFP(t, iface.Name, i == b.ports-1, s+float64(i), now))
		}
		zero := 0.0
		iface.RxBps, iface.TxBps = &zero, &zero
		si := s + float64(i)
		if up {
			iface.Speed = []string{"1G", "1G", "100M"}[(uint64(seed)+uint64(i))%3]
			if sfp {
				iface.Speed = "10G"
			}
			if i == 1 && !hasTag(t, "sim-no-wan") { // the provider link: 1G, or fallen back to 100M (queue 41-42)
				iface.Speed = "1G"
				if hasTag(t, "sim-uplink-slow") {
					iface.Speed = "100M"
				}
			}
			iface.RxBps = f(math.Round(wobble(2e6, 4e6, si, now)))
			iface.TxBps = f(math.Round(wobble(1e6, 3e6, si, now)))
			if b.poe && i%2 == 0 {
				iface.PoeWatts = f(math.Round(wobble(4, 2, si, now)*10) / 10)
			}
		}
		switch {
		case i == 1:
			iface.VlanRole, iface.VlanIDs = "trunk", []int{10, 20, 30}
		case up:
			iface.VlanRole, iface.VlanIDs = "access", []int{10}
		}
		if up && i <= 2 {
			iface.Neighbor = fmt.Sprintf("neighbor-%d", (uint64(seed)+uint64(i))%100)
		}
		if i == min(2, b.ports) { // topology (SPEC M12): the router it hangs off, seen on its second port (its only one on a one-port board; up then)
			if to := mockUpstream(t); to != "" {
				iface.Neighbor, iface.Running = to, true
			}
		}
		if i == 1 && !hasTag(t, "sim-no-wan") { // the provider link (SPEC M17.2): never quite idle
			iface.Comment = "WAN uplink"
			if up {
				iface.RxBps, iface.TxBps = f(*iface.RxBps+2e5), f(*iface.TxBps+5e4)
			}
			iface.Addresses = []string{fmt.Sprintf("198.51.100.%d/30", 1+seed%250)}
			if hasTag(t, "sim-ipv6") { // queue 167
				iface.Addresses = append(iface.Addresses, "2001:db8:77::1/64", "fe80::1/64")
			}
			if hasTag(t, "sim-uplink-addr2") {
				iface.Addresses = []string{"198.51.100.254/30"}
			}
		}
		if secs > 0 && iface.RxBps != nil && iface.TxBps != nil {
			rx, tx := uint64(*iface.RxBps*secs/8), uint64(*iface.TxBps*secs/8)
			iface.RxBytes, iface.TxBytes, iface.Secs = &rx, &tx, secs
		}
		if i == 1 { // port labels (SPEC M16.12): sim-label-<name> labels the first port "to <name>"; sim-label-neighbor names what is seen there
			for _, tag := range t.Tags {
				if v, ok := strings.CutPrefix(tag, "sim-label-"); ok && v != "" {
					if v == "neighbor" {
						v = iface.Neighbor
					}
					iface.Comment = "to " + v
				}
			}
		}
		snap.Interfaces = append(snap.Interfaces, iface)
	}
	snap.Interfaces = append(snap.Interfaces, fleet.IfaceSnap{Name: "bridge-local", Type: "bridge", Running: true, VlanRole: "trunk", VlanIDs: []int{10, 20, 30}})
	// a WireGuard interface (SPEC M17.1: its tab shown only then) on one router
	// in three, or tagged sim-wireguard; sim-no-wireguard never
	if (seed%3 == 0 || hasTag(t, "sim-wireguard")) && !hasTag(t, "sim-no-wireguard") {
		snap.Interfaces = append(snap.Interfaces, fleet.IfaceSnap{Name: "wg-home", Type: "wg", Running: true, Addresses: []string{"10.99.0.1/24"}})
	}
	// an LTE modem (SPEC M4.8) on a router tagged sim-lte; sim-lte-weak at
	// the cell's edge
	snap.LTE = []fleet.LTESnap{}
	if hasTag(t, "sim-lte") || hasTag(t, "sim-lte-weak") {
		lte := fleet.IfaceSnap{Name: "lte1", Type: "lte", Running: true, RxBps: f(math.Round(wobble(3e6, 2e6, s+40, now))), TxBps: f(math.Round(wobble(5e5, 3e5, s+41, now)))}
		if secs > 0 {
			rx, tx := uint64(*lte.RxBps*secs/8), uint64(*lte.TxBps*secs/8)
			lte.RxBytes, lte.TxBytes, lte.Secs = &rx, &tx, secs
		}
		snap.Interfaces = append(snap.Interfaces, lte)
		snap.LTE = append(snap.LTE, mockLTE(hasTag(t, "sim-lte-weak"), s, now))
	}
	// Wi-Fi (SPEC M4.5) on a router tagged sim-wifi or sim-capsman
	wifiIfaces, wifi := mockWiFi(t, s, now)
	snap.Interfaces = append(snap.Interfaces, wifiIfaces...)
	snap.WiFi = wifi
	snap.Routing = mockRouting(t, uint64(seed)) // SPEC M4.11, M4.9
	// device page: IP services and discovery neighbours
	snap.Services = mockServiceList(t.ID, seed)
	// certificates (SPEC M16.7): the REST certificate of every router; some end
	// soon, one in seven has ended
	end := mockCertBase.Add(time.Duration(200+seed%400) * 24 * time.Hour)
	switch {
	case seed%7 == 0:
		end = mockCertBase.Add(-48 * time.Hour)
	case seed%3 == 0:
		end = mockCertBase.Add(time.Duration(2+seed%20)*24*time.Hour + time.Hour)
	}
	snap.Certs = []fleet.CertSnap{{Name: "rest-cert", CommonName: t.Name, Expires: end},
		{Name: "rest-ca", CommonName: "lab CA", Expires: mockCertBase.Add(3000 * 24 * time.Hour)}}
	uc := mockUpdateChannel(t.ID, ver.ch)
	snap.UpdateChannel = &uc
	snap.Neighbors = []fleet.NeighborSnap{}
	for _, i := range snap.Interfaces {
		if i.Neighbor != "" {
			n := fleet.NeighborSnap{Interface: i.Name, Identity: i.Neighbor, Platform: "MikroTik",
				Board: mockBoards[pickIdx(len(mockBoards), int64(seed)+int64(len(i.Name)))].board, Version: ver.v}
			// a simulated neighbour that is no device here reports a documentation
			// address (192.0.2.100-199): discovery (SPEC M12) can add it; every
			// fourth reported none and has it from the ARP table (SPEC M16.9)
			var k int
			if _, err := fmt.Sscanf(i.Neighbor, "neighbor-%d", &k); err == nil {
				n.Address, n.FromARP = fmt.Sprintf("192.0.2.%d", 100+k), k%4 == 0
				// every third as a real RouterOS 7.24 announces itself: no platform,
				// the build time after the channel (SPEC M16.9)
				if k%3 == 0 {
					n.Platform, n.Version = "", ver.v+" ("+ver.ch+") 2026-03-23 14:35:15"
					if k%2 == 0 { // as 7.25 does: the build time with no channel
						n.Version = ver.v + " 2026-12-07 12:09:26"
					}
				}
			}
			snap.Neighbors = append(snap.Neighbors, n)
		}
	}
	// its host, plus a LAN address of its own (syslog attribution)
	snap.Addresses = []string{fmt.Sprintf("10.%d.%d.1", 100+seed%100, seed>>8&255)}
	if ip := net.ParseIP(strings.Trim(t.Host, "[]")); ip != nil {
		snap.Addresses = append(snap.Addresses, ip.String())
	}
	if seed%2 == 0 {
		snap.Interfaces = append(snap.Interfaces, fleet.IfaceSnap{Name: "vlan-10-mgmt", Type: "vlan", Running: true, VlanIDs: []int{10}})
	}
	if m.AddressLists != nil {
		if names := m.AddressLists(t); len(names) > 0 {
			snap.AddressLists = map[string]int{}
			for i, n := range names {
				snap.AddressLists[n] = 10 + int(seed%30) + i
				if hasTag(t, "sim-big-list") {
					snap.AddressLists[n] = 100000
				}
			}
		}
	}
	mockRouterState(t, seed, s, now, &snap) // queue 63-66
	m.cabling(t, &snap)                     // SPEC M12
	// how the poll read it (SPEC M3.6): a device tagged snmp-first that has a
	// community shows as read over SNMP
	via := t.Method
	if via == "" {
		via = "ssh"
	}
	if hasTag(t, fleet.SNMPFirstTag) && t.CommunityEnc != "" {
		via = "snmp"
	}
	snap.Via = &via
	return snap
}

func mockServiceList(id int64, seed uint32) []fleet.ServiceSnap {
	return mockServices(id, []fleet.ServiceSnap{{Name: "api", Port: 8728, Disabled: true}, {Name: "api-ssl", Port: 8729, Disabled: true},
		{Name: "ftp", Port: 21, Disabled: true}, {Name: "ssh", Port: 22}, {Name: "telnet", Port: 23, Disabled: true},
		{Name: "winbox", Port: 8291, Allowed: "10.0.0.0/8"}, {Name: "www", Port: 80, Disabled: seed%2 == 0}, {Name: "www-ssl", Port: 443, Disabled: seed%2 == 1}})
}

// Export: a plausible, stable export per simulated device; it changes when
// the device is renamed (a way to see a diff in the demo).
func (Mock) Export(_ context.Context, t fleet.Target) (string, error) {
	seed := fnv1a32(fmt.Sprintf("%d:%s", t.ID, t.Host))
	if seed%17 == 0 || mockCut(t.ID) {
		return "", errors.New("simulated: no response")
	}
	ver := mockVersions[pickIdx(len(mockVersions), int64(seed>>3))]
	b := mockBoards[pickIdx(len(mockBoards), int64(seed))]
	var sb strings.Builder
	fmt.Fprintf(&sb, "# %s by RouterOS %s\n# software id = %04d-%04d\n#\n# model = %s\n# serial number = MOCK%08X\n",
		time.Now().UTC().Format("2006-01-02 15:04:05"), ver.v, seed%9000+1000, seed%9000+1000, b.board, seed)
	sb.WriteString("/interface bridge\nadd admin-mac=02:00:00:00:00:01 auto-mac=no comment=defconf name=bridge-local\n")
	sb.WriteString("/interface bridge port\n")
	for i := 2; i <= b.ports && i <= 8; i++ {
		fmt.Fprintf(&sb, "add bridge=bridge-local interface=ether%d\n", i)
	}
	fmt.Fprintf(&sb, "/ip address\nadd address=10.%d.%d.1/24 interface=bridge-local network=10.%d.%d.0\n", 100+seed%100, seed>>8&255, 100+seed%100, seed>>8&255)
	sb.WriteString("/ip dns\nset allow-remote-requests=yes servers=1.1.1.1,9.9.9.9\n")
	sb.WriteString("/ip firewall filter\n")
	if hasTag(t, "sim-open-dns") { // queue 91: its DNS answers the internet
		sb.WriteString("add action=accept chain=input comment=DNS dst-port=53 protocol=udp\n")
	}
	sb.WriteString("add action=accept chain=input connection-state=established,related\nadd action=drop chain=input in-interface=ether1\n")
	if hasTag(t, "sim-vpn") { // queue 155: what an export leaves out without a word
		sb.WriteString("/ip service\nset www-ssl certificate=www disabled=no\n/ppp secret\nadd name=anna profile=vpn service=l2tp\n")
		if hasTag(t, "sim-vpn2") {
			sb.WriteString("add name=boris profile=vpn service=l2tp\n")
		}
	}
	if hasTag(t, "sim-second-isp") { // queue 171: its comment names no provider
		sb.WriteString("/ip dhcp-client\nadd interface=ether2\n")
	}
	if hasTag(t, "sim-ipv6-shut") {
		sb.WriteString("/ipv6 firewall filter\nadd action=accept chain=input protocol=icmpv6\nadd action=drop chain=input in-interface=ether1\n")
	}
	if hasTag(t, "sim-radius") { // queue 186
		sb.WriteString("/ppp aaa\nset use-radius=yes\n")
	}
	if hasTag(t, "sim-pptp") { // queue 161
		sb.WriteString("/interface pptp-server server\nset enabled=yes\n/interface l2tp-server server\nset enabled=yes use-ipsec=yes\n" +
			"/ppp secret\nadd name=vera service=pptp\nadd name=gleb\nadd disabled=yes name=old service=pptp\nadd name=lev service=l2tp\n")
	}
	fmt.Fprintf(&sb, "/system identity\nset name=%s\n", t.Name)
	sb.WriteString("/system ntp client\nset enabled=yes\n")
	return sb.String(), nil
}

// mockUpstream: the device a simulated one is cabled to (SPEC M12):
// sim-link-<name> says so; else a demo access point or switch "<p>-…" hangs
// off its site's "<p>-gw".
func mockUpstream(t fleet.Target) string {
	for _, tag := range t.Tags {
		if v, ok := strings.CutPrefix(tag, "sim-link-"); ok && v != "" {
			return v
		}
	}
	if p, rest, ok := strings.Cut(t.Name, "-"); ok && !strings.HasPrefix(rest, "gw") && hasTag(t, "demo") {
		return p + "-gw"
	}
	return ""
}

// mockSFP: the module of a simulated cage. The first cage carries a 10 km
// LR module with light; the second one a module that sees none (a cut
// fibre: rx-los, no receive power). sim-sfp-weak makes the light faint.
func mockSFP(t fleet.Target, port string, lit bool, s float64, now int64) fleet.SFPSnap {
	m := fleet.SFPSnap{Port: port, Name: port, Vendor: "MikroTik", PartNumber: "S+31DLC10D", Type: "SFP/SFP+/SFP28/SFP56", Wavelength: "1310nm",
		TxPower: f(-math.Round(wobble(2, 0.3, s, now)*1000) / 1000), // wobble stays >= 0: dBm the other way round
		Temp:    f(math.Round(wobble(38, 3, s, now)*10) / 10),
		Voltage: f(math.Round(wobble(3.29, 0.02, s, now)*1000) / 1000),
		BiasMA:  f(math.Round(wobble(32, 2, s, now)*10) / 10)}
	if !lit {
		m.RxLoss = true
		return m
	}
	rx := 4.5
	if hasTag(t, "sim-sfp-weak") {
		rx = 23
	}
	m.RxPower = f(-math.Round(wobble(rx, 0.4, s, now)*1000) / 1000)
	return m
}

// mockLTE: a modem registered with a provider; the signal moves a little
// with every read. At the cell's edge RSRP is around -118 dBm.
func mockLTE(weak bool, s float64, now int64) fleet.LTESnap {
	base := 95.0
	if weak {
		base = 118
	}
	return fleet.LTESnap{Port: "lte1", Name: "lte1", Registration: "registered", Operator: "25503", Technology: "Evolved 3G (LTE)",
		Band: "B3@20Mhz earfcn: 1300 phy-cellid: 304", CellID: "44436007", PhyCellID: "304",
		RSRP: f(-math.Round(wobble(base, 3, s, now))), RSRQ: f(-math.Round(wobble(11, 2, s+1, now))),
		SINR: f(math.Round(wobble(12, 4, s+2, now))), RSSI: f(-math.Round(wobble(base-28, 3, s+3, now)))}
}

// mockWiFi (SPEC M4.5): what a router tagged sim-wifi (the wifi package: two
// radios and a guest AP) or sim-capsman (a /caps-man manager with two access
// points) would print, read through the same reader as a real one. The
// security profile carries a passphrase: the reader must drop it.
func mockWiFi(t fleet.Target, s float64, now int64) ([]fleet.IfaceSnap, *fleet.WiFiSnap) {
	menus := map[string][]routeros.Record{}
	var ifaces []fleet.IfaceSnap
	mac := func(i int) string { return mockStation(t.ID, i) }
	client := func(i int, iface string) routeros.Record {
		return routeros.Record{".id": fmt.Sprintf("*%X", i+1), "interface": iface, "mac-address": mac(i),
			"signal":  fmt.Sprintf("%.0f", -math.Round(wobble(58+float64(i%4)*6, 6, s+float64(i), now))),
			"tx-rate": []string{"1200Mbps", "866.7Mbps", "144.4Mbps"}[i%3], "rx-rate": []string{"960Mbps", "650Mbps", "72.2Mbps"}[i%3],
			"uptime": fmt.Sprintf("%dh%dm", 1+i*3, (i*17)%60)}
	}
	n := 3 + int(math.Round(wobble(2, 2, s+50, now)))
	if hasTag(t, "sim-wifi") || mockRole(t) == "ap" {
		ifaces = append(ifaces, fleet.IfaceSnap{Name: "wifi1", Type: "wifi", Running: true}, fleet.IfaceSnap{Name: "wifi2", Type: "wifi", Running: true},
			fleet.IfaceSnap{Name: "guest", Type: "wifi", Running: true})
		menus["/interface wifi"] = []routeros.Record{
			{".id": "*1", "name": "wifi1", "default-name": "wifi1", "configuration": "home", "channel.band": "5ghz-ax", "channel.frequency": "5180", "running": "true", "disabled": "false"},
			{".id": "*2", "name": "wifi2", "default-name": "wifi2", "configuration": "home", "channel.band": "2ghz-ax", "channel.frequency": "2437", "running": "true", "disabled": "false"},
			{".id": "*3", "name": "guest", "master-interface": "wifi2", "configuration.ssid": "Mayak-Guest", "configuration.mode": "ap", "security": "guest-sec", "running": "true", "disabled": "false"},
		}
		menus["/interface wifi configuration"] = []routeros.Record{{".id": "*1", "name": "home", "ssid": "Mayak-Home", "mode": "ap", "security": "home-sec"}}
		menus["/interface wifi security"] = []routeros.Record{
			{".id": "*1", "name": "home-sec", "authentication-types": "wpa2-psk,wpa3-psk", "passphrase": "sim-secret-passphrase"},
			{".id": "*2", "name": "guest-sec", "authentication-types": "wpa2-psk", "passphrase": "sim-secret-passphrase"}}
		var reg []routeros.Record
		for i := 0; i < n; i++ {
			r := client(i, []string{"wifi1", "wifi2", "guest"}[i%3])
			r["ssid"], r["band"] = map[int]string{0: "Mayak-Home", 1: "Mayak-Home", 2: "Mayak-Guest"}[i%3], map[int]string{0: "5ghz-ax", 1: "2ghz-ax", 2: "2ghz-ax"}[i%3]
			reg = append(reg, r)
		}
		menus["/interface wifi registration-table"] = reg
		menus["/interface wifi capsman remote-cap"] = []routeros.Record{}
	}
	if hasTag(t, "sim-capsman") {
		ifaces = append(ifaces, fleet.IfaceSnap{Name: "cap-hall", Type: "cap", Running: true}, fleet.IfaceSnap{Name: "cap-yard", Type: "cap", Running: true})
		menus["/caps-man remote-cap"] = []routeros.Record{
			{".id": "*1", "identity": "cap-hall", "address": "192.0.2.201/5246", "board": "cAP ax", "version": "7.24.4", "state": "Run", "base-mac": "48:A9:8A:00:00:01"},
			{".id": "*2", "identity": "cap-yard", "address": "48:A9:8A:00:00:02/2", "board": "wAP ax", "version": "7.24.4", "state": "Run", "base-mac": "48:A9:8A:00:00:02"}}
		var reg []routeros.Record
		for i := 0; i < n; i++ {
			r := client(100+i, []string{"cap-hall", "cap-yard"}[i%2])
			r["ssid"], r["rx-signal"] = "Shop", r["signal"]
			delete(r, "signal")
			reg = append(reg, r)
		}
		menus["/caps-man registration-table"] = reg
	}
	if len(ifaces) == 0 {
		return nil, fleet.NoWiFi()
	}
	var leases []routeros.Record
	for i := 0; i < n; i += 2 {
		leases = append(leases, routeros.Record{".id": fmt.Sprintf("*%X", i+1), "mac-address": mac(i), "address": fmt.Sprintf("192.0.2.%d", 100+i), "host-name": fmt.Sprintf("phone-%d", i)})
	}
	menus["/ip dhcp-server lease"], menus["/ip arp"] = leases, []routeros.Record{}
	return ifaces, readWiFi(wifiKindsOf(ifaces), func(menu string) ([]routeros.Record, error) {
		recs, ok := menus[menu]
		if !ok {
			return nil, fmt.Errorf("bad command name")
		}
		return recs, nil
	})
}

// mockRouting (SPEC M4.11, M4.9): every router has a table; sim-bgp-table a
// big BGP one, sim-ospf two OSPF neighbours, sim-no-ipv6 the ipv6 package off.
func mockRouting(t fleet.Target, seed uint64) *fleet.RoutingSnap {
	v4 := []routeros.Record{}
	add := func(n int, flag string, active bool) {
		for i := 0; i < n; i++ {
			v4 = append(v4, routeros.Record{flag: "true", "active": map[bool]string{true: "true", false: "false"}[active]})
		}
	}
	add(3+int(seed%4), "connect", true)
	add(1+int(seed%3), "static", true)
	add(1, "dhcp", true)
	add(1, "static", false)
	if hasTag(t, "sim-bgp-table") {
		add(1200, "bgp", true)
	}
	var ospf []routeros.OSPFNeighbor
	if hasTag(t, "sim-ospf") {
		add(14, "ospf", true)
		ospf = routeros.OSPFNeighborsFromRecords([]routeros.Record{
			{"instance": "default-v2", "area": "backbone", "address": "192.0.2.2", "router-id": "192.0.2.2", "state": "Full", "state-changes": "6", "adjacency": "3d4h12m"},
			{"instance": "default-v2", "area": "backbone", "address": "192.0.2.3", "router-id": "192.0.2.3", "state": "Exchange", "state-changes": "11", "adjacency": "40s"}})
	}
	var v6 *fleet.RouteCountSnap
	var nb []routeros.IPv6Neighbor
	if !hasTag(t, "sim-no-ipv6") {
		v6 = countSnap(routeros.RouteCountsFromRecords([]routeros.Record{{"connect": "true", "active": "true"}, {"connect": "true", "active": "true"}, {"static": "true", "active": "true"}}))
		nb = routeros.IPv6NeighborsFromRecords([]routeros.Record{
			{"address": "fe80::200:5eff:fe00:101", "interface": "ether1", "mac-address": "02:00:5E:00:01:01", "router": "true", "status": "reachable"},
			{"address": "2001:db8::25", "interface": "bridge-local", "mac-address": "02:00:5E:00:01:25", "status": "stale"}})
	}
	return routingSnap(countSnap(routeros.RouteCountsFromRecords(v4)), v6, nb, ospf)
}

// PingOut (SPEC M16.3): a simulated router tagged sim-silent-uplink gets no
// answer out of any uplink; one tagged sim-lossy-uplink loses three requests
// of ten and answers slowly; the others are answered within some 10-50 ms.
func (Mock) PingOut(_ context.Context, t fleet.Target, iface string, target netip.Addr, count int, _ time.Duration) (routeros.PingResult, error) {
	r := routeros.PingResult{Sent: count}
	base := 8 + float64(fnv1a32(t.Host+iface)%30)
	swing := 3.0
	if hasTag(t, "sim-lossy-uplink") {
		base, swing = base+180, 90
	}
	var sum time.Duration
	for n := range count {
		if hasTag(t, "sim-silent-uplink") || hasTag(t, "sim-lossy-uplink") && n%4 == 1 {
			r.RTT = append(r.RTT, routeros.NoReply)
			continue
		}
		d := time.Duration((base + swing*rand.Float64()) * float64(time.Millisecond))
		if r.Received++; r.Received == 1 {
			r.Min = d
		}
		r.RTT = append(r.RTT, d)
		r.Min, r.Max, sum = min(r.Min, d), max(r.Max, d), sum+d
	}
	if r.Received > 0 {
		r.Avg = sum / time.Duration(r.Received)
	}
	return r, nil
}
