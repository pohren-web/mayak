package routeros

import "testing"

func TestWiFiIfacesBothStacks(t *testing.T) {
	wifi := WiFiIfaces(WiFiStack, []Record{
		{".id": "*1", "name": "wifi1", "default-name": "wifi1", "configuration": "home", "channel.band": "5ghz-ax", "channel.frequency": "5180",
			"security.passphrase": "TopSecret-1", "running": "true", "disabled": "false"},
		{".id": "*2", "name": "guest", "master-interface": "wifi1", "configuration.ssid": "Guest;Net", "configuration.mode": "ap", "security": "guest-sec", "running": "false"},
		{".id": "*3", "name": ""},
	})
	if len(wifi) != 2 {
		t.Fatalf("got %d interfaces: %+v", len(wifi), wifi)
	}
	if wifi[1].SSID != "Guest;Net" || wifi[1].Master != "wifi1" || wifi[1].Security != "guest-sec" || wifi[1].Running {
		t.Fatalf("virtual AP read wrong: %+v", wifi[1])
	}
	ResolveSSIDs(wifi, WiFiProfiles(WiFiStack, "configuration", []Record{{"name": "home", "ssid": "Home", "mode": "ap", "security.passphrase": "x"}}))
	if wifi[0].SSID != "Home" || wifi[0].Mode != "ap" || wifi[0].Band != "5ghz-ax" || !wifi[0].Running {
		t.Fatalf("SSID from the configuration profile: %+v", wifi[0])
	}

	wl := WiFiIfaces(WirelessStack, []Record{{"name": "wlan1", "default-name": "wlan1", "ssid": "Office", "mode": "ap-bridge", "band": "2ghz-b/g/n",
		"frequency": "2412", "security-profile": "default", "running": "true"}})
	if len(wl) != 1 || wl[0].SSID != "Office" || wl[0].Security != "default" || wl[0].Frequency != "2412" {
		t.Fatalf("wireless read wrong: %+v", wl)
	}
}

func TestWiFiProfilesDropKeys(t *testing.T) {
	recs := []Record{{"name": "default", "mode": "dynamic-keys", "authentication-types": "wpa2-psk", "wpa2-pre-shared-key": "Hunter-22",
		"wpa-pre-shared-key": "Hunter-22", "supplicant-identity": "MikroTik"}}
	p := WiFiProfiles(WirelessStack, "security", recs)
	if len(p) != 1 || p[0].Auth != "wpa2-psk" || p[0].Name != "default" {
		t.Fatalf("profile: %+v", p)
	}
	for k := range recs[0] {
		if k == "wpa2-pre-shared-key" || k == "wpa-pre-shared-key" {
			t.Fatalf("key %s kept in the record", k)
		}
	}
}

func TestWiFiClientsAndSignal(t *testing.T) {
	for in, want := range map[string]float64{"-54": -54, "-54dBm": -54, "-60dBm@6Mbps": -60, " -71 ": -71} {
		if v := WiFiSignal(in); v == nil || *v != want {
			t.Errorf("WiFiSignal(%q) = %v, want %v", in, v, want)
		}
	}
	for _, in := range []string{"", "strong", "-60dB@x;y", "1234"} {
		if v := WiFiSignal(in); v != nil {
			t.Errorf("WiFiSignal(%q) = %v, want nil", in, *v)
		}
	}
	c := WiFiClients(WiFiStack, false, []Record{
		{"interface": "wifi1", "mac-address": "aa:bb:cc:00:11:22", "ssid": "Home", "band": "5ghz-ax", "signal": "-48", "tx-rate": "1200Mbps", "rx-rate": "864Mbps", "uptime": "1h2m3s"},
		{"interface": "wifi1", "mac-address": "not-a-mac"},
	})
	if len(c) != 1 || c[0].MAC != "AA:BB:CC:00:11:22" || *c[0].Signal != -48 || c[0].Uptime != "1h2m3s" {
		t.Fatalf("wifi clients: %+v", c)
	}
	w := WiFiClients(WirelessStack, false, []Record{
		{"interface": "wlan1", "mac-address": "AA:BB:CC:00:11:33", "signal-strength": "-66dBm@1Mbps", "tx-rate": "65Mbps-20MHz/1S"},
		{"interface": "wlan1", "mac-address": "AA:BB:CC:00:11:44", "ap": "true"}, // a WDS peer, not a client
	})
	if len(w) != 1 || *w[0].Signal != -66 {
		t.Fatalf("wireless clients: %+v", w)
	}
	cm := WiFiClients(WirelessStack, true, []Record{{"interface": "cap1", "mac-address": "AA:BB:CC:00:11:55", "ssid": "Shop", "rx-signal": "-70"}})
	if len(cm) != 1 || !cm[0].CAPsMAN || *cm[0].Signal != -70 {
		t.Fatalf("caps-man clients: %+v", cm)
	}
}

func TestWiFiCAPs(t *testing.T) {
	caps := WiFiCAPs([]Record{
		{"identity": "cap-hall", "address": "192.0.2.5/50443", "board": "cAP ax", "version": "7.24.4", "state": "Ok", "base-mac": "48:a9:8a:00:00:01"},
		{"identity": "cap-yard", "address": "48:A9:8A:00:00:02/2", "state": "Run"},
		{},
	})
	if len(caps) != 2 || caps[0].Address != "192.0.2.5" || caps[0].BaseMAC != "48:A9:8A:00:00:01" || caps[1].Address != "48:A9:8A:00:00:02" {
		t.Fatalf("caps: %+v", caps)
	}
}

// Queue 203: the wifi package names the model board-name (MikroTik's CLI
// reference), /caps-man board.
func TestWiFiCAPBoardName(t *testing.T) {
	caps := WiFiCAPs([]Record{{"identity": "cap-hall", "address": "192.0.2.5", "board-name": "cAP ax", "state": "Ok"}})
	if len(caps) != 1 || caps[0].Board != "cAP ax" {
		t.Fatalf("caps: %+v", caps)
	}
}

func TestHostOf(t *testing.T) {
	addr, name := HostOf(
		[]Record{{"mac-address": "AA:BB:CC:00:11:22", "address": "192.0.2.50", "host-name": "phone-1"}},
		[]Record{{"mac-address": "AA:BB:CC:00:11:22", "address": "192.0.2.99"}, {"mac-address": "AA:BB:CC:00:11:33", "address": "192.0.2.51"},
			{"mac-address": "AA:BB:CC:00:11:44", "address": "192.0.2.52", "status": "failed"}})
	if addr["AA:BB:CC:00:11:22"] != "192.0.2.50" || name["AA:BB:CC:00:11:22"] != "phone-1" || addr["AA:BB:CC:00:11:33"] != "192.0.2.51" || addr["AA:BB:CC:00:11:44"] != "" {
		t.Fatalf("addr %v name %v", addr, name)
	}
}
