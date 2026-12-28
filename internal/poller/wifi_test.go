package poller

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"mayak/internal/fleet"
	"mayak/internal/routeros"
)

// No Wi-Fi interface: not one menu is read; each stack reads only its own.
func TestReadWiFiAsksOnlyWhatTheInterfacesCallFor(t *testing.T) {
	var asked []string
	reader := func(menu string) ([]routeros.Record, error) {
		asked = append(asked, menu)
		return []routeros.Record{}, nil
	}
	w := readWiFi(wifiKindsOf([]fleet.IfaceSnap{{Name: "ether1", Type: "ether"}, {Name: "lte1", Type: "lte"}}), reader)
	if len(asked) != 0 || w == nil || !w.Empty() {
		t.Fatalf("a router without Wi-Fi was asked %v (got %+v)", asked, w)
	}
	asked = nil
	readWiFi(wifiKindsOf([]fleet.IfaceSnap{{Name: "wlan1", Type: "wlan"}}), reader)
	for _, m := range asked {
		if strings.HasPrefix(m, "/interface wifi") || strings.HasPrefix(m, "/caps-man") || strings.HasPrefix(m, "/ip ") {
			t.Fatalf("a wireless-only router was asked %q (all: %v)", m, asked)
		}
	}
	if len(asked) != 3 {
		t.Fatalf("wireless menus: %v", asked)
	}
}

// The main menu failing keeps the old value (nil), as every slow read does.
func TestReadWiFiFailedReadKeepsOld(t *testing.T) {
	w := readWiFi(wifiKinds{wifi: true}, func(string) ([]routeros.Record, error) { return nil, context.DeadlineExceeded })
	if w != nil {
		t.Fatalf("got %+v, want nil", w)
	}
}

func TestMockWiFi(t *testing.T) {
	m := Mock{}
	snap := m.Probe(context.Background(), fleet.Target{ID: 4242, Host: "192.0.2.10", Name: "m", Tags: []string{"sim-wifi", "sim-capsman"}})
	w := snap.WiFi
	if w == nil || len(w.Interfaces) != 3 || len(w.CAPs) != 2 || len(w.Clients) < 2 {
		t.Fatalf("wifi: %+v", w)
	}
	b, _ := json.Marshal(w)
	if strings.Contains(string(b), "sim-secret") {
		t.Fatalf("a passphrase reached the snapshot: %s", b)
	}
	byName := map[string]fleet.WiFiIfaceSnap{}
	total := 0
	for _, i := range w.Interfaces {
		byName[i.Name] = i
		total += i.Clients
	}
	if byName["wifi1"].SSID != "Mayak-Home" || byName["guest"].SSID != "Mayak-Guest" || byName["guest"].Master != "wifi2" {
		t.Fatalf("SSIDs: %+v", w.Interfaces)
	}
	capsman := 0
	withIP := 0
	for _, c := range w.Clients {
		if c.CAPsMAN {
			capsman++
		}
		if c.IP != "" && c.Host != "" {
			withIP++
		}
		if c.Signal == nil || c.SSID == "" {
			t.Fatalf("client without signal or SSID: %+v", c)
		}
	}
	if total+capsman != len(w.Clients) || capsman == 0 || withIP == 0 {
		t.Fatalf("clients %d, on radios %d, capsman %d, with an address %d", len(w.Clients), total, capsman, withIP)
	}
	if w.CAPs[0].Address != "192.0.2.201" || w.CAPs[1].Address != "48:A9:8A:00:00:02" {
		t.Fatalf("caps: %+v", w.CAPs)
	}
	plain := m.Probe(context.Background(), fleet.Target{ID: 4243, Host: "192.0.2.11", Name: "n"})
	if plain.WiFi == nil || !plain.WiFi.Empty() {
		t.Fatalf("an untagged router: %+v", plain.WiFi)
	}
}
