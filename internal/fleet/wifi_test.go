package fleet

import (
	"context"
	"strconv"
	"testing"
)

// SPEC M4.5: Wi-Fi as last read stays on the device until the next read;
// the number of clients is history ("wifi.clients"); a router read without
// Wi-Fi shows none and adds no history.
func TestWiFiLastReadAndClientHistory(t *testing.T) {
	s, ctx := testStore(t), context.Background()
	id := addDevice(t, s, "ap1", nil)
	read := func(clients int) *WiFiSnap {
		w := NoWiFi()
		w.Interfaces = []WiFiIfaceSnap{{Stack: "wifi", Name: "wifi1", SSID: "Home", Running: true, Clients: clients}}
		for i := 0; i < clients; i++ {
			w.Clients = append(w.Clients, WiFiClientSnap{Interface: "wifi1", MAC: "02:00:5E:00:00:0" + string(rune('1'+i)), SSID: "Home", Signal: f64(-50)})
		}
		return w
	}
	at(t, "2026-09-01 10:00:00")
	record(t, s, id, Snapshot{Status: "online", CPU: f64(1), WiFi: read(3)})
	at(t, "2026-09-01 10:01:00")
	record(t, s, id, Snapshot{Status: "online", CPU: f64(1)}) // not read: kept
	d, err := s.GetDevice(ctx, nil, id)
	if err != nil {
		t.Fatal(err)
	}
	if d.WiFi == nil || len(d.WiFi.Clients) != 3 || d.WiFi.Interfaces[0].SSID != "Home" || d.WiFiClients == nil || *d.WiFiClients != 3 {
		t.Fatalf("last read: %+v", d.WiFi)
	}
	at(t, "2026-09-01 10:02:00")
	record(t, s, id, Snapshot{Status: "online", CPU: f64(1), WiFi: read(1)})
	var sum float64
	var n int
	s.DB.QueryRow("SELECT sum, n FROM sensor_5m WHERE device_id=? AND sensor=(SELECT id FROM sensor_names WHERE name='wifi.clients')", id).Scan(&sum, &n)
	if sum != 4 || n != 2 {
		t.Fatalf("clients row: sum %v n %d", sum, n)
	}
	if SensorName("sensor:wifi.clients") != "wifi.clients" || SensorName("sensor:wifi.secret") != "" {
		t.Fatal("sensor names")
	}
	record(t, s, id, Snapshot{Status: "online", CPU: f64(1), WiFi: NoWiFi()})
	if d, _ = s.GetDevice(ctx, nil, id); d.WiFi != nil || d.WiFiClients != nil {
		t.Fatalf("Wi-Fi gone: %+v", d.WiFi)
	}
	other := addDevice(t, s, "r2", nil)
	record(t, s, other, Snapshot{Status: "online", CPU: f64(1), WiFi: NoWiFi()})
	if c := count(t, s, "SELECT COUNT(*) FROM sensor_5m WHERE device_id="+strconv.FormatInt(other, 10)); c != 0 {
		t.Fatalf("history for a router without Wi-Fi: %d rows", c)
	}
}
