package fleet

// Wi-Fi (SPEC M4.5, the read part): the radios, SSIDs and profiles, the
// clients and the access points of a CAPsMAN, as last read, on the device
// row; the number of clients as history in the sensor tiers (sensors.go)
// under "wifi.clients". Never a passphrase or a key: the reader drops them
// before they get here.

import (
	"context"
)

// WiFiIfaceSnap is one radio or virtual AP.
type WiFiIfaceSnap struct {
	Stack         string `json:"stack"` // wifi | wireless
	Name          string `json:"name"`
	DefaultName   string `json:"defaultName"`
	Master        string `json:"master"` // a virtual AP's radio
	SSID          string `json:"ssid"`
	Mode          string `json:"mode"`
	Band          string `json:"band"`
	Frequency     string `json:"frequency"`
	Configuration string `json:"configuration"`
	Security      string `json:"security"`
	Running       bool   `json:"running"`
	Disabled      bool   `json:"disabled"`
	Clients       int    `json:"clients"`
}

// WiFiProfileSnap is a configuration or security profile: names and what
// they set, never a key.
type WiFiProfileSnap struct {
	Stack string `json:"stack"`
	Kind  string `json:"kind"` // configuration | security
	Name  string `json:"name"`
	SSID  string `json:"ssid"`
	Mode  string `json:"mode"`
	Auth  string `json:"auth"`
}

// WiFiClientSnap is one station.
type WiFiClientSnap struct {
	Interface string   `json:"interface"`
	MAC       string   `json:"mac"`
	IP        string   `json:"ip"`
	Host      string   `json:"host"` // DHCP host name
	SSID      string   `json:"ssid"`
	Band      string   `json:"band"`
	Signal    *float64 `json:"signal"` // dBm
	TxRate    string   `json:"txRate"`
	RxRate    string   `json:"rxRate"`
	Uptime    string   `json:"uptime"`
	CAPsMAN   bool     `json:"capsman"`
}

// WiFiCAPSnap is an access point a CAPsMAN on this router manages.
type WiFiCAPSnap struct {
	Identity string `json:"identity"`
	Address  string `json:"address"`
	Board    string `json:"board"`
	Version  string `json:"version"`
	State    string `json:"state"`
	BaseMAC  string `json:"baseMac"`
	DeviceID *int64 `json:"deviceId"` // the device in Mayak at that address, when the user sees one (filled by the API)
}

// WiFiSnap is all of it; an empty one = a router without Wi-Fi.
type WiFiSnap struct {
	Interfaces []WiFiIfaceSnap   `json:"interfaces"`
	Profiles   []WiFiProfileSnap `json:"profiles"`
	Clients    []WiFiClientSnap  `json:"clients"`
	CAPs       []WiFiCAPSnap     `json:"caps"`
}

// Empty: nothing Wi-Fi on the router.
func (w *WiFiSnap) Empty() bool {
	return w == nil || len(w.Interfaces) == 0 && len(w.CAPs) == 0
}

// NoWiFi is the value stored for a router read without Wi-Fi.
func NoWiFi() *WiFiSnap {
	return &WiFiSnap{Interfaces: []WiFiIfaceSnap{}, Profiles: []WiFiProfileSnap{}, Clients: []WiFiClientSnap{}, CAPs: []WiFiCAPSnap{}}
}

// WiFiClientsSensor: the history of the number of clients.
const WiFiClientsSensor = "wifi.clients"

// recordWiFi adds this read's number of clients to its 5-minute sensor row
// (only on a router with Wi-Fi).
func recordWiFi(ctx context.Context, tx querier, deviceID int64, w *WiFiSnap) error {
	if w.Empty() {
		return nil
	}
	v := float64(len(w.Clients))
	if _, err := tx.ExecContext(ctx, "INSERT INTO sensor_names (name) VALUES (?) ON CONFLICT (name) DO NOTHING", WiFiClientsSensor); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, sensorSampleSQL, deviceID, WiFiClientsSensor, bucket(now(), sensor5m.step), v, v, v)
	return err
}
