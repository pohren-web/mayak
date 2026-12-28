package poller

// Wi-Fi (SPEC M4.5, the read part): radios, SSIDs and profiles, clients and
// a CAPsMAN's access points, every few minutes (the slow cycle). Which menus
// are read follows the interface types the poll saw: "wifi" → /interface
// wifi, "wlan" → /interface wireless, "cap" → /caps-man. A router with none
// of them is asked nothing. Reads only; passphrases and keys are dropped by
// the reader (routeros.WithoutSecrets) and never reach the database.

import (
	"context"
	"strings"

	"mayak/internal/fleet"
	"mayak/internal/routeros"
)

// wifiKinds: which Wi-Fi menus the interfaces call for.
type wifiKinds struct{ wifi, wireless, capsman bool }

func (k wifiKinds) any() bool { return k.wifi || k.wireless || k.capsman }

func wifiKindsOf(ifaces []fleet.IfaceSnap) wifiKinds {
	var k wifiKinds
	for _, i := range ifaces {
		switch strings.ToLower(i.Type) {
		case "wifi":
			k.wifi = true
		case "wlan":
			k.wireless = true
		case "cap":
			k.capsman = true
		}
	}
	return k
}

// wifiReader is one way to print a menu: SSH (printSSH) or REST.
type wifiReader func(menu string) ([]routeros.Record, error)

// readWiFi reads what the kinds call for; nil when the main menu could not
// be read (the old value stays).
func readWiFi(k wifiKinds, read wifiReader) *fleet.WiFiSnap {
	w := fleet.NoWiFi()
	if !k.any() {
		return w
	}
	var ifaces []routeros.WiFiIface
	var profiles []routeros.WiFiProfile
	var clients []routeros.WiFiClient
	var caps []routeros.WiFiCAP
	readAny := false
	if k.wifi {
		if recs, err := read("/interface wifi"); err == nil {
			readAny = true
			ifaces = append(ifaces, routeros.WiFiIfaces(routeros.WiFiStack, recs)...)
		}
		if recs, err := read("/interface wifi configuration"); err == nil {
			profiles = append(profiles, routeros.WiFiProfiles(routeros.WiFiStack, "configuration", recs)...)
		}
		if recs, err := read("/interface wifi security"); err == nil {
			profiles = append(profiles, routeros.WiFiProfiles(routeros.WiFiStack, "security", recs)...)
		}
		if recs, err := read("/interface wifi registration-table"); err == nil {
			clients = append(clients, routeros.WiFiClients(routeros.WiFiStack, false, recs)...)
		}
		if recs, err := read("/interface wifi capsman remote-cap"); err == nil {
			caps = append(caps, routeros.WiFiCAPs(recs)...)
		}
		routeros.ResolveSSIDs(ifaces, profiles)
	}
	if k.wireless {
		if recs, err := read("/interface wireless"); err == nil {
			readAny = true
			ifaces = append(ifaces, routeros.WiFiIfaces(routeros.WirelessStack, recs)...)
		}
		if recs, err := read("/interface wireless security-profiles"); err == nil {
			profiles = append(profiles, routeros.WiFiProfiles(routeros.WirelessStack, "security", recs)...)
		}
		if recs, err := read("/interface wireless registration-table"); err == nil {
			clients = append(clients, routeros.WiFiClients(routeros.WirelessStack, false, recs)...)
		}
	}
	if k.capsman {
		if recs, err := read("/caps-man remote-cap"); err == nil {
			readAny = true
			caps = append(caps, routeros.WiFiCAPs(recs)...)
		}
		if recs, err := read("/caps-man registration-table"); err == nil {
			clients = append(clients, routeros.WiFiClients(routeros.WirelessStack, true, recs)...)
		}
	}
	if !readAny {
		return nil
	}
	var addr, name map[string]string
	if len(clients) > 0 { // the clients' addresses: the DHCP leases, then the ARP table
		leases, _ := read("/ip dhcp-server lease")
		arp, _ := read("/ip arp")
		addr, name = routeros.HostOf(leases, arp)
	}
	perIface := map[string]int{}
	for _, c := range clients {
		perIface[c.Interface]++
		w.Clients = append(w.Clients, fleet.WiFiClientSnap{Interface: c.Interface, MAC: c.MAC, IP: addr[c.MAC], Host: name[c.MAC],
			SSID: c.SSID, Band: c.Band, Signal: c.Signal, TxRate: c.TxRate, RxRate: c.RxRate, Uptime: c.Uptime, CAPsMAN: c.CAPsMAN})
	}
	ssidOf := map[string]string{}
	for _, i := range ifaces {
		ssidOf[i.Name] = i.SSID
		w.Interfaces = append(w.Interfaces, fleet.WiFiIfaceSnap{Stack: i.Stack, Name: i.Name, DefaultName: i.DefaultName, Master: i.Master,
			SSID: i.SSID, Mode: i.Mode, Band: i.Band, Frequency: i.Frequency, Configuration: i.Configuration, Security: i.Security,
			Running: i.Running, Disabled: i.Disabled, Clients: perIface[i.Name]})
	}
	for i := range w.Clients { // the wireless table has no SSID of its own: the interface's
		if w.Clients[i].SSID == "" {
			w.Clients[i].SSID = ssidOf[w.Clients[i].Interface]
		}
	}
	for _, p := range profiles {
		w.Profiles = append(w.Profiles, fleet.WiFiProfileSnap{Stack: p.Stack, Kind: p.Kind, Name: p.Name, SSID: p.SSID, Mode: p.Mode, Auth: p.Auth})
	}
	for _, c := range caps {
		w.CAPs = append(w.CAPs, fleet.WiFiCAPSnap{Identity: c.Identity, Address: c.Address, Board: c.Board, Version: c.Version, State: c.State, BaseMAC: c.BaseMAC})
	}
	return w
}

// the leases and the ARP table: only the fields used
var wifiProplist = map[string]string{
	"/ip dhcp-server lease": "address,mac-address,host-name",
	"/ip arp":               "address,mac-address,status,invalid",
}

// wifiSSH reads Wi-Fi over SSH.
func wifiSSH(ifaces []fleet.IfaceSnap, run func(string) (string, error)) *fleet.WiFiSnap {
	return readWiFi(wifiKindsOf(ifaces), func(menu string) ([]routeros.Record, error) {
		cmd := menu + " print as-value"
		if p := wifiProplist[menu]; p != "" {
			cmd += " proplist=" + p
		}
		return printSSH(run, cmd)
	})
}

// wifiREST reads Wi-Fi over REST.
func wifiREST(ctx context.Context, ifaces []fleet.IfaceSnap, c *routeros.REST) *fleet.WiFiSnap {
	return readWiFi(wifiKindsOf(ifaces), func(menu string) ([]routeros.Record, error) {
		path := menuPath(menu)
		if p := wifiProplist[menu]; p != "" {
			path += "?.proplist=" + p
		}
		var recs []routeros.Record
		err := c.Get(ctx, path, &recs)
		return recs, err
	})
}
