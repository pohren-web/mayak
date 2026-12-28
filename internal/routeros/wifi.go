package routeros

// Wi-Fi (SPEC M4.5, the read part): radios, SSIDs and profiles, the clients
// of the registration table, and the access points a CAPsMAN manages. Both
// RouterOS 7 stacks: `/interface wifi` (the wifi package, interfaces of type
// "wifi") and the older `/interface wireless` (type "wlan", its CAPsMAN under
// /caps-man, remote radios of type "cap"). Only reads; every record goes
// through WithoutSecrets first, so a passphrase or a pre-shared key is never
// kept even if an account could read it (Mayak's never has "sensitive").
//
// Field names, from MikroTik's public manual:
//
//	/interface wifi:  name default-name master-interface configuration
//	                  configuration.ssid configuration.mode channel.band
//	                  channel.frequency security disabled running
//	  registration-table: interface mac-address ssid band signal tx-rate
//	                  rx-rate uptime
//	  capsman remote-cap: identity address board-name version state base-mac
//	/interface wireless: name default-name master-interface ssid mode band
//	                  frequency security-profile disabled running
//	  registration-table: interface mac-address signal-strength
//	                  ("-60dBm@6Mbps") tx-rate rx-rate uptime ap
//	/caps-man registration-table: interface mac-address ssid rx-signal
//	                  tx-rate rx-rate uptime
//	/caps-man remote-cap: identity address board version state base-mac

import (
	"cmp"
	"net"
	"regexp"
	"strings"
)

// Wi-Fi stacks: which menus a router answers.
const (
	WiFiStack     = "wifi"     // /interface wifi
	WirelessStack = "wireless" // /interface wireless (+ /caps-man)
)

// The most kept of each list: a big CAPsMAN has hundreds of clients.
const (
	MaxWiFiIfaces  = 128
	MaxWiFiClients = 1000
	MaxWiFiCAPs    = 256
)

// WiFiIface is one radio or virtual AP.
type WiFiIface struct {
	Stack, Name, DefaultName, Master string
	SSID, Mode, Band, Frequency      string
	Configuration, Security          string // profile names (wifi: configuration / security; wireless: security-profile)
	Running, Disabled                bool
}

// WiFiProfile is a configuration (wifi) or security profile: the names and
// what they set, never a key.
type WiFiProfile struct {
	Stack, Kind, Name, SSID, Mode, Auth string // Kind: configuration | security
}

// WiFiClient is one station of a registration table.
type WiFiClient struct {
	Interface, MAC, SSID, Band string
	Signal                     *float64 // dBm
	TxRate, RxRate, Uptime     string
	CAPsMAN                    bool // from the CAPsMAN's table (/caps-man)
}

// WiFiCAP is an access point a CAPsMAN manages.
type WiFiCAP struct {
	Identity, Address, Board, Version, State, BaseMAC string
}

func short(s string, n int) string {
	s = clip(s)
	if r := []rune(s); len(r) > n {
		s = string(r[:n])
	}
	return s
}

// ssidText: an SSID is up to 32 bytes; clip keeps it printable.
func ssidText(s string) string { return clip(s) }

// WiFiIfaces reads `/interface wifi print` or `/interface wireless print`.
func WiFiIfaces(stack string, recs []Record) []WiFiIface {
	out := []WiFiIface{}
	for _, r := range WithoutSecrets(recs) {
		if len(out) == MaxWiFiIfaces {
			break
		}
		w := WiFiIface{Stack: stack, Name: clip(r["name"]), DefaultName: clip(r["default-name"]), Master: clip(r["master-interface"]),
			Running: r["running"] == "true", Disabled: r["disabled"] == "true"}
		if w.Name == "" {
			continue
		}
		if stack == WiFiStack {
			w.SSID, w.Mode = ssidText(r["configuration.ssid"]), clip(r["configuration.mode"])
			w.Band, w.Frequency = clip(r["channel.band"]), clip(r["channel.frequency"])
			w.Configuration, w.Security = clip(r["configuration"]), clip(r["security"])
		} else {
			w.SSID, w.Mode, w.Band, w.Frequency = ssidText(r["ssid"]), clip(r["mode"]), clip(r["band"]), clip(r["frequency"])
			w.Security = clip(r["security-profile"])
		}
		out = append(out, w)
	}
	return out
}

// WiFiProfiles reads `/interface wifi configuration print` (kind
// configuration), `/interface wifi security print` or `/interface wireless
// security-profiles print` (kind security).
func WiFiProfiles(stack, kind string, recs []Record) []WiFiProfile {
	out := []WiFiProfile{}
	for _, r := range WithoutSecrets(recs) {
		if len(out) == MaxWiFiIfaces {
			break
		}
		p := WiFiProfile{Stack: stack, Kind: kind, Name: clip(r["name"]), SSID: ssidText(r["ssid"]), Mode: clip(r["mode"]),
			Auth: short(r["authentication-types"], 80)}
		if p.Name == "" {
			continue
		}
		out = append(out, p)
	}
	return out
}

// ResolveSSIDs fills an interface's SSID and mode from its configuration
// profile when it sets none of its own (wifi stack).
func ResolveSSIDs(ifaces []WiFiIface, profiles []WiFiProfile) {
	conf := map[string]WiFiProfile{}
	for _, p := range profiles {
		if p.Kind == "configuration" {
			conf[p.Name] = p
		}
	}
	for i := range ifaces {
		p, ok := conf[ifaces[i].Configuration]
		if !ok {
			continue
		}
		if ifaces[i].SSID == "" {
			ifaces[i].SSID = p.SSID
		}
		if ifaces[i].Mode == "" {
			ifaces[i].Mode = p.Mode
		}
	}
}

var signalRe = regexp.MustCompile(`^\s*(-?\d{1,3}(?:\.\d+)?)\s*(?:dBm)?(?:@.*)?\s*$`)

// WiFiSignal: "-54", "-54dBm" or "-60dBm@6Mbps" → -54 / -60; nil otherwise.
func WiFiSignal(s string) *float64 {
	m := signalRe.FindStringSubmatch(s)
	if m == nil {
		return nil
	}
	return unitNumber(m[1], "")
}

// WiFiClients reads a registration table: `/interface wifi
// registration-table`, `/interface wireless registration-table` or
// `/caps-man registration-table` (capsman). A wireless entry with ap=true
// is another access point (WDS, a station-bridge link): not a client.
func WiFiClients(stack string, capsman bool, recs []Record) []WiFiClient {
	out := []WiFiClient{}
	for _, r := range WithoutSecrets(recs) {
		if len(out) == MaxWiFiClients {
			break
		}
		mac, ok := CleanMAC(r["mac-address"])
		if !ok || r["ap"] == "true" {
			continue
		}
		c := WiFiClient{Interface: clip(r["interface"]), MAC: mac, SSID: ssidText(r["ssid"]), Band: clip(r["band"]),
			TxRate: short(r["tx-rate"], 40), RxRate: short(r["rx-rate"], 40), Uptime: clip(r["uptime"]), CAPsMAN: capsman}
		switch {
		case r["signal"] != "":
			c.Signal = WiFiSignal(r["signal"])
		case r["signal-strength"] != "":
			c.Signal = WiFiSignal(r["signal-strength"])
		case r["rx-signal"] != "":
			c.Signal = WiFiSignal(r["rx-signal"])
		}
		out = append(out, c)
	}
	return out
}

// WiFiCAPs reads `/interface wifi capsman remote-cap print` or `/caps-man
// remote-cap print`. The address is the CAP's IP without its port
// ("192.0.2.5/50443"), or its MAC when it joined over layer 2.
func WiFiCAPs(recs []Record) []WiFiCAP {
	out := []WiFiCAP{}
	for _, r := range WithoutSecrets(recs) {
		if len(out) == MaxWiFiCAPs {
			break
		}
		c := WiFiCAP{Identity: clip(r["identity"]), Address: capAddress(r["address"]), Board: clip(cmp.Or(r["board"], r["board-name"])),
			Version: clip(r["version"]), State: clip(r["state"])}
		if m, ok := CleanMAC(r["base-mac"]); ok {
			c.BaseMAC = m
		}
		if c.Identity == "" && c.Address == "" && c.BaseMAC == "" {
			continue
		}
		out = append(out, c)
	}
	return out
}

func capAddress(s string) string {
	s = strings.TrimSpace(s)
	host := s
	if i := strings.LastIndex(s, "/"); i > 0 {
		host = s[:i]
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.String()
	}
	if m, ok := CleanMAC(host); ok {
		return m
	}
	return clip(host)
}

// HostOf: what the DHCP leases and the ARP table say of the clients' MACs:
// MAC → address, and MAC → host name (from the lease).
func HostOf(leases, arp []Record) (addr, name map[string]string) {
	addr, name = map[string]string{}, map[string]string{}
	for _, r := range arp {
		mac, ok := CleanMAC(r["mac-address"])
		if !ok || r["invalid"] == "true" || r["status"] == "failed" || r["status"] == "incomplete" {
			continue
		}
		if ip := net.ParseIP(strings.TrimSpace(r["address"])); ip != nil {
			addr[mac] = ip.String()
		}
	}
	for _, r := range leases { // a lease wins: it is the client's own
		mac, ok := CleanMAC(r["mac-address"])
		if !ok {
			continue
		}
		if ip := net.ParseIP(strings.TrimSpace(r["address"])); ip != nil {
			addr[mac] = ip.String()
		}
		if h := short(r["host-name"], 63); h != "" {
			name[mac] = h
		}
	}
	return addr, name
}
