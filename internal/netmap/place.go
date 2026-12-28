// Package netmap says where the things of a network are plugged in (SPEC
// M12), from the tables the switches and routers gave: only comparing is done
// here, nothing is read or stored.
//
// Every switch on the way to a computer has its MAC address in its table, on
// the port that leads there. The computer is at the one port whose far end is
// not another device here that has it further on.
package netmap

import (
	"net/netip"
	"slices"
	"sort"
	"strings"

	"mayak/internal/locate"
	"mayak/internal/routeros"
)

// MaxAddresses kept of one thing: a router has one a network.
const MaxAddresses = 4

type Port struct {
	Type, Comment   string
	Running, Uplink bool
}

type Neighbor struct {
	Port, MAC, Name, Address, Caps string
	DeviceID                       int64 // 0: no device here
}

type Station struct {
	Interface, MAC, Address, Name, SSID string
	Signal                              *float64
}

// Read is what a device gave at one time (epoch ms).
type Read struct {
	At                                  int64
	Hosts, Ports, Leases, ARP, Ethernet []routeros.Record
	Old                                 bool // of an earlier round: this one got no answer
	NoRoles                             bool // the bridge ports or their STP state were not read
}

type Device struct {
	ID        int64
	Name      string
	AP        bool
	Ports     map[string]Port
	Neighbors []Neighbor
	Stations  []Station        // of its own radios, or of its CAPsMAN
	CAPs      map[string]int64 // the identities of the access points it manages -> the device here (0: none)
	Read      *Read            // nil: not read
	Left      bool             // tagged no-map or polled over SNMP: never read, nothing is placed at it by what was known
}

// Host is a thing and where it is.
type Host struct {
	MAC       string
	DeviceID  int64
	Port      string // "" on an access point known by its switch port only
	Wifi      bool
	SSID      string
	Signal    *float64
	VLANs     []string
	Addresses []string
	Name      string
	Comment   string
	Class     string
	At        int64
	Behind    []int64 // the devices on the same port: it may be at one of them that was not read
	NearAP    bool    // ... one of them is an access point
}

type sight struct {
	dev, at int64
	port    string
}

// Sees: on which bridge ports a device has the addresses of others here.
type Sees map[int64]map[int64][]string

func (s Sees) add(d, other int64, port string) {
	if s[d] == nil {
		s[d] = map[int64][]string{}
	}
	if !slices.Contains(s[d][other], port) {
		s[d][other] = append(s[d][other], port)
	}
}

func (s Sees) on(d, other int64, port string) bool { return slices.Contains(s[d][other], port) }

// BridgePort of a host record.
func BridgePort(r routeros.Record) string {
	if p := r["on-interface"]; p != "" {
		return p
	}
	return r["interface"]
}

// unicast: a MAC address of one thing.
func unicast(mac string) bool {
	return mac != "" && mac != "00:00:00:00:00:00" && !strings.ContainsRune("13579BDF", rune(mac[1]))
}

// Place finds the place of every thing the devices of one site see. owner:
// the MAC addresses of all devices here (0: of more than one); they are no
// things of their own.
func Place(devs []Device, owner map[string]int64) ([]Host, Sees) {
	sees := Sees{}
	byID := map[int64]*Device{}
	table := map[int64]map[string]string{} // device -> MAC -> port
	load := map[sight]int{}                // MACs on a port
	at := map[string][]sight{}
	hosts := map[string]*Host{}
	get := func(mac string) *Host {
		h := hosts[mac]
		if h == nil {
			h = &Host{MAC: mac}
			hosts[mac] = h
		}
		return h
	}
	for i := range devs {
		d := &devs[i]
		byID[d.ID] = d
		if d.Read == nil {
			continue
		}
		table[d.ID] = map[string]string{}
		for _, r := range d.Read.Hosts {
			mac, port := locate.MAC(r["mac-address"]), BridgePort(r)
			if !unicast(mac) || port == "" || port == r["bridge"] || r["local"] == "true" || r["disabled"] == "true" || r["invalid"] == "true" {
				continue
			}
			if other, ours := owner[mac]; ours {
				if other != 0 && other != d.ID {
					sees.add(d.ID, other, port)
				}
				continue
			}
			if v := r["vid"]; v != "" && v != "0" {
				if h := get(mac); !slices.Contains(h.VLANs, v) {
					h.VLANs = append(h.VLANs, v)
				}
			}
			if _, had := table[d.ID][mac]; !had { // once a VLAN on the switch, once here
				at[mac] = append(at[mac], sight{d.ID, d.Read.At, port})
				load[sight{d.ID, 0, port}]++
			}
			table[d.ID][mac] = port
		}
	}
	bridged := Sees{} // with what discovery adds: a silent device is in no table
	for d, m := range sees {
		for o, ports := range m {
			for _, p := range ports {
				bridged.add(d, o, p)
			}
		}
	}
	for i := range devs {
		for _, n := range devs[i].Neighbors {
			if n.DeviceID != 0 && n.DeviceID != devs[i].ID {
				bridged.add(devs[i].ID, n.DeviceID, n.Port)
			}
		}
	}
	behind := func(s sight) (out []int64) { // the devices of this site on that port
		for o := range bridged[s.dev] {
			if byID[o] != nil && bridged.on(s.dev, o, s.port) {
				out = append(out, o)
			}
		}
		slices.Sort(out)
		return out
	}

	// a port towards the router: STP says so, or the DHCP server is there.
	// Of the router itself none is, whatever switch is the root of STP.
	upwards := func(s sight) int {
		if len(byID[s.dev].Read.Leases) > 0 {
			return 0
		}
		for _, r := range byID[s.dev].Read.Ports {
			if r["interface"] == s.port && r["role"] == "root-port" {
				return 1
			}
		}
		for _, o := range behind(s) {
			if r := byID[o].Read; r != nil && len(r.Leases) > 0 {
				return 1
			}
		}
		return 0
	}
	for mac, list := range at {
		var best *sight
		// what was read now counts before what an earlier round read; of the
		// two ends of one cable the upper one has it: an unmanaged switch
		// between two others is in a port of the upper one
		rank := func(s sight) []int {
			old := 0
			if byID[s.dev].Read.Old {
				old = 1
			}
			return []int{old, upwards(s), len(behind(s)), load[sight{s.dev, 0, s.port}], int(s.dev)}
		}
		pick := func(all bool) {
			for i, s := range list {
				further := false
				for _, o := range behind(s) {
					if q, has := table[o][mac]; has && !bridged.on(o, s.dev, q) {
						further = true
						break
					}
				}
				if further && !all {
					continue
				}
				if best == nil {
					best = &list[i]
					continue
				}
				if slices.Compare(rank(s), rank(*best)) < 0 {
					best = &list[i]
				}
			}
		}
		pick(false)
		if best == nil { // the tables were read minutes apart and disagree
			pick(true)
		}
		h := get(mac)
		h.DeviceID, h.Port, h.Behind = best.dev, best.port, behind(*best)
		h.NearAP = slices.ContainsFunc(h.Behind, func(o int64) bool { return byID[o].AP })
		for _, s := range list {
			h.At = max(h.At, s.at)
		}
	}

	// on a port of a router that is in no bridge only its ARP table knows
	for i := range devs {
		d := &devs[i]
		if d.Read == nil {
			continue
		}
		inBridge := map[string]bool{}
		for _, r := range d.Read.Ports {
			inBridge[r["interface"]] = true
		}
		for _, r := range d.Read.ARP {
			mac, port := locate.MAC(r["mac-address"]), r["interface"]
			p, known := d.Ports[port]
			if _, ours := owner[mac]; ours || !unicast(mac) || !known || inBridge[port] || p.Uplink || !cable(p.Type) ||
				r["disabled"] == "true" || r["invalid"] == "true" || r["complete"] == "false" || r["status"] == "failed" {
				continue
			}
			if h := get(mac); h.DeviceID == 0 {
				h.DeviceID, h.Port, h.At = d.ID, port, d.Read.At
			}
		}
	}

	// a Wi-Fi client is on its access point, whatever port the frames take
	for i := range devs {
		d := &devs[i]
		for _, s := range d.Stations {
			mac := locate.MAC(s.MAC)
			if _, ours := owner[mac]; ours || !unicast(mac) || d.Read == nil {
				continue
			}
			h := get(mac)
			ap, iface := d.ID, s.Interface
			if id := capOf(d.CAPs, s.Interface); id != 0 && byID[id] != nil {
				ap = id
			} else if at := byID[h.DeviceID]; at != nil && at.AP && len(d.CAPs) > 0 {
				ap = at.ID // its own table has it
			} else if h.NearAP && len(d.CAPs) > 0 {
				var aps []int64
				for _, o := range h.Behind {
					if byID[o].AP {
						aps = append(aps, o)
					}
				}
				if len(aps) == 1 { // of several nobody knows which: it stays with their manager
					ap = aps[0]
				}
			}
			h.DeviceID, h.Port, h.Wifi, h.SSID, h.Signal = ap, iface, true, s.SSID, s.Signal
			h.Behind, h.NearAP = nil, false
			h.At = max(h.At, d.Read.At)
			h.know(s.Address, s.Name)
		}
	}

	for i := range devs { // of all devices, before the leases: the switch hears it, the router has the lease
		for _, n := range devs[i].Neighbors { // what it says of itself (LLDP, CDP)
			if h := hosts[locate.MAC(n.MAC)]; h != nil {
				h.know(n.Address, n.Name)
				if h.Class == "" {
					h.Class = n.Caps
				}
			}
		}
	}
	for i := range devs {
		d := &devs[i]
		if d.Read == nil {
			continue
		}
		for _, r := range d.Read.Leases {
			mac := locate.MAC(r["active-mac-address"])
			if mac == "" {
				mac = locate.MAC(r["mac-address"])
			}
			h := hosts[mac]
			if h == nil || r["disabled"] == "true" {
				continue
			}
			addr := r["active-address"]
			if addr == "" && (r["status"] == "bound" || r["dynamic"] != "true") {
				addr = r["address"]
			}
			h.know(addr, r["host-name"])
			if h.Comment == "" {
				h.Comment = r["comment"]
			}
			if c := r["class-id"]; c != "" && h.Class == "" {
				h.Class = c
			}
		}
	}
	// on the CAPsMAN interface of its manager, and not among the clients the
	// last poll had: still a client of that access point
	for _, h := range hosts {
		if d := byID[h.DeviceID]; d != nil && !h.Wifi && len(d.CAPs) > 0 {
			if id := capOf(d.CAPs, h.Port); id != 0 && byID[id] != nil {
				h.DeviceID, h.Wifi, h.Behind, h.NearAP = id, true, nil, false
			}
		}
	}

	for i := range devs {
		if d := &devs[i]; d.Read != nil {
			for _, r := range d.Read.ARP {
				if h := hosts[locate.MAC(r["mac-address"])]; h != nil && r["disabled"] != "true" && r["invalid"] != "true" {
					h.know(r["address"], "")
				}
			}
		}
	}

	out := make([]Host, 0, len(hosts))
	for _, h := range hosts {
		if h.DeviceID == 0 {
			continue
		}
		slices.Sort(h.VLANs)
		out = append(out, *h)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].MAC < out[j].MAC })
	return out, sees
}

func (h *Host) know(address, name string) {
	address, _, _ = strings.Cut(address, "/")
	if a, err := netip.ParseAddr(address); err == nil && !a.IsLinkLocalUnicast() && len(h.Addresses) < MaxAddresses && !slices.Contains(h.Addresses, a.String()) {
		h.Addresses = append(h.Addresses, a.String())
	}
	if h.Name == "" {
		h.Name = name
	}
}

// cable: an interface a cable goes into.
func cable(typ string) bool {
	t := strings.ToLower(typ)
	return t == "ether" || strings.HasPrefix(t, "sfp")
}

// capOf: the access point of a CAPsMAN interface, whose name carries the
// identity of the point ("5G-hall-ap-1" is of "hall-ap"); the longest one.
func capOf(caps map[string]int64, iface string) int64 {
	var id int64
	long := 0
	for name, dev := range caps {
		if len(name) > long && holds(iface, name) {
			id, long = dev, len(name)
		}
	}
	return id
}

// holds: name is in s and is not a part of a longer word there.
func holds(s, name string) bool {
	s, name = strings.ToLower(s), strings.ToLower(name)
	word := func(c byte) bool { return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' }
	for from := 0; name != ""; {
		i := strings.Index(s[from:], name)
		if i < 0 {
			return false
		}
		i += from
		end := i + len(name)
		if (i == 0 || !word(s[i-1])) && (end == len(s) || !word(s[end])) {
			return true
		}
		from = i + 1
	}
	return false
}
