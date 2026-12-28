// Package locate answers "where is it" (queue 74, SPEC M4.4, M4.5): a MAC
// address, an address or a name looked for in what the routers' tables say.
// Only comparing is done here: the routers are read by the API with fixed
// prints, and the text looked for never goes to one of them.
//
// Two steps: first the MAC addresses the text means (a lease, an ARP entry, a
// Wi-Fi client, a neighbour names them), then every place each MAC is seen.
// A switch knows a MAC only, so its port is found through the gateway's lease.
package locate

import (
	"net/netip"
	"slices"
	"sort"
	"strings"

	"mayak/internal/routeros"
)

// MaxResults: a text that means more than this is too wide.
const MaxResults = 50

// Neighbor: what discovery saw on a port (the last poll).
type Neighbor struct {
	Interface, MAC, Address, Name string
	DeviceID                      int64 // a device here the user sees; 0: not one
}

// Station: a Wi-Fi client (the last read, every few minutes).
type Station struct {
	Interface, MAC, Address, Name, SSID string
	Signal                              *float64
	CAPsMAN                             bool
}

// Router is what is known of one device.
type Router struct {
	DeviceID           int64
	Name               string
	Site               *string
	Leases, ARP, Hosts []routeros.Record
	Stations           []Station
	Neighbors          []Neighbor
	Own                []string // the MAC addresses of its interfaces
}

type Behind struct {
	Name     string `json:"name"`
	DeviceID int64  `json:"deviceId,omitempty"`
}

// Sighting: one table of one router that has the MAC.
type Sighting struct {
	DeviceID  int64    `json:"deviceId"`
	Device    string   `json:"device"`
	Site      *string  `json:"site"`
	Kind      string   `json:"kind"` // wifi | port | neighbor | arp | lease
	Interface string   `json:"interface,omitempty"`
	Address   string   `json:"address,omitempty"`
	Name      string   `json:"name,omitempty"`
	Comment   string   `json:"comment,omitempty"`
	VLANs     []string `json:"vlans,omitempty"`
	SSID      string   `json:"ssid,omitempty"`
	Signal    *float64 `json:"signal,omitempty"`
	Status    string   `json:"status,omitempty"` // of a lease or an ARP entry
	// a port: how many other MACs are seen on it, and the neighbour the
	// cable leads to - the thing itself is then somewhere behind that one
	Others int     `json:"others"`
	Behind *Behind `json:"behind,omitempty"`
}

// Result: one MAC. Seen: the likeliest place first.
type Result struct {
	MAC       string     `json:"mac"`
	Addresses []string   `json:"addresses"`
	Names     []string   `json:"names"`
	Own       *Behind    `json:"own,omitempty"` // the MAC of a device here
	Seen      []Sighting `json:"seen"`
	// Found: the first place is where it is plugged in or connected by radio;
	// false: only a router or a cable on the way to it is known
	Found bool `json:"found"`
}

// MAC as RouterOS writes it, "" when s is none.
func MAC(s string) string {
	h := hex(s)
	if len(h) != 12 {
		return ""
	}
	parts := make([]string, 6)
	for i := range parts {
		parts[i] = h[2*i : 2*i+2]
	}
	return strings.Join(parts, ":")
}

// hex: the digits of a MAC or a part of one, in capitals; "" for other text.
func hex(s string) string {
	s = strings.ToUpper(strings.NewReplacer(":", "", "-", "", ".", "").Replace(strings.TrimSpace(s)))
	if strings.Trim(s, "0123456789ABCDEF") != "" {
		return ""
	}
	return s
}

// Query is the text looked for, understood.
type Query struct {
	text   string
	addr   netip.Addr // a whole address: only that one
	prefix string     // the beginning of an IPv4 address
	hex    string     // a MAC or a part of one
}

// Parse: "" and what is shorter than three characters is no query.
func Parse(s string) (Query, bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	if len([]rune(s)) < 3 {
		return Query{}, false
	}
	if m := MAC(s); m != "" { // before the address: aa:bb:cc:dd:ee:ff is no IPv6, 0000.5e00.5301 no IPv4
		return Query{hex: hex(s)}, true
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return Query{addr: a.Unmap()}, true
	}
	q := Query{text: s}
	if strings.Trim(s, "0123456789.") == "" && strings.Contains(s, ".") {
		q.prefix = s
		return q, true
	}
	if h := hex(s); len(h) >= 4 {
		q.hex = h
	}
	return q, true
}

func (q Query) matches(mac, address string, names ...string) bool {
	if q.addr.IsValid() {
		a, err := netip.ParseAddr(plain(address))
		return err == nil && a.Unmap() == q.addr
	}
	if q.hex != "" && strings.Contains(hex(mac), q.hex) {
		return true
	}
	if q.prefix != "" && strings.HasPrefix(address, q.prefix) {
		return true
	}
	if q.text != "" {
		for _, n := range names {
			if strings.Contains(strings.ToLower(n), q.text) {
				return true
			}
		}
	}
	return false
}

func plain(address string) string {
	a, _, _ := strings.Cut(address, "/")
	return a
}

func leaseMAC(r routeros.Record) string {
	if m := MAC(r["active-mac-address"]); m != "" {
		return m
	}
	return MAC(r["mac-address"])
}

func leaseAddress(r routeros.Record) string {
	if a := r["active-address"]; a != "" {
		return a
	}
	return r["address"]
}

func hostPort(r routeros.Record) string {
	if p := r["on-interface"]; p != "" {
		return p
	}
	return r["interface"]
}

// Find: what the text means and where it is seen; more: there was more than
// MaxResults, the rest is not listed.
func Find(q Query, routers []Router) (out []Result, more bool) {
	want := map[string]*Result{}
	add := func(mac string) {
		if mac != "" && want[mac] == nil {
			want[mac] = &Result{MAC: mac, Addresses: []string{}, Names: []string{}, Seen: []Sighting{}}
		}
	}
	for _, r := range routers {
		for _, l := range r.Leases {
			if q.matches(leaseMAC(l), leaseAddress(l), l["host-name"], l["comment"]) {
				add(leaseMAC(l))
			}
		}
		for _, a := range r.ARP {
			if q.matches(a["mac-address"], a["address"], a["comment"]) {
				add(MAC(a["mac-address"]))
			}
		}
		for _, h := range r.Hosts {
			if q.matches(h["mac-address"], "") {
				add(MAC(h["mac-address"]))
			}
		}
		for _, s := range r.Stations {
			if q.matches(s.MAC, s.Address, s.Name) {
				add(MAC(s.MAC))
			}
		}
		for _, n := range r.Neighbors {
			if q.matches(n.MAC, n.Address, n.Name) {
				add(MAC(n.MAC))
			}
		}
	}
	for _, r := range routers {
		r.sightings(want)
	}
	out = make([]Result, 0, len(want))
	for _, w := range want {
		slices.Sort(w.Addresses)
		w.Addresses = slices.Compact(w.Addresses)
		slices.Sort(w.Names)
		w.Names = slices.Compact(w.Names)
		sort.SliceStable(w.Seen, func(i, j int) bool {
			a, b := w.Seen[i], w.Seen[j]
			if x, y := rank(a), rank(b); x != y {
				return x < y
			}
			if a.Others != b.Others {
				return a.Others < b.Others
			}
			if a.Device != b.Device {
				return a.Device < b.Device
			}
			return a.Interface < b.Interface
		})
		w.Found = len(w.Seen) > 0 && rank(w.Seen[0]) <= 1
		out = append(out, *w)
	}
	sort.Slice(out, func(i, j int) bool { // the ones whose place is known first
		if out[i].Found != out[j].Found {
			return out[i].Found
		}
		return out[i].MAC < out[j].MAC
	})
	if len(out) > MaxResults {
		return out[:MaxResults], true
	}
	return out, false
}

// rank: how near a sighting is to the thing itself.
func rank(s Sighting) int {
	switch {
	case s.Kind == "wifi":
		return 0
	case s.Kind == "port" && s.Behind == nil:
		return 1
	case s.Kind == "neighbor":
		return 2
	case s.Kind == "port":
		return 3
	case s.Kind == "arp":
		return 4
	}
	return 5
}

func (r Router) sightings(want map[string]*Result) {
	at := func(kind string) Sighting {
		return Sighting{DeviceID: r.DeviceID, Device: r.Name, Site: r.Site, Kind: kind}
	}
	know := func(w *Result, address, name string) {
		if address = plain(address); address != "" {
			w.Addresses = append(w.Addresses, address)
		}
		if name != "" {
			w.Names = append(w.Names, name)
		}
	}
	for _, m := range r.Own {
		if w := want[MAC(m)]; w != nil {
			w.Own = &Behind{Name: r.Name, DeviceID: r.DeviceID}
		}
	}
	for _, l := range r.Leases {
		w := want[leaseMAC(l)]
		if w == nil || l["disabled"] == "true" {
			continue
		}
		know(w, leaseAddress(l), l["host-name"])
		s := at("lease")
		s.Interface, s.Address, s.Name, s.Comment, s.Status = l["server"], leaseAddress(l), l["host-name"], l["comment"], l["status"]
		w.Seen = append(w.Seen, s)
	}
	for _, a := range r.ARP {
		w := want[MAC(a["mac-address"])]
		if w == nil || a["disabled"] == "true" || a["invalid"] == "true" {
			continue
		}
		know(w, a["address"], "")
		s := at("arp")
		s.Interface, s.Address, s.Comment, s.Status = a["interface"], a["address"], a["comment"], a["status"]
		w.Seen = append(w.Seen, s)
	}
	for _, x := range r.Stations {
		w := want[MAC(x.MAC)]
		if w == nil {
			continue
		}
		know(w, x.Address, x.Name)
		s := at("wifi")
		s.Interface, s.Address, s.Name, s.SSID, s.Signal = x.Interface, x.Address, x.Name, x.SSID, x.Signal
		w.Seen = append(w.Seen, s)
	}
	behind := map[string][]Neighbor{} // port -> what discovery sees on it
	for _, n := range r.Neighbors {
		for _, p := range strings.Split(n.Interface, ",") { // "ether2,bridge"
			behind[p] = append(behind[p], n)
		}
		if w := want[MAC(n.MAC)]; w != nil {
			know(w, n.Address, n.Name)
			s := at("neighbor")
			s.Interface, s.Address, s.Name = n.Interface, n.Address, n.Name
			w.Seen = append(w.Seen, s)
		}
	}
	macs := map[string]map[string]bool{} // port -> the MACs on it
	for _, h := range r.Hosts {
		if m := MAC(h["mac-address"]); m != "" && h["local"] != "true" {
			p := hostPort(h)
			if macs[p] == nil {
				macs[p] = map[string]bool{}
			}
			macs[p][m] = true
		}
	}
	ports := map[string]int{} // MAC and port -> its place in Seen: one a VLAN on the router, one here
	for _, h := range r.Hosts {
		m, p := MAC(h["mac-address"]), hostPort(h)
		w := want[m]
		if w == nil || h["local"] == "true" {
			continue
		}
		i, ok := ports[m+p]
		if !ok {
			s := at("port")
			s.Interface, s.Others = p, len(macs[p])-1
			for _, n := range behind[p] {
				if MAC(n.MAC) != m { // the neighbour itself is not behind itself
					s.Behind = &Behind{Name: cmpName(n), DeviceID: n.DeviceID}
					break
				}
			}
			w.Seen = append(w.Seen, s)
			i = len(w.Seen) - 1
			ports[m+p] = i
		}
		if v := h["vid"]; v != "" && !slices.Contains(w.Seen[i].VLANs, v) {
			w.Seen[i].VLANs = append(w.Seen[i].VLANs, v)
		}
	}
}

func cmpName(n Neighbor) string {
	for _, s := range []string{n.Name, n.Address, n.MAC} {
		if s != "" {
			return s
		}
	}
	return "?"
}
