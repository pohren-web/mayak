// Package vlan plans changes of the VLANs of a bridge (SPEC M5, queue 130; the
// scheme "bridge VLAN filtering" only). It reads what a router has, finds the
// way Mayak itself reaches the router, works out the commands from what is to
// what is wanted together with those that take them back, and refuses a plan
// that would cut that way. A page shows such plans (queue 140); nothing sends
// one to a router yet. ADR-0014.
package vlan

import (
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"mayak/internal/routeros"
)

// Bridge as it is set. PVID, FrameTypes: of the bridge's own port, the CPU.
// Without filtering RouterOS does not show them, though it keeps what was set
// once: 0 and "" then.
type Bridge struct {
	ID, Name   string
	Filtering  bool
	PVID       int
	FrameTypes string
	EtherType  int // 0x8100, or another for tags in tags
	Disabled   bool
}

// Port of a bridge.
type Port struct {
	ID, Bridge, Interface string
	PVID                  int
	FrameTypes            string
	Ingress               bool // ingress-filtering
	Stacking              bool // tag-stacking
	Disabled, Dynamic     bool
}

// Row of the bridge's VLAN table, made by a person (dynamic ones are left out).
type Row struct {
	ID, Bridge       string
	VLANs            []int // one by one, in order
	Tagged, Untagged []string
	Disabled         bool
}

// Iface is a VLAN interface.
type Iface struct {
	Name, On string
	VLAN     int
	Disabled bool
}

// Conn is a connection to the service Mayak came by: the router's own address
// and the other end; and how the router sends to that end.
type Conn struct {
	Local, Remote netip.Addr
	Out           string     // the interface the router answers through
	Hop           netip.Addr // the next hop
}

// Host: a MAC address seen behind a port of a bridge.
type Host struct {
	Bridge, MAC, Port string
	VLAN              int // 0: the bridge does not say (no filtering)
}

// State is what a router has.
type State struct {
	Bridges   []Bridge
	Ports     []Port
	Rows      []Row
	Ifaces    []Iface
	Kinds     map[string]string     // interface -> its type: "ether", "bridge", "vlan", "wg"
	Addresses map[netip.Addr]string // the router's own address -> its interface
	Conns     []Conn
	Neighbors map[netip.Addr]string // address -> MAC (ARP)
	Hosts     []Host
	Chips     []string // switch chips
	ChipVLANs int      // rows of the VLAN tables of the switch chips
}

const (
	admitAll      = "admit-all"
	admitTagged   = "admit-only-vlan-tagged"
	admitUntagged = "admit-only-untagged-and-priority-tagged"
)

// ReadScript prints the state, an object a line: routeros.VLANRead.
func ReadScript(service string) string { return routeros.VLANRead(service) }

// Parse reads the answer to ReadScript. An answer cut short is an error: a plan
// on half a table would remove what it did not see.
func Parse(out string) (*State, error) {
	s := &State{Kinds: map[string]string{}, Addresses: map[netip.Addr]string{}, Neighbors: map[netip.Addr]string{}}
	ended := false
	for _, l := range strings.Split(strings.ReplaceAll(out, "\r", ""), "\n") {
		if strings.TrimSpace(l) == "" {
			continue
		}
		kind, rest, _ := strings.Cut(l, " ")
		id, text, ok := strings.Cut(rest, " ")
		if !ok {
			return nil, fmt.Errorf("unexpected line %q", l)
		}
		var r fields
		d := json.NewDecoder(strings.NewReader(text))
		d.UseNumber()
		if err := d.Decode(&r); err != nil {
			return nil, fmt.Errorf("unexpected line %q: %w", l, err)
		}
		switch kind {
		case "bridge":
			s.Bridges = append(s.Bridges, Bridge{ID: id, Name: r.text("name"), Filtering: r.yes("vlan-filtering"), PVID: r.number("pvid"), FrameTypes: r.text("frame-types"), EtherType: r.number("ether-type"), Disabled: r.yes("disabled")})
		case "port":
			s.Ports = append(s.Ports, Port{ID: id, Bridge: r.text("bridge"), Interface: r.text("interface"), PVID: r.number("pvid"), FrameTypes: r.text("frame-types"),
				Ingress: r.yes("ingress-filtering"), Stacking: r.yes("tag-stacking"), Disabled: r.yes("disabled"), Dynamic: r.yes("dynamic")})
		case "row":
			ids, err := ParseIDs(r.list("vlan-ids"))
			if err != nil {
				return nil, fmt.Errorf("row %s: %w", id, err)
			}
			s.Rows = append(s.Rows, Row{ID: id, Bridge: r.text("bridge"), VLANs: ids, Tagged: r.list("tagged"), Untagged: r.list("untagged"), Disabled: r.yes("disabled")})
		case "iface":
			s.Ifaces = append(s.Ifaces, Iface{Name: r.text("name"), On: r.text("interface"), VLAN: r.number("vlan-id"), Disabled: r.yes("disabled")})
		case "kind":
			s.Kinds[r.text("name")] = r.text("type")
		case "address":
			if p, err := netip.ParsePrefix(r.text("address")); err == nil {
				s.Addresses[p.Addr()] = r.text("interface")
			}
		case "conn":
			c := Conn{Local: address(r.text("local")), Remote: address(r.text("remote")), Out: r.text("interface"), Hop: address(r.text("nexthop"))}
			if !slices.Contains(s.Conns, c) {
				s.Conns = append(s.Conns, c)
			}
		case "arp":
			if a := address(r.text("address")); a.IsValid() {
				s.Neighbors[a] = strings.ToUpper(r.text("mac-address"))
			}
		case "host":
			h := Host{Bridge: r.text("bridge"), MAC: strings.ToUpper(r.text("mac-address")), Port: r.text("on-interface"), VLAN: r.number("vid")}
			if !slices.Contains(s.Hosts, h) {
				s.Hosts = append(s.Hosts, h)
			}
		case "chip":
			s.Chips = append(s.Chips, r.text("type"))
		case "chipvlans":
			s.ChipVLANs = r.number("n")
		case "end":
			ended = true
		default:
			return nil, fmt.Errorf("unexpected line %q", l)
		}
	}
	if !ended {
		return nil, fmt.Errorf("the answer of the router was cut short")
	}
	return s, nil
}

type fields map[string]any

func (f fields) text(k string) string {
	switch v := f[k].(type) {
	case string:
		return v
	case json.Number:
		return number(v)
	case bool:
		return strconv.FormatBool(v)
	}
	return ""
}

func number(n json.Number) string { // :serialize writes some whole numbers as 10.000000
	whole, frac, _ := strings.Cut(n.String(), ".")
	if strings.Trim(frac, "0") == "" {
		return whole
	}
	return n.String()
}

func (f fields) yes(k string) bool { return f.text(k) == "true" || f.text(k) == "yes" }

func (f fields) number(k string) int {
	n, _ := strconv.Atoi(f.text(k))
	return n
}

func (f fields) list(k string) []string {
	out := []string{}
	if l, ok := f[k].([]any); ok {
		for _, x := range l {
			if t := (fields{"x": x}).text("x"); t != "" {
				out = append(out, t)
			}
		}
	} else if t := f.text(k); t != "" {
		out = strings.Split(t, ",")
	}
	return out
}

// address: "::ffff:10.0.2.15", "10.0.2.2:59058", "10.0.2.2"; none = not valid.
func address(s string) netip.Addr {
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}
	}
	return a.Unmap()
}

// ParseIDs reads "10", "20-22" into single numbers, sorted, each once.
func ParseIDs(list []string) ([]int, error) {
	var out []int
	for _, s := range list {
		from, to, isRange := strings.Cut(strings.TrimSpace(s), "-")
		a, err := strconv.Atoi(from)
		b := a
		if err == nil && isRange {
			b, err = strconv.Atoi(to)
		}
		if err != nil || a < 1 || b > 4094 || b < a {
			return nil, fmt.Errorf("no VLAN: %q", s)
		}
		for ; a <= b; a++ {
			out = append(out, a)
		}
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

// Ranges writes VLANs the way a person does: "10", "20-22".
func Ranges(list []int) []string {
	if len(list) == 0 {
		return []string{}
	}
	return strings.Split(ids(list), ",")
}

// ids writes VLANs the way RouterOS takes them: 20-22,30.
func ids(list []int) string {
	var out []string
	for i := 0; i < len(list); {
		j := i
		for j+1 < len(list) && list[j+1] == list[j]+1 {
			j++
		}
		if j == i {
			out = append(out, strconv.Itoa(list[i]))
		} else {
			out = append(out, fmt.Sprintf("%d-%d", list[i], list[j]))
		}
		i = j + 1
	}
	return strings.Join(out, ",")
}
