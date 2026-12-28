package vlan

import (
	"cmp"
	"fmt"
)

// Way is how frames of Mayak pass a bridge: through which port and with which
// VLAN, and as what the router takes them.
type Way struct {
	Bridge string `json:"bridge"`    // "" = it does not pass a bridge: no plan here can cut it
	Port   string `json:"port"`      // the port they come in by; "" = not known
	Tagged bool   `json:"tagged"`    // they come with a tag
	VLAN   int    `json:"vlan"`      // the VLAN inside the bridge; 0 = whatever the untagged one is
	Iface  string `json:"interface"` // the VLAN interface that holds the address; "" = the bridge itself
}

// Ways tells how Mayak reaches the router, from the connections it has open,
// and why it is not sure of some.
func (s *State) Ways() (ways []Way, unsure []string) {
	if len(s.Conns) == 0 {
		return nil, []string{"it is not known over which address Mayak reaches this router"}
	}
	for _, c := range s.Conns {
		on, own := s.Addresses[c.Local]
		if !c.Local.IsValid() || !own {
			unsure = append(unsure, fmt.Sprintf("it is not known which interface holds the address Mayak reaches (%v)", c.Local))
			continue
		}
		if c.Out != "" && c.Out != on {
			unsure = append(unsure, fmt.Sprintf("the router answers %s through %s, not through %s", c.Remote, c.Out, on))
			if w, passes, _ := s.way(c, c.Out); passes {
				ways = append(ways, w)
			}
		}
		w, passes, why := s.way(c, on)
		if why != "" {
			unsure = append(unsure, why)
		}
		if passes {
			ways = append(ways, w)
		}
	}
	return ways, unsure
}

// way: the way of a connection that ends on the interface on.
func (s *State) way(c Conn, on string) (w Way, passes bool, why string) {
	bridge, vlan := on, 0
	for range len(s.Ifaces) { // a VLAN on a VLAN: the bridge sees the tag of the lowest
		for _, i := range s.Ifaces {
			if i.Name == bridge {
				bridge, vlan, w.Iface = i.On, i.VLAN, i.Name
				break
			}
		}
	}
	b := s.bridge(bridge)
	if b == nil {
		for _, p := range s.Ports { // an address on a port of a bridge, or a VLAN on one: RouterOS takes it, sort of
			if p.Interface == bridge {
				return Way{Bridge: p.Bridge, Port: p.Interface, Iface: w.Iface, VLAN: vlan, Tagged: vlan != 0}, true, on + " is on a port of the bridge " + p.Bridge + ": what happens to it there is not known"
			}
		}
		if s.Kinds[bridge] != "ether" { // a tunnel, VRRP, a bond...: it may run over the very bridge
			return w, false, fmt.Sprintf("Mayak reaches the router on %s (%s): what carries that is not known", bridge, cmp.Or(s.Kinds[bridge], "of an unknown kind"))
		}
		return w, false, ""
	}
	w.Bridge, w.VLAN, w.Tagged = b.Name, vlan, vlan != 0
	if vlan == 0 && b.Filtering {
		w.VLAN = b.PVID
	}
	mac := s.Neighbors[c.Hop]
	if mac == "" {
		mac = s.Neighbors[c.Remote]
	}
	seen := map[string]bool{}
	for _, h := range s.Hosts {
		if h.Bridge != b.Name || h.MAC != mac || mac == "" || h.VLAN != 0 && w.VLAN != 0 && h.VLAN != w.VLAN {
			continue
		}
		seen[h.Port] = true
		w.Port = h.Port
	}
	if len(seen) != 1 {
		w.Port = ""
		return w, true, "it is not known through which port of " + b.Name + " Mayak comes in"
	}
	if b.Filtering { // tagged or not on that port: as the table has it
		p := s.port(b.Name, w.Port)
		w.Tagged = p == nil || p.PVID != w.VLAN || s.member(b.Name, w.VLAN, w.Port)
	}
	return w, true, ""
}

func (s *State) bridge(name string) *Bridge {
	for i := range s.Bridges {
		if s.Bridges[i].Name == name {
			return &s.Bridges[i]
		}
	}
	return nil
}

func (s *State) port(bridge, iface string) *Port {
	for i := range s.Ports {
		if s.Ports[i].Bridge == bridge && s.Ports[i].Interface == iface {
			return &s.Ports[i]
		}
	}
	return nil
}

// member: the port has the VLAN tagged in a row that counts.
func (s *State) member(bridge string, vlan int, iface string) bool {
	for _, r := range s.Rows {
		if r.Bridge == bridge && !r.Disabled && has(r.VLANs, vlan) && has(r.Tagged, iface) {
			return true
		}
	}
	return false
}

func has[T comparable](list []T, x T) bool {
	for _, y := range list {
		if x == y {
			return true
		}
	}
	return false
}

// cuts: why frames that come this way would not reach the router with what is
// wanted; "" = they would. A bridge without filtering lets everything pass.
func (w Way) cuts(want Want) string {
	if w.Bridge != want.Bridge || !want.Filtering {
		return ""
	}
	at := w.VLAN
	if at == 0 { // untagged into a bridge without filtering: where it will be then
		at = want.PVID
	}
	if w.Iface != "" {
		if !has(want.Tagged, at) {
			return fmt.Sprintf("Mayak reaches the router on %s: the bridge itself must be tagged in VLAN %d", w.Iface, at)
		}
	} else if at != want.PVID {
		return fmt.Sprintf("Mayak reaches the router on the bridge itself in VLAN %d: the bridge's own VLAN must stay that", at)
	}
	if w.Port == "" {
		return ""
	}
	p, ok := want.Ports[w.Port]
	switch {
	case !ok:
		return "Mayak comes in by " + w.Port + ", which is no port of the bridge then"
	case w.Tagged && !has(p.Tagged, at):
		return fmt.Sprintf("Mayak comes in by %s in VLAN %d with a tag: the port must be tagged in it", w.Port, at)
	case !w.Tagged && p.PVID != at:
		return fmt.Sprintf("Mayak comes in by %s without a tag: its untagged VLAN must be %d", w.Port, at)
	}
	return ""
}
