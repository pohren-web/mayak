package fleet

// Questions about the network map answered in words (queue 115), for an
// assistant that cannot look at a picture: what is connected to a device, the
// way from a device or a thing to the main router, what is broken. The same
// map for the same user; no router is asked.

import (
	"context"
	"slices"
	"strings"

	"mayak/internal/auth"
)

// MapEnd: another node a cable leads to.
type MapEnd struct {
	Port        string   `json:"port"` // "" : not known
	To          string   `json:"to"`
	DeviceID    int64    `json:"deviceId,omitempty"` // when it is a device of Mayak
	ToPort      string   `json:"toPort,omitempty"`
	Status      string   `json:"status,omitempty"`
	Speed       string   `json:"speed,omitempty"`
	OutBps      *float64 `json:"outBps,omitempty"`
	InBps       *float64 `json:"inBps,omitempty"`
	Wireless    bool     `json:"wireless,omitempty"`
	Standby     bool     `json:"standby,omitempty"`
	Down        bool     `json:"down,omitempty"`
	Since       int64    `json:"since,omitempty"` // epoch ms: worked until
	DrawnByHand bool     `json:"drawnByHand,omitempty"`
}

// MapConnected: what is connected to a device.
type MapConnected struct {
	Device    string         `json:"device"`
	DeviceID  int64          `json:"deviceId"`
	Status    string         `json:"status"`
	ReadAt    *int64         `json:"readAt"` // its tables, epoch ms; null: never, so nothing is known of the things on it
	Cables    []MapEnd       `json:"cables"`
	Providers []TopoProvider `json:"providers"`
	Ports     []MapPort      `json:"ports"`
}

// nameOnMap: what people call a node.
func (n *TopoNode) nameOnMap() string {
	switch {
	case n.Own != "":
		return n.Own
	case n.Name != "":
		return n.Name
	}
	return "unmanaged switch"
}

func (t *Topology) node(key string) *TopoNode {
	for i := range t.Nodes {
		if t.Nodes[i].Key == key {
			return &t.Nodes[i]
		}
	}
	return nil
}

// ends: the cables of a node.
func (t *Topology) ends(key string) []MapEnd {
	out := []MapEnd{}
	for _, l := range t.Links {
		if l.A != key && l.B != key {
			continue
		}
		far := t.node(l.B)
		if l.B == key {
			far = t.node(l.A)
		}
		if far == nil {
			continue
		}
		ports := l.Ports
		if len(ports) == 0 {
			ports = []TopoPort{{}}
		}
		for _, p := range ports {
			e := MapEnd{Port: p.A, ToPort: p.B, OutBps: p.ABps, InBps: p.BBps, To: far.nameOnMap(), DeviceID: far.DeviceID, Status: far.Status,
				Speed: p.Speed, Wireless: l.Wireless, Standby: p.Standby, Down: p.Down, Since: p.Since, DrawnByHand: p.Hand != 0}
			if l.B == key {
				e.Port, e.ToPort, e.OutBps, e.InBps = p.B, p.A, p.BBps, p.ABps
			}
			out = append(out, e)
		}
	}
	slices.SortStableFunc(out, func(a, b MapEnd) int {
		switch {
		case natural(a.Port, b.Port):
			return -1
		case natural(b.Port, a.Port):
			return 1
		}
		return strings.Compare(a.To, b.To)
	})
	return out
}

// ConnectedTo answers what is on a device, or on one port of it.
func (s *Store) ConnectedTo(ctx context.Context, u *auth.User, d *Device, port string) (*MapConnected, error) {
	top, err := s.Topology(ctx, u, d.SiteID, d.SiteID == nil, false)
	if err != nil {
		return nil, err
	}
	things, err := s.MapThings(ctx, u, d.SiteID, d.SiteID == nil)
	if err != nil {
		return nil, err
	}
	key := devKey(d.ID)
	out := &MapConnected{Device: d.Name, DeviceID: d.ID, Cables: top.ends(key), Providers: []TopoProvider{}, Ports: []MapPort{}}
	if n := top.node(key); n != nil {
		out.Status = n.Status
	}
	for _, p := range top.Providers {
		if p.Device == key {
			out.Providers = append(out.Providers, p)
		}
	}
	for _, x := range things {
		if x.DeviceID == d.ID {
			out.ReadAt, out.Ports = x.ReadAt, slices.DeleteFunc(x.Ports, func(p MapPort) bool { return len(p.Things) == 0 && len(p.Hints) == 0 })
		}
	}
	if port != "" {
		out.Cables = slices.DeleteFunc(out.Cables, func(e MapEnd) bool { return e.Port != port })
		out.Providers = slices.DeleteFunc(out.Providers, func(p TopoProvider) bool { return p.Port != port })
		out.Ports = slices.DeleteFunc(out.Ports, func(p MapPort) bool { return p.Port != port })
	}
	return out, nil
}

// MapStep: a device on the way, and the cable to the next one.
type MapStep struct {
	Name     string  `json:"name"`
	DeviceID int64   `json:"deviceId,omitempty"`
	Status   string  `json:"status,omitempty"`
	Next     *MapEnd `json:"next,omitempty"`
}

// MapWay: the way to the main router. Broken: the first device from the router
// on that does not answer; the ones after it may only stand behind it.
type MapWay struct {
	From   string    `json:"from"`
	Port   string    `json:"port,omitempty"` // of a thing: the port it is on
	Steps  []MapStep `json:"steps"`
	Whole  bool      `json:"whole"` // it ends at the main router; false: Mayak does not see a cable further
	Broken string    `json:"broken,omitempty"`
}

// mainOf: the node the map starts from: the chosen one, or else the router
// with the most cables, as the page has it.
func (t *Topology) mainOf() string {
	if t.Shown.Root != "" {
		return t.Shown.Root
	}
	best, most := "", -1
	for _, n := range t.Nodes {
		if !n.Managed || n.Outside {
			continue
		}
		w := 0
		if n.Role == "router" {
			w = 1000
		}
		for _, l := range t.Links {
			if l.A == n.Key || l.B == n.Key {
				w++
			}
		}
		if w > most || w == most && natural(n.Name, t.node(best).Name) {
			best, most = n.Key, w
		}
	}
	return best
}

// Way: from a device to the main router of its site.
func (s *Store) Way(ctx context.Context, u *auth.User, d *Device) (*MapWay, error) {
	top, err := s.Topology(ctx, u, d.SiteID, d.SiteID == nil, false)
	if err != nil {
		return nil, err
	}
	return top.way(top.tree(), devKey(d.ID)), nil
}

// tree: the main router and what hangs on what: node → the one before it.
func (top *Topology) tree() map[string]string {
	main := top.mainOf()
	// from the main one on, so that a cable that works is preferred at every step
	parent := map[string]string{main: ""}
	queue, spare := []string{main}, [][2]string(nil)
	for len(queue) > 0 || len(spare) > 0 {
		if len(queue) == 0 {
			next := spare[0]
			spare = spare[1:]
			if _, ok := parent[next[0]]; ok {
				continue
			}
			parent[next[0]] = next[1]
			queue = append(queue, next[0])
		}
		k := queue[0]
		queue = queue[1:]
		for _, l := range top.Links {
			far := l.B
			if l.B == k {
				far = l.A
			} else if l.A != k {
				continue
			}
			if _, ok := parent[far]; ok {
				continue
			}
			if len(l.Ports) > 0 && !slices.ContainsFunc(l.Ports, func(p TopoPort) bool { return !p.Standby && !p.Down }) {
				spare = append(spare, [2]string{far, k})
				continue
			}
			parent[far] = k
			queue = append(queue, far)
		}
	}
	return parent
}

func (top *Topology) way(parent map[string]string, from string) *MapWay {
	out := &MapWay{Steps: []MapStep{}}
	_, out.Whole = parent[from]
	for k := from; k != ""; k = parent[k] {
		n := top.node(k)
		if n == nil {
			break
		}
		step := MapStep{Name: n.nameOnMap(), DeviceID: n.DeviceID, Status: n.Status}
		if up := parent[k]; up != "" {
			for _, l := range top.Links {
				if pairOf(l.A, l.B) != pairOf(k, up) {
					continue
				}
				one := Topology{Nodes: top.Nodes, Links: []TopoLink{l}}
				ends := one.ends(k)
				i := max(0, slices.IndexFunc(ends, func(e MapEnd) bool { return !e.Standby && !e.Down }))
				step.Next = &ends[i]
			}
		}
		if n.Managed && n.Status == "offline" {
			out.Broken = step.Name
		}
		out.Steps = append(out.Steps, step)
	}
	if len(out.Steps) > 0 {
		out.From = out.Steps[0].Name
	}
	return out
}

// PlaceOf: where a thing was last seen: the device and the port. u sees only
// the devices of their sites.
func (s *Store) PlaceOf(ctx context.Context, u *auth.User, mac string) (device int64, port, name string, err error) {
	devs, err := s.MapThings(ctx, u, nil, false)
	if err != nil {
		return 0, "", "", err
	}
	var last int64 = -1
	for _, d := range devs {
		for _, p := range d.Ports {
			for _, x := range p.Things {
				if normMAC(x.MAC) == normMAC(mac) && x.LastSeen > last {
					device, port, name, last = d.DeviceID, p.Port, x.Name, x.LastSeen
				}
			}
		}
	}
	if device == 0 {
		return 0, "", "", fail(ErrNotFound, "nothing with this MAC address on the map")
	}
	return device, port, name, nil
}

// MapLost: what is broken on the map.
type MapLost struct {
	Devices []MapLostDevice `json:"devices"` // that do not answer
	Cables  []MapLostCable  `json:"cables"`  // that worked, or were drawn, and do not work now
}

type MapLostDevice struct {
	Name     string `json:"name"`
	DeviceID int64  `json:"deviceId"`
	Since    int64  `json:"since,omitempty"`  // epoch ms
	Behind   string `json:"behind,omitempty"` // it stands behind this one, which does not answer either: look there first
	Things   int    `json:"things,omitempty"` // that were connected to it
}

type MapLostCable struct {
	A           string `json:"a"`
	APort       string `json:"aPort"`
	B           string `json:"b"`
	BPort       string `json:"bPort"`
	Since       int64  `json:"since,omitempty"`  // epoch ms: worked until
	NoLink      bool   `json:"noLink,omitempty"` // a port of it says there is no link; false: an end does not answer
	DrawnByHand bool   `json:"drawnByHand,omitempty"`
}

// LostOnMap tells the devices that do not answer and the cables that do not
// work, of a view.
func (s *Store) LostOnMap(ctx context.Context, u *auth.User, siteID *int64, none bool) (*MapLost, error) {
	top, err := s.Topology(ctx, u, siteID, none, false)
	if err != nil {
		return nil, err
	}
	tree := top.tree()
	out := &MapLost{Devices: []MapLostDevice{}, Cables: []MapLostCable{}}
	for _, n := range top.Nodes {
		if !n.Managed || n.Outside || n.Status != "offline" {
			continue
		}
		x := MapLostDevice{Name: n.nameOnMap(), DeviceID: n.DeviceID, Since: n.Since, Things: n.Lost}
		// the first one on the way from the router on; one that answers in
		// between starts the search anew, as on the page (mapstate.js)
		first := n.Key
		for k := tree[n.Key]; k != ""; k = tree[k] {
			up := top.node(k)
			if up == nil || !up.Managed {
				continue
			}
			if up.Status != "offline" || up.Outside {
				break
			}
			first = k
		}
		if first != n.Key {
			x.Behind = top.node(first).nameOnMap()
		}
		out.Devices = append(out.Devices, x)
	}
	for _, l := range top.Links {
		a, b := top.node(l.A), top.node(l.B)
		if a == nil || b == nil {
			continue
		}
		for _, p := range l.Ports {
			if p.Down && a.Managed && b.Managed {
				out.Cables = append(out.Cables, MapLostCable{A: a.nameOnMap(), APort: p.A, B: b.nameOnMap(), BPort: p.B, Since: p.Since, NoLink: p.NoLink, DrawnByHand: p.Hand != 0})
			}
		}
	}
	return out, nil
}
