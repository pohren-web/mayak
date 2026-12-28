package fleet

// Topology (SPEC M12): the links between devices, from the neighbours each
// router reports (MNDP/CDP/LLDP, /ip/neighbor, read with the poll) and from
// the bridge tables the map reads (internal/mapread). Nothing is asked of a
// router here: the map is built from what is stored.
//
//   - A neighbour is matched to a device here by MAC (an interface of the
//     device has it), then by address, then by name (devIndex).
//   - A neighbour is not yet a cable: switches pass MNDP and CDP on, so every
//     MikroTik of a network sees all the others. See direct().
//   - Two devices are linked when a cable between them is seen from either
//     end; the ports of both ends are paired, a cable each.
//   - A cable one of whose ports STP holds back is a standby one.
//   - Three or more devices on one wire have a switch between them that says
//     nothing of itself: a node of its own ("s:<device>:<port>"). So does a
//     port that is said to lead to one (portswitch.go).
//   - A link seen on a wireless interface is wireless (drawn dashed).
//   - A neighbour that is no device here is a node of its own (unmanaged),
//     merged across the devices that see it, with the address it reports.
//
// Only the devices u sees are read, so neither a device nor a neighbour of
// another site's router reaches a user who does not see that site.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"

	"mayak/internal/auth"
	"mayak/internal/netmap"
)

// TopoNode is a device here ("d:<id>"), a neighbour that is not ("n:<key>")
// or an unmanaged switch ("s:<device>:<port>"): found by what is around it, or
// named by the port it is on.
type TopoNode struct {
	Key      string `json:"key"`
	DeviceID int64  `json:"deviceId,omitempty"`
	Name     string `json:"name"`
	Managed  bool   `json:"managed"`
	Status   string `json:"status,omitempty"`
	Role     string `json:"role,omitempty"`
	Board    string `json:"board,omitempty"`
	Address  string `json:"address,omitempty"`
	SiteID   *int64 `json:"siteId,omitempty"`
	Outside  bool   `json:"outside,omitempty"` // a device of another site, linked to one of this view
	Platform string `json:"platform,omitempty"`
	Version  string `json:"version,omitempty"`
	MAC      string `json:"mac,omitempty"`      // of a neighbour that is no device here
	Endpoint bool   `json:"endpoint,omitempty"` // it says it is a phone or a computer: no part of the network
	Clients  int    `json:"clients,omitempty"`  // things connected to it now
	CPU      *int   `json:"cpu,omitempty"`      // percent, of a device that is online
	Since    int64  `json:"since,omitempty"`    // epoch ms: not answering since (cables.go)
	Lost     int    `json:"lost,omitempty"`     // things that were connected to it when it stopped answering
	Own      string `json:"own,omitempty"`      // the name people gave it on the map (maphand.go)
	Port     string `json:"port,omitempty"`     // of a switch known from the port it is on (portswitch.go): that port
	Said     string `json:"said,omitempty"`     // and what the comment of the port says of it

	Ports []TopoFace `json:"ports,omitempty"` // only when asked for: its front panel
}

// TopoFace: a port of the front panel (queue 104). Mbps 0: not known.
type TopoFace struct {
	Name     string `json:"name"`
	Mbps     int    `json:"mbps,omitempty"`
	Up       bool   `json:"up,omitempty"`
	Disabled bool   `json:"disabled,omitempty"`
	Comment  string `json:"comment,omitempty"`
}

// TopoShown: what of a view is drawn, for everyone: the device the tree starts
// from ("": the one the page chooses), the nodes left out with all that hangs
// on them, the nodes whose branch is folded into them.
type TopoShown struct {
	Root   string   `json:"root"`
	Hidden []string `json:"hidden"`
	Folded []string `json:"folded"`
}

// TopoProvider: an uplink of a router (uplinks.go) that ends at no device
// here: a provider of internet.
type TopoProvider struct {
	Key     string   `json:"key"`    // "i:<device>:<port>"
	Device  string   `json:"device"` // the node it is plugged into
	Port    string   `json:"port"`
	Name    string   `json:"name"` // from the comment of the port, or its name; "" when neither tells
	Comment string   `json:"comment,omitempty"`
	State   string   `json:"state"` // up | down (the port) | silent (the uplink check gets no answer) | unknown (the router is not read)
	Speed   string   `json:"speed,omitempty"`
	RxBps   *float64 `json:"rxBps,omitempty"`
	TxBps   *float64 `json:"txBps,omitempty"`
}

// TopoPort: one cable (or radio link) of a link; "" when that end does not
// report it. Speed and traffic as the A end has them, or else the B end.
type TopoPort struct {
	A       string   `json:"a"`
	B       string   `json:"b"`
	Standby bool     `json:"standby,omitempty"` // STP keeps it for the day the other one breaks
	Speed   string   `json:"speed,omitempty"`
	ABps    *float64 `json:"aBps,omitempty"`   // from A to B
	BBps    *float64 `json:"bBps,omitempty"`   // from B to A
	Down    bool     `json:"down,omitempty"`   // an end does not answer or has no link (cables.go)
	NoLink  bool     `json:"noLink,omitempty"` // of these: a port that can be asked says there is no link
	Since   int64    `json:"since,omitempty"`  // epoch ms: when it was last seen working
	Cable   int64    `json:"cable,omitempty"`  // the remembered cable it is, when it does not work
	Hand    int64    `json:"hand,omitempty"`   // the line it is, when people drew it (maphand.go)
	Note    string   `json:"note,omitempty"`   // what they said of it
	Faster  string   `json:"faster,omitempty"` // the speed the other end says, when the two do not agree: Speed is the lower

	unsure bool // an end is not read now: nothing is said about it
}

// TopoLink between two nodes (A < B by key).
type TopoLink struct {
	A        string     `json:"a"`
	B        string     `json:"b"`
	Ports    []TopoPort `json:"ports"`
	Cables   int        `json:"cables"`
	Wireless bool       `json:"wireless"`
}

// TopoPos: a node put by hand.
type TopoPos struct {
	X float64 `json:"x"`
	Y float64 `json:"y"`
}

type Topology struct {
	View      string             `json:"view"`
	Nodes     []TopoNode         `json:"nodes"`
	Links     []TopoLink         `json:"links"`
	Providers []TopoProvider     `json:"providers"`
	Layout    map[string]TopoPos `json:"layout"` // of the direction asked for
	Shown     TopoShown          `json:"shown"`
	Plan      *MapPlan           `json:"plan,omitempty"`    // the picture of the view, when it has one
	Notes     []MapNote          `json:"notes"`             // captions and frames, of the direction asked for
	Covered   []MapLine          `json:"covered,omitempty"` // lines drawn by hand that are not shown: a cable is seen there by now
}

// lowerSpeed: a cable is as fast as its slower end (queue 204). The other one
// is told too when they differ: something stands between, or an end was read
// before the other.
func lowerSpeed(a, b string) (speed, faster string) {
	x, y := RateMbps(a), RateMbps(b)
	switch {
	case x <= 0 || y <= 0 || x == y:
		return a, ""
	case y < x:
		return b, a
	}
	return a, b
}

// fill gives a cable of the link its speed, traffic and state, as its ends
// were last read.
func (l *TopoLink) fill(devs map[int64]*topoDev, p *TopoPort) {
	of := func(key, port string) (topoIface, bool) {
		id, ok := devOf(key)
		if !ok || devs[id] == nil {
			return topoIface{}, false
		}
		i, ok := devs[id].ports[port]
		return i, ok
	}
	a, okA := of(l.A, p.A)
	b, okB := of(l.B, p.B)
	p.Standby = a.standby() || b.standby()
	if okA {
		p.Speed, p.ABps, p.BBps = a.speed, a.tx, a.rx
	}
	if okB && p.Speed == "" {
		p.Speed = b.speed
	} else if okB {
		p.Speed, p.Faster = lowerSpeed(p.Speed, b.speed)
	}
	if okB && p.ABps == nil && p.BBps == nil {
		p.ABps, p.BBps = b.rx, b.tx
	}
	p.Down, p.NoLink, p.unsure = cableState(devs, l.A, p.A, l.B, p.B)
	if p.Down {
		p.ABps, p.BBps = nil, nil
	}
}

// TopologyView: the layout key of a view: a site, the devices without one,
// all. The tree is drawn from left to right or (down) from top to bottom, and
// each keeps places of its own. What is hidden is the same for both: it is
// kept under the first.
func TopologyView(siteID *int64, none, down bool) string {
	view := "all"
	switch {
	case none:
		view = "none"
	case siteID != nil:
		view = fmt.Sprintf("site:%d", *siteID)
	}
	if down {
		view += ":down"
	}
	return view
}

var wirelessTypes = map[string]bool{"wlan": true, "wifi": true, "wireless": true, "wifiwave2": true, "cap": true, "w60g": true}

type topoDev struct {
	node  TopoNode
	cpu   *float64
	ports map[string]topoIface
}

type topoIface struct {
	typ, speed, role, comment string
	rx, tx                    *float64
	uplink, running, disabled bool
	probe                     string // state of the uplink check, when it is fresh
}

// inside: an interface made inside the router. Who is heard on it came through
// some port, and it does not say which.
func (i topoIface) inside() bool {
	return i.typ == "vlan" || i.typ == "bridge" || i.typ == "macvlan" || i.typ == "vrrp"
}

func (i topoIface) standby() bool { return i.role == "alternate-port" || i.role == "backup-port" }

func normMAC(m string) string { return strings.ToLower(strings.TrimSpace(m)) }

func normAddr(a string) string {
	a = strings.TrimSpace(a)
	if i := strings.IndexByte(a, '/'); i > 0 {
		a = a[:i]
	}
	if p, err := netip.ParseAddr(strings.Trim(a, "[]")); err == nil {
		return p.Unmap().String()
	}
	return strings.ToLower(a)
}

// devIndex tells which device here a neighbour is.
type devIndex struct {
	site           map[int64]int64 // 0: none
	names          map[int64]string
	macs           map[int64]bool // the device's MAC addresses are known
	byMAC          map[string]int64
	byAddr, byName map[string][]int64
}

func newDevIndex() *devIndex {
	return &devIndex{map[int64]int64{}, map[int64]string{}, map[int64]bool{}, map[string]int64{}, map[string][]int64{}, map[string][]int64{}}
}

func (x *devIndex) device(id int64, site *int64, name string, hosts ...*string) {
	if site != nil {
		x.site[id] = *site
	}
	x.names[id] = strings.ToLower(name)
	x.byName[x.names[id]] = append(x.byName[x.names[id]], id)
	for _, h := range hosts {
		if h != nil {
			x.addr(id, *h)
		}
	}
}

func (x *devIndex) addr(id int64, a string) {
	if k := normAddr(a); k != "" && !slices.Contains(x.byAddr[k], id) {
		x.byAddr[k] = append(x.byAddr[k], id)
	}
}

func (x *devIndex) mac(id int64, mac string) {
	m := normMAC(mac)
	if m == "" || m == "00:00:00:00:00:00" {
		return
	}
	x.macs[id] = true
	if other, seen := x.byMAC[m]; seen && other != id {
		x.byMAC[m] = 0 // shared (a VRRP or a cloned MAC): never matched by it
	} else {
		x.byMAC[m] = id
	}
}

// one of the list: the only one, or the only one of that site. Many sites
// have a router at 192.168.88.1, and a user of one may see them all.
func (x *devIndex) one(list []int64, site int64) int64 {
	if len(list) == 1 {
		return list[0]
	}
	found := int64(0)
	for _, id := range list {
		if x.site[id] == site {
			if found != 0 {
				return 0
			}
			found = id
		}
	}
	return found
}

// find the device a neighbour seen by "from" is; 0: none here.
func (x *devIndex) find(from int64, mac, addr, identity string) int64 {
	if v := x.byMAC[normMAC(mac)]; v != 0 {
		return v
	}
	name := strings.ToLower(identity)
	if addr != "" {
		// a MAC address the device has not says it is another thing at the
		// same address, unless the name is right as well
		if v := x.one(x.byAddr[normAddr(addr)], x.site[from]); v != 0 && (mac == "" || !x.macs[v] || x.names[v] == name) {
			return v
		}
	}
	if name != "" {
		return x.one(x.byName[name], x.site[from])
	}
	return 0
}

// heard: a neighbour as one device has it.
type heard struct {
	from              int64
	port, to          string // the port here; the node there
	lldp, known       bool   // found with LLDP; the protocol is known at all
	gear              bool   // a device here, or it says it is a bridge or a router
	remote            string // its port, as it says
	wireless, standby bool
}

// seen: on which ports a device sees a node, and which devices here it sees
// on a port. A VLAN or a bridge is no port: switches managed over a VLAN all
// hear each other on it, which says nothing of who stands between whom. Such
// a node is kept in inside; on tells who else is heard there.
type seen struct {
	ports, inside map[int64]map[string]map[string]bool
	on            map[devPort][]int64
}

type devPort struct {
	d    int64
	port string
}

func newSeen() seen {
	return seen{map[int64]map[string]map[string]bool{}, map[int64]map[string]map[string]bool{}, map[devPort][]int64{}}
}

func (s seen) add(d int64, node, port string, inside bool) {
	in := s.ports
	if inside {
		in = s.inside
	}
	if in[d] == nil {
		in[d] = map[string]map[string]bool{}
	}
	if in[d][node] == nil {
		in[d][node] = map[string]bool{}
	}
	if in[d][node][port] {
		return
	}
	in[d][node][port] = true
	if id, ok := devOf(node); ok {
		s.on[devPort{d, port}] = append(s.on[devPort{d, port}], id)
	}
}

// beyond: node is not at the end of the cable in that port of d, but further
// on: a third device on the same port sees d and node on different ports of
// its own, so it stands between them.
func (s seen) beyond(d int64, port, node string) bool {
	me := devKey(d)
	other, _ := devOf(node)
	for _, id := range s.on[devPort{d, port}] {
		if id == other || id == d {
			continue
		}
		back, on := s.ports[id][me], s.ports[id][node]
		if len(back) == 0 || len(on) == 0 {
			continue
		}
		apart := true
		for p := range on {
			if back[p] {
				apart = false
			}
		}
		if apart {
			return true
		}
	}
	return false
}

func devKey(id int64) string { return "d:" + strconv.FormatInt(id, 10) }

func devOf(key string) (int64, bool) {
	n, ok := strings.CutPrefix(key, "d:")
	if !ok {
		return 0, false
	}
	id, err := strconv.ParseInt(n, 10, 64)
	return id, err == nil
}

// direct keeps the neighbours at the other end of a cable. LLDP frames stop
// at the first switch: when a network device was heard with it on a port,
// only what was heard with it is there. Without that the bridge tables and
// the neighbours of the others tell (beyond) - also against LLDP, which a
// bridge without STP passes on; a port STP holds back is in no table, so
// there LLDP is taken at its word.
func direct(all []heard, s seen) []heard {
	lldp := map[devPort]bool{}
	for _, h := range all {
		if h.lldp && h.gear {
			lldp[devPort{h.from, h.port}] = true
		}
	}
	out := []heard{}
	for _, h := range all {
		switch {
		case h.known && !h.lldp && lldp[devPort{h.from, h.port}]:
		case h.standby && h.lldp:
			out = append(out, h)
		case !s.beyond(h.from, h.port, h.to):
			out = append(out, h)
		}
	}
	return out
}

// Topology builds the map of a view for u: the devices of the site (all
// sites with siteID nil and none false; the devices without a site with
// none) and what they see.
func (s *Store) Topology(ctx context.Context, u *auth.User, siteID *int64, none, down bool) (*Topology, error) {
	out, devs, err := s.topology(ctx, u, siteID, none, down)
	if err == nil {
		err = s.remember(ctx, out, devs)
	}
	if err == nil {
		err = s.portSwitches(ctx, out, devs)
	}
	if err == nil {
		err = s.byHand(ctx, out, devs)
	}
	if err != nil {
		return nil, err
	}
	// what is kept of the view, of the nodes that are there
	if out.Layout, err = s.layout(ctx, out.View, out.has); err != nil {
		return nil, err
	}
	if out.Plan, err = s.MapPlanOf(ctx, TopologyView(siteID, none, false)); err != nil {
		return nil, err
	}
	out.Shown, err = s.topologyShown(ctx, TopologyView(siteID, none, false), out.has)
	return out, err
}

// topology is the map as the polls stored it: the devices, the cables seen
// now, the providers.
func (s *Store) topology(ctx context.Context, u *auth.User, siteID *int64, none, down bool) (*Topology, map[int64]*topoDev, error) {
	where, args := "1", []any(nil)
	if u != nil {
		where, args = u.DeviceFilter("d")
	}
	devs := map[int64]*topoDev{}
	idx := newDevIndex()
	rows, err := s.DB.QueryContext(ctx, `SELECT d.id, d.name, d.host, d.host2, d.status, d.board, d.role, d.site_id, d.cpu
		FROM devices d WHERE `+where+` ORDER BY d.id`, args...)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var d topoDev
		var host string
		var host2, board, roleSet *string
		if err := rows.Scan(&d.node.DeviceID, &d.node.Name, &host, &host2, &d.node.Status, &board, &roleSet, &d.node.SiteID, &d.cpu); err != nil {
			return nil, nil, err
		}
		d.node.Key, d.node.Managed, d.node.Address = devKey(d.node.DeviceID), true, host
		d.node.Board, d.node.Role = deref(board), RoleOfModel(board)
		if roleSet != nil && *roleSet != "" {
			d.node.Role = *roleSet
		}
		if d.cpu != nil && d.node.Status == "online" {
			v := int(math.Round(*d.cpu))
			d.node.CPU = &v
		}
		d.ports = map[string]topoIface{}
		devs[d.node.DeviceID] = &d
		idx.device(d.node.DeviceID, d.node.SiteID, d.node.Name, &host, host2)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}

	irows, err := s.DB.QueryContext(ctx, `SELECT i.device_id, i.name, COALESCE(i.type, ''), COALESCE(i.mac, ''), COALESCE(i.addresses, '[]'),
		COALESCE(i.speed, ''), i.rx_bps, i.tx_bps, COALESCE(i.comment, ''), COALESCE(p.role, ''),
		i.uplink, i.running, i.disabled, COALESCE(q.state, '')
		FROM interfaces i JOIN devices d ON d.id = i.device_id LEFT JOIN map_ports p ON p.device_id = i.device_id AND p.iface = i.name
		LEFT JOIN uplink_probes q ON q.device_id = i.device_id AND q.iface = i.name AND q.at >= ? WHERE `+where, append([]any{now().Add(-probeFresh).UnixMilli()}, args...)...)
	if err != nil {
		return nil, nil, err
	}
	defer irows.Close()
	for irows.Next() {
		var id int64
		var name, mac, addrs string
		var i topoIface
		if err := irows.Scan(&id, &name, &i.typ, &mac, &addrs, &i.speed, &i.rx, &i.tx, &i.comment, &i.role, &i.uplink, &i.running, &i.disabled, &i.probe); err != nil {
			return nil, nil, err
		}
		d := devs[id]
		if d == nil {
			continue
		}
		i.typ = strings.ToLower(i.typ)
		d.ports[name] = i
		idx.mac(id, mac)
		var list []string
		if addrs != "[]" && json.Unmarshal([]byte(addrs), &list) == nil {
			for _, a := range list {
				idx.addr(id, a)
			}
		}
	}
	if err := irows.Err(); err != nil {
		return nil, nil, err
	}

	sees := newSeen()
	table := map[int64]bool{} // devices whose bridge table was read
	trows, err := s.DB.QueryContext(ctx, `SELECT m.device_id, m.iface, m.other_id FROM map_sees m JOIN devices d ON d.id = m.device_id WHERE `+where, args...)
	if err != nil {
		return nil, nil, err
	}
	defer trows.Close()
	type tableRow struct {
		d, other int64
		port     string
	}
	var inTable []tableRow
	for trows.Next() {
		var r tableRow
		if err := trows.Scan(&r.d, &r.port, &r.other); err != nil {
			return nil, nil, err
		}
		if devs[r.d] != nil && devs[r.other] != nil {
			inTable = append(inTable, r)
			table[r.d] = true
			sees.add(r.d, devKey(r.other), r.port, devs[r.d].ports[r.port].inside())
		}
	}
	if err := trows.Err(); err != nil {
		return nil, nil, err
	}

	// where the things that are no devices here are, and how many a device has
	placed := map[string]int64{}
	crows, err := s.DB.QueryContext(ctx, `SELECT h.mac, h.device_id, h.online FROM map_hosts h JOIN devices d ON d.id = h.device_id WHERE `+where, args...)
	if err != nil {
		return nil, nil, err
	}
	defer crows.Close()
	for crows.Next() {
		var mac string
		var id int64
		var online bool
		if err := crows.Scan(&mac, &id, &online); err != nil {
			return nil, nil, err
		}
		if d := devs[id]; d != nil {
			placed[normMAC(mac)] = id
			if online && d.node.Status == "online" {
				d.node.Clients++
			}
		}
	}
	if err := crows.Err(); err != nil {
		return nil, nil, err
	}

	people := u == nil || u.AtLeast("operator") // may see the computers and phones, as in MapThings
	others := map[string]*TopoNode{}            // the neighbours that are no devices here
	var all []heard
	nrows, err := s.DB.QueryContext(ctx, `SELECT n.device_id, COALESCE(n.interface, ''), COALESCE(n.address, ''), COALESCE(n.mac, ''),
		COALESCE(n.identity, ''), COALESCE(n.platform, ''), COALESCE(n.board, ''), COALESCE(n.version, ''), COALESCE(n.found_by, ''),
		COALESCE(n.remote_port, ''), COALESCE(n.caps, '')
		FROM device_neighbors n JOIN devices d ON d.id = n.device_id WHERE `+where, args...)
	if err != nil {
		return nil, nil, err
	}
	defer nrows.Close()
	for nrows.Next() {
		var id int64
		var iface, addr, mac, identity, platform, board, version, foundBy, remote, caps string
		if err := nrows.Scan(&id, &iface, &addr, &mac, &identity, &platform, &board, &version, &foundBy, &remote, &caps); err != nil {
			return nil, nil, err
		}
		d := devs[id]
		if d == nil {
			continue
		}
		target := idx.find(id, mac, addr, identity)
		if target == id {
			continue // itself through another port (a loop, a bridge): no link
		}
		port := d.ports[iface]
		h := heard{from: id, port: iface, known: foundBy != "", lldp: strings.Contains(foundBy, "lldp"), wireless: wirelessTypes[port.typ], standby: port.standby()}
		if t := devs[target]; t != nil {
			h.to, h.gear, h.remote = t.node.Key, true, portThere(t, remote)
		} else {
			k := normMAC(mac)
			if k == "" {
				k = strings.ToLower(identity)
			}
			if k == "" {
				k = normAddr(addr)
			}
			if k == "" {
				continue
			}
			h.to, h.remote = "n:"+k, remote
			h.gear = netmap.Gear(caps, platform, identity)
			if !people && (strings.Contains(caps, "telephone") || !h.gear) {
				continue
			}
			if at := placed[normMAC(mac)]; mac != "" && at != 0 && at != id {
				continue // the tables know the one switch it is plugged into
			}
			if n := others[h.to]; n == nil {
				name := identity
				for _, v := range []string{addr, mac} {
					if name == "" {
						name = v
					}
				}
				others[h.to] = &TopoNode{Key: h.to, Name: name, Address: addr, Board: board, Platform: platform, Version: version, MAC: strings.ToUpper(normMAC(mac)),
					Endpoint: strings.Contains(caps, "telephone") || !h.gear && (caps != "" || platform == "")}
			} else if n.Address == "" {
				n.Address = addr
			}
		}
		all = append(all, h)
		if !h.standby {
			sees.add(id, h.to, iface, port.inside())
		}
	}
	if err := nrows.Err(); err != nil {
		return nil, nil, err
	}

	// a neighbour is heard on a VLAN or a bond as well as on the port that
	// carries it: one cable, not two
	onPort := map[[2]string]bool{}
	physical := func(h heard) bool {
		t := devs[h.from].ports[h.port].typ
		return t == "ether" || strings.HasPrefix(t, "sfp") || wirelessTypes[t]
	}
	for _, h := range all {
		if physical(h) {
			onPort[[2]string{devKey(h.from), h.to}] = true
		}
	}
	// one heard only on a VLAN may be behind another that is heard on a port
	// as well: no cable is better than a wrong one
	behind := func(h heard) bool {
		return devs[h.from].ports[h.port].inside() && slices.ContainsFunc(sees.on[devPort{h.from, h.port}], func(id int64) bool {
			return onPort[[2]string{devKey(h.from), devKey(id)}]
		})
	}
	all = slices.DeleteFunc(all, func(h heard) bool { return !physical(h) && onPort[[2]string{devKey(h.from), h.to}] || behind(h) })

	cables := direct(all, sees)
	linked := map[[2]string]bool{}
	has := map[string]bool{}
	for _, h := range cables {
		linked[pairOf(devKey(h.from), h.to)] = true
		has[devKey(h.from)], has[h.to] = true, true
	}
	// unsure: on that port there is also a device whose tables were not
	// read. The other may be behind it: no cable is better than a wrong one.
	unsure := func(r tableRow) bool {
		for _, id := range sees.on[devPort{r.d, r.port}] {
			if id != r.other && id != r.d && !table[id] && len(sees.ports[id][devKey(r.other)]) == 0 {
				return true
			}
		}
		return false
	}
	// a device that tells nobody of itself is still in the tables
	for _, r := range inTable {
		a, b := devKey(r.d), devKey(r.other)
		if linked[pairOf(a, b)] || unsure(r) || !table[r.other] && has[b] || sees.beyond(r.d, r.port, b) {
			continue
		}
		if back := sees.ports[r.other][a]; table[r.other] {
			if len(back) == 0 {
				back = sees.inside[r.other][a]
			}
			if len(back) == 0 {
				continue
			}
			far := false
			for p := range back {
				far = far || sees.beyond(r.other, p, a)
			}
			if far {
				continue
			}
		}
		cables = append(cables, heard{from: r.d, port: r.port, to: b, gear: true, wireless: wirelessTypes[devs[r.d].ports[r.port].typ]})
	}

	inView := func(d *topoDev) bool {
		switch {
		case none:
			return d.node.SiteID == nil
		case siteID != nil:
			return d.node.SiteID != nil && *d.node.SiteID == *siteID
		}
		return true
	}
	nodes := map[string]*TopoNode{}
	for _, d := range devs {
		if inView(d) {
			n := d.node
			nodes[n.Key] = &n
		}
	}
	outside := func(d *topoDev) {
		if nodes[d.node.Key] == nil {
			n := d.node
			n.Outside = true
			nodes[d.node.Key] = &n
		}
	}
	ends := map[[2]string][]heard{} // from, to
	for _, h := range cables {
		d := devs[h.from]
		t := devs[0]
		if id, ok := devOf(h.to); ok {
			t = devs[id]
		}
		if i, known := d.ports[h.port]; t == nil && known && !i.running && !wirelessTypes[i.typ] {
			continue // a stranger it still remembers on a port that has no link now
		}
		if !inView(d) { // a device of another view counts when what it sees is in this one
			if t == nil || !inView(t) {
				continue
			}
			outside(d)
		}
		if t != nil {
			outside(t)
		} else if nodes[h.to] == nil {
			nodes[h.to] = others[h.to]
		}
		k := [2]string{d.node.Key, h.to}
		ends[k] = append(ends[k], h)
	}

	links := map[[2]string]*TopoLink{}
	for k := range ends {
		pair := pairOf(k[0], k[1])
		if links[pair] != nil {
			continue
		}
		a, b := pair[0], pair[1]
		l := &TopoLink{A: a, B: b, Ports: pairPorts(ends[[2]string{a, b}], ends[[2]string{b, a}])}
		for _, h := range slices.Concat(ends[[2]string{a, b}], ends[[2]string{b, a}]) {
			l.Wireless = l.Wireless || h.wireless
		}
		links[pair] = l
	}
	hidden(nodes, links)

	out := &Topology{View: TopologyView(siteID, none, down), Nodes: []TopoNode{}, Links: []TopoLink{}, Providers: []TopoProvider{}, Layout: map[string]TopoPos{}}
	for _, n := range nodes {
		out.Nodes = append(out.Nodes, *n)
	}
	sort.Slice(out.Nodes, func(i, j int) bool { return out.Nodes[i].Key < out.Nodes[j].Key })
	for _, l := range links {
		l.Cables = len(l.Ports)
		for i := range l.Ports {
			l.fill(devs, &l.Ports[i])
		}
		out.Links = append(out.Links, *l)
	}
	sort.Slice(out.Links, func(i, j int) bool {
		if out.Links[i].A != out.Links[j].A {
			return out.Links[i].A < out.Links[j].A
		}
		return out.Links[i].B < out.Links[j].B
	})
	out.Providers = providers(devs, nodes, links)
	return out, devs, nil
}

// layout: the places kept of a view, of the nodes that are there.
func (s *Store) layout(ctx context.Context, view string, has func(string) bool) (map[string]TopoPos, error) {
	out := map[string]TopoPos{}
	rows, err := s.DB.QueryContext(ctx, "SELECT node, x, y FROM topology_layout WHERE view = ?", view)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var node string
		var p TopoPos
		if err := rows.Scan(&node, &p.X, &p.Y); err != nil {
			return nil, err
		}
		if has(node) {
			out[node] = p
		}
	}
	return out, rows.Err()
}

func (t *Topology) has(key string) bool {
	return slices.ContainsFunc(t.Nodes, func(n TopoNode) bool { return n.Key == key }) || slices.ContainsFunc(t.Providers, func(p TopoProvider) bool { return p.Key == key })
}

// topologyShown: what is kept of a view, without the nodes that are not there
// for this user.
func (s *Store) topologyShown(ctx context.Context, view string, has func(string) bool) (TopoShown, error) {
	out := TopoShown{Hidden: []string{}, Folded: []string{}}
	var hidden, folded string
	err := s.DB.QueryRowContext(ctx, "SELECT root, hidden, folded FROM topology_shown WHERE view = ?", view).Scan(&out.Root, &hidden, &folded)
	if errors.Is(err, sql.ErrNoRows) {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	for text, list := range map[string]*[]string{hidden: &out.Hidden, folded: &out.Folded} {
		if err := json.Unmarshal([]byte(text), list); err != nil {
			return out, fmt.Errorf("topology_shown %s: %w", view, err)
		}
	}
	gone := func(k string) bool { return !has(k) }
	out.Hidden, out.Folded = slices.DeleteFunc(out.Hidden, gone), slices.DeleteFunc(out.Folded, gone)
	if gone(out.Root) {
		out.Root = ""
	}
	return out, nil
}

// SaveTopologyShown keeps what of a view is drawn; nothing hidden, folded or
// chosen: nothing is kept.
func (s *Store) SaveTopologyShown(ctx context.Context, view string, v TopoShown) error {
	if v.Root == "" && len(v.Hidden) == 0 && len(v.Folded) == 0 {
		_, err := s.DB.ExecContext(ctx, "DELETE FROM topology_shown WHERE view = ?", view)
		return err
	}
	list := func(l []string) string {
		if l == nil {
			l = []string{}
		}
		b, _ := json.Marshal(l) // strings: cannot fail
		return string(b)
	}
	_, err := s.DB.ExecContext(ctx, `INSERT INTO topology_shown (view, root, hidden, folded) VALUES (?,?,?,?)
		ON CONFLICT (view) DO UPDATE SET root = excluded.root, hidden = excluded.hidden, folded = excluded.folded`, view, v.Root, list(v.Hidden), list(v.Folded))
	return err
}

// Faces gives the devices of the map their front panels: the Ethernet and SFP
// ports, in their order.
func (s *Store) Faces(ctx context.Context, u *auth.User, t *Topology) error {
	where, args := "1", []any(nil)
	if u != nil {
		where, args = u.DeviceFilter("d")
	}
	at := map[int64]int{}
	for i, n := range t.Nodes {
		if n.Managed {
			at[n.DeviceID] = i
		}
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT i.device_id, i.name, COALESCE(i.speed, ''), i.running, i.disabled, COALESCE(i.comment, '')
		FROM interfaces i JOIN devices d ON d.id = i.device_id WHERE (lower(i.type) = 'ether' OR lower(i.type) LIKE 'sfp%') AND `+where, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var p TopoFace
		var speed string
		if err := rows.Scan(&id, &p.Name, &speed, &p.Up, &p.Disabled, &p.Comment); err != nil {
			return err
		}
		i, ok := at[id]
		if !ok {
			continue
		}
		if p.Up = p.Up && !p.Disabled; p.Up {
			p.Mbps = int(RateMbps(speed))
		}
		t.Nodes[i].Ports = append(t.Nodes[i].Ports, p)
	}
	for _, i := range at {
		slices.SortFunc(t.Nodes[i].Ports, func(a, b TopoFace) int {
			switch {
			case natural(a.Name, b.Name):
				return -1
			case natural(b.Name, a.Name):
				return 1
			}
			return 0
		})
	}
	return rows.Err()
}

// providers: the uplinks of the devices of this view that lead to no device
// here. A switch may have one too (its way up to the router is marked "WAN"
// by the default configuration): that one ends at a device and is no provider.
func providers(devs map[int64]*topoDev, nodes map[string]*TopoNode, links map[[2]string]*TopoLink) []TopoProvider {
	taken := map[[2]string]bool{} // node, port with a device at the other end
	for _, l := range links {
		_, okA := devOf(l.A)
		_, okB := devOf(l.B)
		for _, p := range l.Ports {
			if okA && !strings.HasPrefix(l.B, "n:") {
				taken[[2]string{l.A, p.A}] = true
			}
			if okB && !strings.HasPrefix(l.A, "n:") {
				taken[[2]string{l.B, p.B}] = true
			}
		}
	}
	out := []TopoProvider{}
	for _, d := range devs {
		n := nodes[d.node.Key]
		if n == nil || n.Outside {
			continue
		}
		for port, i := range d.ports {
			if !i.uplink || i.disabled || taken[[2]string{n.Key, port}] {
				continue
			}
			if n.Role != "router" && !i.running { // a free port of a switch, called WAN by the default configuration
				continue
			}
			p := TopoProvider{Key: fmt.Sprintf("i:%d:%s", n.DeviceID, port), Device: n.Key, Port: port, Name: ProviderName(i.comment, port), Comment: i.comment, State: "up", Speed: i.speed, RxBps: i.rx, TxBps: i.tx}
			switch {
			case n.Status != "online":
				p.State, p.RxBps, p.TxBps = "unknown", nil, nil
			case !i.running:
				p.State, p.Speed, p.RxBps, p.TxBps = "down", "", nil, nil
			case i.probe == "silent":
				p.State = "silent"
			}
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Device != out[j].Device {
			return out[i].Device < out[j].Device
		}
		return natural(out[i].Port, out[j].Port)
	})
	return out
}

func pairOf(a, b string) [2]string {
	if a > b {
		a, b = b, a
	}
	return [2]string{a, b}
}

// portThere: the port of a device as its neighbour names it: "ether5", or
// "bridge/ether5" of a port in a bridge; "" when the device has no such port.
func portThere(t *topoDev, name string) string {
	if _, ok := t.ports[name]; ok {
		return name
	}
	if _, rest, ok := strings.Cut(name, "/"); ok {
		if _, ok := t.ports[rest]; ok {
			return rest
		}
	}
	return ""
}

// pairPorts: the cables between two nodes from what each end hears of the
// other: first by the port the other end names, then what is left in order.
func pairPorts(a, b []heard) []TopoPort {
	type end struct {
		port, remote string
		standby, off bool
	}
	uniq := func(list []heard) []end {
		out := []end{}
		for _, h := range list {
			i := slices.IndexFunc(out, func(e end) bool { return e.port == h.port })
			if i < 0 {
				out = append(out, end{h.port, h.remote, h.standby, false})
			} else if out[i].remote == "" {
				out[i].remote = h.remote
			}
		}
		sort.Slice(out, func(i, j int) bool {
			if out[i].standby != out[j].standby {
				return !out[i].standby
			}
			return out[i].port < out[j].port
		})
		return out
	}
	x, y := uniq(a), uniq(b)
	out := []TopoPort{}
	for i := range x {
		for j := range y {
			if !y[j].off && !x[i].off && (x[i].remote == y[j].port && x[i].remote != "" || y[j].remote == x[i].port && y[j].remote != "") {
				out = append(out, TopoPort{A: x[i].port, B: y[j].port})
				x[i].off, y[j].off = true, true
			}
		}
	}
	j := 0
	for _, e := range x {
		if e.off {
			continue
		}
		p := TopoPort{A: e.port, B: e.remote}
		if p.B == "" {
			for j < len(y) && (y[j].off || y[j].remote != "") {
				j++
			}
			if j < len(y) {
				p.B, y[j].off = y[j].port, true
			}
		}
		out = append(out, p)
	}
	for _, e := range y {
		if !e.off {
			out = append(out, TopoPort{A: e.remote, B: e.port})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].A != out[j].A {
			return out[i].A < out[j].A
		}
		return out[i].B < out[j].B
	})
	return out
}

// hidden puts a switch where three or more devices are on one wire: every
// one of them sees all the others on the same port, and none is between.
func hidden(nodes map[string]*TopoNode, links map[[2]string]*TopoLink) {
	type end struct{ node, port string }
	root := map[end]end{}
	var find func(end) end
	find = func(e end) end {
		if r, ok := root[e]; ok && r != e {
			return find(r)
		}
		return e
	}
	each := func(f func(l *TopoLink, a, b end)) {
		for _, l := range links {
			for _, p := range l.Ports {
				_, okA := devOf(l.A)
				_, okB := devOf(l.B)
				if okA && okB && p.A != "" && p.B != "" && !l.Wireless {
					f(l, end{l.A, p.A}, end{l.B, p.B})
				}
			}
		}
	}
	each(func(_ *TopoLink, a, b end) {
		if x, y := find(a), find(b); x != y {
			root[x], root[y] = y, y
		}
	})
	wires := map[end]map[end]bool{}
	each(func(_ *TopoLink, a, b end) {
		r := find(a)
		if wires[r] == nil {
			wires[r] = map[end]bool{}
		}
		wires[r][a], wires[r][b] = true, true
	})
	for _, wire := range wires {
		devices := map[string]bool{}
		var ends []end
		for e := range wire {
			devices[e.node] = true
			ends = append(ends, e)
		}
		if len(devices) < 3 {
			continue
		}
		sort.Slice(ends, func(i, j int) bool {
			if ends[i].node != ends[j].node {
				return ends[i].node < ends[j].node
			}
			return ends[i].port < ends[j].port
		})
		key := "s:" + strings.TrimPrefix(ends[0].node, "d:") + ":" + ends[0].port
		nodes[key] = &TopoNode{Key: key, Role: "switch", SiteID: nodes[ends[0].node].SiteID}
		for pair, l := range links {
			l.Ports = slices.DeleteFunc(l.Ports, func(p TopoPort) bool { return wire[end{l.A, p.A}] && wire[end{l.B, p.B}] })
			if len(l.Ports) == 0 {
				delete(links, pair)
			}
		}
		for _, e := range ends { // "d:" sorts before "s:"
			pair := [2]string{e.node, key}
			if links[pair] == nil {
				links[pair] = &TopoLink{A: e.node, B: key}
			}
			links[pair].Ports = append(links[pair].Ports, TopoPort{A: e.port})
		}
	}
}

// SaveTopologyLayout replaces the layout of a view (nil: back to the
// automatic one).
func (s *Store) SaveTopologyLayout(ctx context.Context, view string, layout map[string]TopoPos) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "DELETE FROM topology_layout WHERE view = ?", view); err != nil {
		return err
	}
	for node, p := range layout {
		if _, err := tx.ExecContext(ctx, "INSERT INTO topology_layout (view, node, x, y) VALUES (?,?,?,?)", view, node, p.X, p.Y); err != nil {
			return err
		}
	}
	return tx.Commit()
}
