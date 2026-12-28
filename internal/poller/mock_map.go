package poller

// The simulator's cabling (SPEC M12): the devices tagged "demo" or "sim-map"
// are one network a site, as mockUpstream says who hangs off whom, with
// computers, phones and printers in their ports. Each device is asked on its
// own, so all of it is worked out anew from the list of the devices.
//
//	sim-map         part of the simulated network
//	switch, ap      what it is there (else a router)
//	sim-spare       a second cable to its upstream, held back by STP
//	sim-dumb-<n>    hangs off an unmanaged switch in that port of its upstream
//	sim-unplugged   the cable to its upstream is pulled out
//	sim-slow-cable  ... works at 100M only

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"mayak/internal/fleet"
	"mayak/internal/routeros"
)

func mockRole(t fleet.Target) string {
	if !hasTag(t, "demo") && !hasTag(t, "sim-map") {
		return ""
	}
	for _, r := range []string{"switch", "ap"} {
		if hasTag(t, r) {
			return r
		}
	}
	return "router"
}

func mockWired(t fleet.Target) (mockBoard, bool) {
	switch mockRole(t) {
	case "switch":
		return mockBoards[2], true
	case "ap":
		return mockBoards[4], true
	case "router":
		return mockBoards[1], true
	}
	return mockBoard{}, false
}

func mockMAC(name string) string {
	h := fnv1a32(name)
	return fmt.Sprintf("48:5E:%02X:%02X:%02X:%02X", h>>24, h>>16&255, h>>8&255, h&255)
}

// mockThing: something plugged in, or on the radio (port "").
type mockThing struct {
	port, mac, name, class, comment string
	static                          bool  // no lease: the ARP table alone has its address
	brief                           bool  // switched off soon after it was first read
	device                          int64 // whose port it is in
}

type mockNode struct {
	t        fleet.Target
	up       *mockNode
	children []*mockNode
	at       map[*mockNode]string // the port of each child
	spare    map[*mockNode]string // ... and of its second cable
	things   []mockThing
}

// network: the simulated network t is part of, nil when it is in none.
func (m Mock) network(t fleet.Target) *mockNode {
	if m.Fleet == nil || mockRole(t) == "" {
		return nil
	}
	site := func(t fleet.Target) int64 {
		if t.SiteID == nil {
			return 0
		}
		return *t.SiteID
	}
	by := map[string]*mockNode{}
	var all []*mockNode
	for _, x := range m.Fleet() {
		if mockRole(x) != "" && site(x) == site(t) {
			n := &mockNode{t: x, at: map[*mockNode]string{}, spare: map[*mockNode]string{}}
			by[x.Name] = n
			all = append(all, n)
		}
	}
	for _, n := range all {
		if up := by[mockUpstream(n.t)]; up != nil && up != n {
			n.up = up
			up.children = append(up.children, n)
		}
	}
	for _, n := range all {
		next := 3
		if hasTag(n.t, "sim-spare") {
			next = 4 // its own second cable is in ether3
		}
		port := func() string { next++; return fmt.Sprintf("ether%d", next-1) }
		for _, c := range n.children {
			dumb := ""
			for _, tag := range c.t.Tags {
				if v, ok := strings.CutPrefix(tag, "sim-dumb-"); ok {
					dumb = "ether" + v
				}
			}
			if dumb != "" {
				n.at[c] = dumb
				continue
			}
			n.at[c] = port()
			if hasTag(c.t, "sim-spare") {
				n.spare[c] = port()
			}
		}
		n.plug(port)
	}
	return by[t.Name]
}

// plug: what is in the ports of a device.
func (n *mockNode) plug(port func() string) {
	id := n.t.ID
	add := func(p, prefix string, i int, name, class, comment string) *mockThing {
		mac := fmt.Sprintf("%s:%02X:%02X:%02X", prefix, id>>8&255, id&255, i)
		n.things = append(n.things, mockThing{port: p, mac: mac, name: name, class: class, comment: comment, device: id})
		return &n.things[len(n.things)-1]
	}
	who := strings.ToLower(n.t.Name)
	switch mockRole(n.t) {
	case "router":
		add(port(), "00:1B:21", 1, "srv-files", "", "SRV: srv-files").static = true
	case "ap":
		for i := range 3 {
			n.things = append(n.things, mockThing{mac: mockStation(id, i)})
		}
	case "switch":
		add(port(), "00:1B:21", 1, who+"-pc1", "MSFT 5.0", "PC: "+who+"-pc1")
		p := port()
		add(p, "00:15:65", 2, "SIP-T31G", "yealink", "TEL: reception + "+who+"-pc2")
		add(p, "00:1B:21", 3, who+"-pc2", "MSFT 5.0", "")
		add(port(), "00:1B:21", 4, "NPI4A5B6C", "", "PRN: laser 192.0.2.250").static = true
		p = port()
		for i := range 4 {
			add(p, "00:1B:21", 10+i, fmt.Sprintf("%s-desk%d", who, i+1), "MSFT 5.0", "")
		}
		p = port()
		add(p, "00:1B:21", 20, "pve1", "", "SRV: pve1")
		for i := range 3 {
			add(p, "BC:24:11", 21+i, fmt.Sprintf("vm-%d", i+1), "", "")
		}
		add(port(), "00:1B:21", 30, "ipcam-gate", "", "CAM: gate")
		add(port(), "00:1B:21", 31, who+"-old-pc", "MSFT 5.0", "PC: "+who+"-old-pc").brief = true
	}
}

// mockStation: the MAC address of a client of the simulated Wi-Fi.
func mockStation(id int64, i int) string {
	return fmt.Sprintf("02:00:5E:%02X:%02X:%02X", id%256, (id/256)%256, i)
}

func (n *mockNode) root() *mockNode {
	for i := 0; n.up != nil && i < 100; i++ {
		n = n.up
	}
	return n
}

// macs of the device, of what is in it and of all that hangs off it.
func (n *mockNode) macs() []string {
	out := []string{mockMAC(n.t.Name)}
	for _, x := range n.things {
		if !x.gone() {
			out = append(out, x.mac)
		}
	}
	for _, c := range n.children {
		out = append(out, c.macs()...)
	}
	return out
}

// mockMapRead: when the tables of a device were first read. Something switched
// off can be remembered only when it was seen: counted from the start of the
// program, a slow computer missed it.
var mockMapRead sync.Map // device id -> time.Time

func (x mockThing) gone() bool {
	at, ok := mockMapRead.Load(x.device)
	return x.brief && ok && time.Since(at.(time.Time)) > 8*time.Second
}

func (n *mockNode) upPort() string { return "ether2" }

// cabling: what a poll sees of the network: ports that run, their comments,
// the neighbours with the protocol each was heard with.
func (m Mock) cabling(t fleet.Target, snap *fleet.Snapshot) {
	n := m.network(t)
	if n == nil {
		return
	}
	comments := map[string]string{}
	used := map[string]bool{}
	for _, x := range n.things {
		if x.comment != "" || comments[x.port] == "" {
			comments[x.port] = x.comment
		}
		used[x.port] = used[x.port] || !x.gone()
	}
	hear := func(port string, o *mockNode, by, there string) {
		snap.Neighbors = append(snap.Neighbors, fleet.NeighborSnap{Interface: port, MAC: mockMAC(o.t.Name), Address: o.t.Host, Identity: o.t.Name, Platform: "MikroTik",
			FoundBy: by, Port: "bridge-local/" + there, Caps: "bridge,router"})
	}
	snap.Neighbors = slices.DeleteFunc(snap.Neighbors, func(x fleet.NeighborSnap) bool { return n.up != nil && x.Identity == n.up.t.Name })
	flood := func(port string, from, not *mockNode) { // MNDP passes every switch
		var walk func(o *mockNode)
		walk = func(o *mockNode) {
			if o == not {
				return
			}
			if o != from {
				hear(port, o, "mndp", o.upPort())
			}
			for _, c := range o.children {
				walk(c)
			}
		}
		walk(from)
	}
	slow := map[string]bool{}
	for _, c := range n.children {
		p := n.at[c]
		if hasTag(c.t, "sim-unplugged") {
			comments[p] = "SW: " + c.t.Name
			continue
		}
		slow[p] = hasTag(c.t, "sim-slow-cable")
		comments[p], used[p] = "SW: "+c.t.Name, true
		if mockRole(c.t) == "ap" {
			comments[p] = "AP: " + c.t.Name
		}
		if slices.ContainsFunc(c.t.Tags, func(s string) bool { return strings.HasPrefix(s, "sim-dumb-") }) {
			hear(p, c, "mndp", c.upPort()) // an unmanaged switch keeps LLDP to itself
			comments[p] = ""
		} else {
			hear(p, c, "cdp,lldp,mndp", c.upPort())
		}
		flood(p, c, nil)
		if s := n.spare[c]; s != "" {
			hear(s, c, "lldp", "ether3")
			comments[s], used[s] = "SW: "+c.t.Name+" (spare)", true
		}
	}
	slow["ether2"] = hasTag(t, "sim-slow-cable")
	if n.up != nil && hasTag(t, "sim-unplugged") {
		comments["ether2"] = "UP: " + n.up.t.Name
	} else if n.up != nil {
		by, there := "cdp,lldp,mndp", n.up.at[n]
		if slices.ContainsFunc(t.Tags, func(s string) bool { return strings.HasPrefix(s, "sim-dumb-") }) {
			by = "mndp"
		}
		hear("ether2", n.up, by, there)
		comments["ether2"], used["ether2"] = "UP: "+n.up.t.Name, true
		if s := n.up.spare[n]; s != "" {
			hear("ether3", n.up, "lldp", s)
			comments["ether3"], used["ether3"] = "UP: "+n.up.t.Name+" (spare)", true
		}
		for _, o := range n.root().list() { // the rest of the network, through the upstream
			if o != n.up && !slices.Contains(n.list(), o) {
				hear("ether2", o, "mndp", o.upPort())
			}
		}
	}
	for i := range snap.Interfaces {
		f := &snap.Interfaces[i]
		switch {
		case f.Name == "bridge-local":
			f.MAC = mockMAC(t.Name)
		case strings.HasPrefix(f.Name, "ether") && (f.Name != "ether1" || n.up != nil):
			f.Comment, f.Running, f.Neighbor, f.Addresses = comments[f.Name], used[f.Name], "", nil
			if !f.Running {
				zero := 0.0
				f.Speed, f.RxBps, f.TxBps = "", &zero, &zero
			} else if f.Speed == "" {
				f.Speed = "1G"
			}
			if f.Running && slow[f.Name] {
				f.Speed = "100M"
			}
		}
	}
	for i := range snap.Interfaces {
		for _, x := range snap.Neighbors {
			if f := &snap.Interfaces[i]; f.Name == x.Interface && f.Neighbor == "" {
				f.Neighbor = x.Identity
			}
		}
	}
	snap.Interfaces = append(snap.Interfaces, m.sitesTunnels(t)...)
}

// sitesTunnels: a GRE tunnel from each router of the simulated network to the
// first one, so the sites are linked; every fifth is down.
func (m Mock) sitesTunnels(t fleet.Target) (out []fleet.IfaceSnap) {
	var routers []fleet.Target
	for _, x := range m.Fleet() {
		if mockRole(x) == "router" {
			routers = append(routers, x)
		}
	}
	slices.SortFunc(routers, func(a, b fleet.Target) int { return cmp.Compare(a.ID, b.ID) })
	add := func(name string, far int64, end int) {
		zero := 0.0
		out = append(out, fleet.IfaceSnap{Name: name, Type: "gre-tunnel", Running: far%5 != 0, RxBps: &zero, TxBps: &zero, Addresses: []string{fmt.Sprintf("10.99.%d.%d/30", far&255, end)}})
	}
	for _, x := range routers[min(1, len(routers)):] {
		switch t.ID {
		case routers[0].ID:
			add("gre-"+x.Name, x.ID, 1)
		case x.ID:
			add("gre-"+routers[0].Name, x.ID, 2)
		}
	}
	return out
}

func (n *mockNode) list() []*mockNode {
	out := []*mockNode{n}
	for _, c := range n.children {
		out = append(out, c.list()...)
	}
	return out
}

// mapTables: the area "map" of a device of the simulated network; of any
// other one empty tables.
func (m Mock) mapTables(t fleet.Target) []ConfigTable {
	n := m.network(t)
	mockMapRead.LoadOrStore(t.ID, time.Now())
	var hosts, ports, leases, arp, eth []rec
	host := func(port, mac string) {
		hosts = append(hosts, rec{"mac-address": mac, "on-interface": port, "bridge": "bridge-local", "vid": "10", "local": "false"})
	}
	if n != nil {
		hosts = append(hosts, rec{"mac-address": mockMAC(t.Name), "on-interface": "bridge-local", "bridge": "bridge-local", "local": "true"})
		role := map[string]string{}
		for _, x := range n.things {
			if x.port != "" && !x.gone() {
				host(x.port, x.mac)
			}
			if x.port != "" {
				role[x.port] = "designated-port"
			}
		}
		for _, c := range n.children {
			role[n.at[c]] = "designated-port"
			for _, mac := range c.macs() {
				host(n.at[c], mac)
			}
			if s := n.spare[c]; s != "" {
				role[s] = "designated-port"
			}
		}
		if n.up != nil {
			role["ether2"] = "root-port"
			if n.up.spare[n] != "" {
				role["ether3"] = "alternate-port"
			}
			own := n.macs()
			for _, mac := range n.root().macs() {
				if !slices.Contains(own, mac) {
					host("ether2", mac)
				}
			}
		} else {
			k := 0
			for _, o := range n.list() {
				for _, x := range o.things {
					k++
					addr := fmt.Sprintf("192.0.2.%d", 20+k)
					if !x.static && x.name != "" {
						leases = append(leases, rec{"mac-address": x.mac, "address": addr, "active-mac-address": x.mac, "active-address": addr, "host-name": x.name, "class-id": x.class,
							"status": "bound", "dynamic": "true", "server": "dhcp-lan"})
					}
					if x.name != "" && !x.gone() {
						arp = append(arp, rec{"mac-address": x.mac, "address": addr, "interface": "bridge-local", "complete": "true", "dynamic": "true"})
					}
				}
			}
		}
		for p, r := range role {
			ports = append(ports, rec{"interface": p, "bridge": "bridge-local", "role": r})
			errors := "0"
			if mockRole(t) == "switch" && p == n.things[0].port { // a bad cable: a few errors a second
				errors = strconv.FormatInt(int64(time.Since(mockCertBase)/time.Second)*5, 10)
			}
			eth = append(eth, rec{"name": p, "rx-fcs-error": errors})
		}
	}
	tb := func(name string, rows []rec) ConfigTable {
		return ConfigTable{Name: name, Rows: nonNilRecs(routeros.WithoutSecrets(rows)), Total: len(rows)}
	}
	return []ConfigTable{tb("Hosts", hosts), tb("Ports", ports), tb("Leases", leases), tb("ARP", arp), tb("Ethernet", eth)}
}
