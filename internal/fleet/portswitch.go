package fleet

import (
	"context"
	"slices"
	"strings"

	"mayak/internal/netmap"
)

// portSwitches adds to a map the unmanaged switches that are known to be
// there though no two devices of Mayak stand behind one: a port whose comment
// names a switch ("NET: unmanaged sw - desk") or of which people said that it
// leads to one (SetMapPort). A guess is not drawn. Not where something else
// is known to be: a device here heard or remembered on the port, a line drawn
// by hand, a comment that names a device here, a provider.
func (s *Store) portSwitches(ctx context.Context, top *Topology, devs map[int64]*topoDev) error {
	taken := map[devPort]bool{}
	strangers := map[devPort][]string{} // the neighbours that are no devices here
	endpoint := map[string]bool{}
	for _, n := range top.Nodes {
		endpoint[n.Key] = n.Endpoint
	}
	for _, l := range top.Links {
		for _, p := range l.Ports {
			for _, e := range [][3]string{{l.A, p.A, l.B}, {l.B, p.B, l.A}} {
				id, ok := devOf(e[0])
				if k := (devPort{id, e[1]}); !ok || e[1] == "" {
					continue
				} else if strings.HasPrefix(e[2], "n:") {
					strangers[k] = append(strangers[k], e[2])
				} else {
					taken[k] = true
				}
			}
		}
	}
	for _, p := range top.Providers {
		id, _ := devOf(p.Device)
		taken[devPort{id, p.Port}] = true
	}
	lines, err := s.mapLines(ctx, "1")
	if err != nil {
		return err
	}
	for _, l := range lines {
		a, _ := devOf(l.A)
		b, _ := devOf(l.B)
		taken[devPort{a, l.APort}], taken[devPort{b, l.BPort}] = true, true
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT device_id, iface, kind, 0 FROM map_port_kinds
		UNION ALL SELECT device_id, iface, '', COUNT(*) FROM map_hosts WHERE online AND NOT wifi GROUP BY device_id, iface
		UNION ALL SELECT DISTINCT device_id, iface, 'here', 0 FROM map_sees`)
	if err != nil {
		return err
	}
	defer rows.Close()
	said, on := map[devPort]string{}, map[devPort]int{}
	for rows.Next() {
		var k devPort
		var kind string
		var n int
		if err := rows.Scan(&k.d, &k.port, &kind, &n); err != nil {
			return err
		}
		switch kind {
		case "":
			on[k] = n
		case "here":
			taken[k] = true
		default:
			said[k] = kind
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	known := map[string]bool{} // the names and addresses of the devices here
	for _, d := range devs {
		known[strings.ToLower(d.node.Name)], known[normAddr(d.node.Address)] = true, true
	}
	for _, n := range slices.Clone(top.Nodes) {
		if !n.Managed || n.Outside {
			continue
		}
		for port, i := range devs[n.DeviceID].ports {
			k := devPort{n.DeviceID, port}
			if !i.running || i.uplink || i.inside() || wirelessTypes[i.typ] || taken[k] {
				continue
			}
			gear := slices.ContainsFunc(strangers[k], func(key string) bool { return !endpoint[key] })
			if said[k] != "switch" && (said[k] != "" || !namesSwitch(i.comment, known, gear)) {
				continue
			}
			x := TopoNode{Key: mapNameKey(n.DeviceID, port), Role: "switch", SiteID: n.SiteID, Port: port, Said: switchSaid(i.comment)}
			if n.Status == "online" {
				x.Clients = on[k]
			}
			l := TopoLink{A: n.Key, B: x.Key, Cables: 1, Ports: []TopoPort{{A: port}}}
			l.fill(devs, &l.Ports[0])
			top.Nodes, top.Links = append(top.Nodes, x), append(top.Links, l)
			for _, key := range strangers[k] { // it stands behind the switch
				x, back := top.link(n.Key, key), ""
				x.Ports = slices.DeleteFunc(x.Ports, func(p TopoPort) bool {
					if p.A == port {
						back = p.B
					}
					return p.A == port
				})
				x.Cables = len(x.Ports)
				top.Links = append(top.Links, TopoLink{A: key, B: mapNameKey(n.DeviceID, port), Cables: 1, Ports: []TopoPort{{A: back}}})
			}
		}
	}
	top.Links = slices.DeleteFunc(top.Links, func(l TopoLink) bool { return len(l.Ports) == 0 })
	slices.SortFunc(top.Nodes, func(a, b TopoNode) int { return strings.Compare(a.Key, b.Key) })
	slices.SortFunc(top.Links, func(a, b TopoLink) int {
		if a.A != b.A {
			return strings.Compare(a.A, b.A)
		}
		return strings.Compare(a.B, b.B)
	})
	return nil
}

// link between two nodes of a map; a < b, and there is one.
func (t *Topology) link(a, b string) *TopoLink {
	return &t.Links[slices.IndexFunc(t.Links, func(l TopoLink) bool { return l.A == a && l.B == b })]
}

// namesSwitch: the comment of a port says that a switch is on it which the
// map does not have. known: the names and addresses of the devices here;
// gear: a switch that is no device here was heard on the port.
func namesSwitch(comment string, known map[string]bool, gear bool) bool {
	l := netmap.ParseLabel(comment)
	if l.Kind == "net" {
		return saysSwitch.MatchString(comment)
	}
	is := func(s string) bool { return known[strings.ToLower(s)] }
	return l.Kind == "switch" && !gear && !slices.ContainsFunc(l.Addrs, is) && !slices.ContainsFunc(l.Names, func(name string) bool {
		first, _, _ := strings.Cut(name, " ")
		return is(name) || is(first)
	})
}

// switchSaid: what the comment of a port tells of the switch on it: "desk"
// of "NET: unmanaged sw - desk", else all after the class.
func switchSaid(comment string) string {
	if netmap.ParseLabel(comment).Kind == "" {
		return strings.TrimSpace(comment)
	}
	_, rest, _ := strings.Cut(comment, ":")
	if first, more, ok := strings.Cut(rest, " - "); ok && saysSwitch.MatchString(first) {
		rest = more
	}
	return strings.TrimSpace(rest)
}
