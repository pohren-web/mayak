package poller

// Routing (SPEC M4.11, M4.9): in the slow cycle, the route counts of IPv4
// and IPv6 per protocol (counted on the router over SSH; over REST only the
// flags of each route are fetched), the IPv6 neighbours and the OSPF
// neighbours. Reads only. A part that cannot be read (the ipv6 package off)
// stays null or empty; the rest is kept.

import (
	"mayak/internal/fleet"
	"mayak/internal/routeros"
)

func countSnap(c routeros.RouteCounts) *fleet.RouteCountSnap {
	return &fleet.RouteCountSnap{Total: c.Total, Active: c.Active, By: c.By}
}

func routingSnap(v4, v6 *fleet.RouteCountSnap, nb []routeros.IPv6Neighbor, ospf []routeros.OSPFNeighbor) *fleet.RoutingSnap {
	r := &fleet.RoutingSnap{V4: v4, V6: v6, IPv6Neighbors: []fleet.IPv6NeighborSnap{}, OSPF: []fleet.OSPFNeighborSnap{}}
	for _, n := range nb {
		r.IPv6Neighbors = append(r.IPv6Neighbors, fleet.IPv6NeighborSnap{Address: n.Address, Interface: n.Interface, MAC: n.MAC, Status: n.Status, Router: n.Router})
	}
	for _, n := range ospf {
		r.OSPF = append(r.OSPF, fleet.OSPFNeighborSnap{Instance: n.Instance, Area: n.Area, Address: n.Address, RouterID: n.RouterID,
			State: n.State, Adjacency: n.Adjacency, StateChanges: n.StateChanges})
	}
	return r
}

// routingSSH: nil when nothing could be read (the old value stays).
func routingSSH(run func(string) (string, error)) *fleet.RoutingSnap {
	count := func(menu string) *fleet.RouteCountSnap {
		out, err := run(routeros.RouteCountCommand(menu))
		if err != nil {
			return nil
		}
		if c, ok := routeros.RouteCountsFromText(out); ok {
			return countSnap(c)
		}
		return nil
	}
	v4, v6 := count("/ip route"), count("/ipv6 route")
	var nb []routeros.IPv6Neighbor
	if v6 != nil {
		if recs, err := printSSH(run, "/ipv6 neighbor print as-value"); err == nil {
			nb = routeros.IPv6NeighborsFromRecords(recs)
		}
	}
	var ospf []routeros.OSPFNeighbor
	ospfRead := false
	if recs, err := printSSH(run, "/routing ospf neighbor print as-value"); err == nil {
		ospf, ospfRead = routeros.OSPFNeighborsFromRecords(recs), true
	}
	if v4 == nil && v6 == nil && !ospfRead {
		return nil
	}
	return routingSnap(v4, v6, nb, ospf)
}

// the route flags fetched over REST (never the routes themselves)
const routeProplist = "?.proplist=active,connect,static,dhcp,bgp,ospf,rip"

// routingREST: the same over REST.
func routingREST(get func(string, any) error) *fleet.RoutingSnap {
	count := func(path string) *fleet.RouteCountSnap {
		var recs []routeros.Record
		if get(path+routeProplist, &recs) != nil {
			return nil
		}
		return countSnap(routeros.RouteCountsFromRecords(recs))
	}
	v4, v6 := count("/ip/route"), count("/ipv6/route")
	var nb []routeros.IPv6Neighbor
	if v6 != nil {
		var recs []routeros.Record
		if get("/ipv6/neighbor", &recs) == nil {
			nb = routeros.IPv6NeighborsFromRecords(recs)
		}
	}
	var ospf []routeros.OSPFNeighbor
	ospfRead := false
	var recs []routeros.Record
	if get("/routing/ospf/neighbor", &recs) == nil {
		ospf, ospfRead = routeros.OSPFNeighborsFromRecords(recs), true
	}
	if v4 == nil && v6 == nil && !ospfRead {
		return nil
	}
	return routingSnap(v4, v6, nb, ospf)
}
