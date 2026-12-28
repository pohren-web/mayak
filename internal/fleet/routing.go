package fleet

// Routing (SPEC M4.11, M4.9): the route counts of each family per protocol,
// the IPv6 neighbours and the OSPF neighbours, as last read, on the device
// row. Read every few minutes (the slow cycle); BGP sessions are apart
// (BGPSnap, every poll: their changes are events).

// RouteCountSnap is one family's table: all routes, the active ones, and
// how many each protocol put there ("other" = the rest).
type RouteCountSnap struct {
	Total  int            `json:"total"`
	Active int            `json:"active"`
	By     map[string]int `json:"by"`
}

// IPv6NeighborSnap is an entry of /ipv6 neighbor.
type IPv6NeighborSnap struct {
	Address   string `json:"address"`
	Interface string `json:"interface"`
	MAC       string `json:"mac"`
	Status    string `json:"status"`
	Router    bool   `json:"router"`
}

// OSPFNeighborSnap is an entry of /routing ospf neighbor.
type OSPFNeighborSnap struct {
	Instance     string `json:"instance"`
	Area         string `json:"area"`
	Address      string `json:"address"`
	RouterID     string `json:"routerId"`
	State        string `json:"state"`
	Adjacency    string `json:"adjacency"` // how long the adjacency is up
	StateChanges *int   `json:"stateChanges"`
}

// RoutingSnap is all of it; a part not read is null (v4, v6) or [] (lists).
type RoutingSnap struct {
	V4            *RouteCountSnap    `json:"v4"`
	V6            *RouteCountSnap    `json:"v6"`
	IPv6Neighbors []IPv6NeighborSnap `json:"ipv6Neighbors"`
	OSPF          []OSPFNeighborSnap `json:"ospf"`
}
