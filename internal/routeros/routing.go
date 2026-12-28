package routeros

// Routing (SPEC M4.11, M4.9): how many routes each protocol put into the
// IPv4 and IPv6 tables, the IPv6 neighbours, and the OSPF neighbours. Route
// tables are counted on the router (`:len [find where <protocol>]`), never
// read whole over SSH: a full BGP table holds a million routes.

import (
	"net"
	"strconv"
	"strings"
)

// RouteProtocols are counted one by one; the rest is "other".
var RouteProtocols = []string{"connect", "static", "dhcp", "bgp", "ospf", "rip"}

// RouteCounts: one family's table.
type RouteCounts struct {
	Total, Active int
	By            map[string]int // protocol -> routes; "other" = the rest
}

// RouteCountCommand: one SSH command that prints "total,active,<protocols>"
// for menu "/ip route" or "/ipv6 route".
func RouteCountCommand(menu string) string {
	parts := []string{`[:len [` + menu + ` find]]`, `[:len [` + menu + ` find where active]]`}
	for _, p := range RouteProtocols {
		parts = append(parts, `[:len [`+menu+` find where `+p+`]]`)
	}
	return `:put (` + strings.Join(parts, `.",".`) + `)`
}

// RouteCountsFromText reads the answer of RouteCountCommand.
func RouteCountsFromText(out string) (RouteCounts, bool) {
	var nums []int
	for _, l := range strings.Split(strings.ReplaceAll(out, "\r", ""), "\n") {
		if l = strings.TrimSpace(l); l == "" {
			continue
		}
		for _, f := range strings.Split(l, ",") {
			n, err := strconv.Atoi(strings.TrimSpace(f))
			if err != nil || n < 0 {
				return RouteCounts{}, false
			}
			nums = append(nums, n)
		}
		break
	}
	if len(nums) != 2+len(RouteProtocols) {
		return RouteCounts{}, false
	}
	c := RouteCounts{Total: nums[0], Active: nums[1], By: map[string]int{}}
	for i, p := range RouteProtocols {
		c.By[p] = nums[2+i]
	}
	c.other()
	return c, true
}

// RouteCountsFromRecords counts REST records of /ip/route (any fields: the
// protocol flags and "active" are read).
func RouteCountsFromRecords(recs []Record) RouteCounts {
	c := RouteCounts{Total: len(recs), By: map[string]int{}}
	for _, p := range RouteProtocols {
		c.By[p] = 0
	}
	for _, r := range recs {
		if r["active"] == "true" {
			c.Active++
		}
		for _, p := range RouteProtocols {
			if r[p] == "true" {
				c.By[p]++
				break
			}
		}
	}
	c.other()
	return c
}

func (c *RouteCounts) other() {
	sum := 0
	for _, p := range RouteProtocols {
		sum += c.By[p]
	}
	c.By["other"] = max(0, c.Total-sum)
}

// IPv6Neighbor is an entry of /ipv6 neighbor.
type IPv6Neighbor struct {
	Address, Interface, MAC, Status string
	Router                          bool
}

// MaxNeighbors: the most kept of each neighbour list.
const MaxNeighbors = 500

// IPv6NeighborsFromRecords reads `/ipv6 neighbor print`.
func IPv6NeighborsFromRecords(recs []Record) []IPv6Neighbor {
	out := []IPv6Neighbor{}
	for _, r := range recs {
		if len(out) == MaxNeighbors {
			break
		}
		ip := net.ParseIP(strings.TrimSpace(r["address"]))
		if ip == nil || ip.To4() != nil {
			continue
		}
		n := IPv6Neighbor{Address: ip.String(), Interface: clip(r["interface"]), Status: clip(r["status"]), Router: r["router"] == "true"}
		if m, ok := CleanMAC(r["mac-address"]); ok {
			n.MAC = m
		}
		out = append(out, n)
	}
	return out
}

// OSPFNeighbor is an entry of /routing ospf neighbor.
type OSPFNeighbor struct {
	Instance, Area, Address, RouterID, State, Adjacency string
	StateChanges                                        *int
}

// OSPFNeighborsFromRecords reads `/routing ospf neighbor print`.
func OSPFNeighborsFromRecords(recs []Record) []OSPFNeighbor {
	out := []OSPFNeighbor{}
	for _, r := range recs {
		if len(out) == MaxNeighbors {
			break
		}
		n := OSPFNeighbor{Instance: clip(r["instance"]), Area: clip(r["area"]), Address: clip(r["address"]), RouterID: clip(r["router-id"]),
			State: clip(r["state"]), Adjacency: clip(r["adjacency"])}
		if v, err := strconv.Atoi(strings.TrimSpace(r["state-changes"])); err == nil && v >= 0 {
			n.StateChanges = &v
		}
		if n.Address == "" && n.RouterID == "" {
			continue
		}
		out = append(out, n)
	}
	return out
}
