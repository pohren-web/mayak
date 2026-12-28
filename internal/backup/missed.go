package backup

// Uplinks Mayak may have missed (queue 171, SPEC M17.2). An uplink is known by
// a word in its comment, or - when no comment has one - by its interface list.
// A router with "WAN: LTE" in one comment and only the names of the providers
// in the others has one known uplink of three, and the firewall is judged from
// that side alone. Looked for only where one is known already or the address
// is public: a switch that gets its address by DHCP has no uplink. Said, never
// decided: an admin picks the uplinks on the page of the device.

import (
	"net/netip"
	"slices"
	"strings"

	"mayak/internal/fleet"
)

// MissedUplink: an interface that looks like one.
type MissedUplink struct {
	Name    string `json:"name"`
	Comment string `json:"comment"`
	Why     string `json:"why"` // public: a public address on it; dhcp, pppoe, route: the default route goes there
}

// uplinkTypes: what an uplink may be. Not a bridge: a public network inside is
// one, and so is the way of a switch to its own router.
var uplinkTypes = []string{"ether", "vlan", "pppoe-out", "lte", "bond", "wlan", "wifi"}

// ways: the interfaces the default route goes out by, as the export says.
func ways(commands []Statement) map[string]string {
	out := map[string]string{}
	for _, r := range records(commands, "/ip dhcp-client") {
		if r["disabled"] != "yes" && r["add-default-route"] != "no" {
			out[r["interface"]] = "dhcp"
		}
	}
	for _, r := range records(commands, "/interface pppoe-client") {
		if r["disabled"] != "yes" && r["add-default-route"] == "yes" {
			out[r["name"]] = "pppoe"
		}
	}
	for _, r := range records(commands, "/ip route") {
		if dst := r["dst-address"]; r["disabled"] == "yes" || dst != "" && dst != "0.0.0.0/0" {
			continue
		}
		for _, g := range strings.Split(r["gateway"], ",") {
			if _, iface, ok := strings.Cut(g, "%"); ok { // 192.0.2.1%ether1
				g = iface
			}
			if _, err := netip.ParseAddr(g); err != nil && g != "" {
				out[g] = "route"
			}
		}
	}
	return out
}

func public4(addrs []string) bool {
	return slices.ContainsFunc(addrs, func(s string) bool {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return false
		}
		a := p.Addr()
		return a.Is4() && a.IsGlobalUnicast() && !a.IsPrivate() && !cgnat.Contains(a)
	})
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// missed: of the interfaces that are no uplinks, the ones that look like one.
// known: an uplink is known; carriers: ports a PPPoE client runs over - the
// client is the uplink, not its port.
func missed(others []fleet.IfaceSnap, by map[string]string, carriers []string, known bool) []MissedUplink {
	out := []MissedUplink{}
	for _, i := range others {
		if i.Disabled || !slices.Contains(uplinkTypes, i.Type) {
			continue
		}
		why, ok := by[i.Name]
		switch {
		case public4(i.Addresses):
			why = "public"
		case !ok || !known || slices.Contains(carriers, i.Name):
			continue
		}
		out = append(out, MissedUplink{Name: i.Name, Comment: i.Comment, Why: why})
	}
	return out
}
