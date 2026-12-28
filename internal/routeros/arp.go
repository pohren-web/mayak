package routeros

// The address of a neighbour that reported none (SPEC M12, M16.9): MNDP,
// CDP and LLDP may carry no address (a switch, a phone, a neighbour with no
// address on that link), while the router's ARP table may know the MAC.
// Asked one MAC at a time, only for such neighbours: a core router's ARP
// table can hold thousands of entries. Read-only.

import (
	"net/netip"
	"regexp"
	"strings"
)

var macForm = regexp.MustCompile(`^[0-9A-F]{2}(:[0-9A-F]{2}){5}$`)

// CleanMAC: "aa-bb-cc-dd-ee-ff" -> "AA:BB:CC:DD:EE:FF"; false for anything
// else, the all-zero MAC included. Only a MAC that passes goes into a
// command or a URL.
func CleanMAC(s string) (string, bool) {
	m := strings.ReplaceAll(strings.ToUpper(strings.TrimSpace(s)), "-", ":")
	return m, macForm.MatchString(m) && m != "00:00:00:00:00:00"
}

// ARPWanted: the MACs of the neighbours that reported no address, each once,
// at most max.
func ARPWanted(list []Neighbor, max int) []string {
	var out []string
	seen := map[string]bool{}
	for _, n := range list {
		if strings.TrimSpace(n.Address) != "" {
			continue
		}
		m, ok := CleanMAC(n.MAC)
		if !ok || seen[m] {
			continue
		}
		seen[m] = true
		if out = append(out, m); len(out) == max {
			break
		}
	}
	return out
}

// ARPCommand: the console command that lists the ARP entries of one MAC
// (mac must come from CleanMAC).
func ARPCommand(mac string) string {
	return ":put [/ip arp print as-value where mac-address=" + mac + "]"
}

// ARPPath: the same over REST (mac must come from CleanMAC).
func ARPPath(mac string) string { return "/ip/arp?mac-address=" + mac }

// ARPAddress: the one IPv4 address the ARP entries give for mac; "" when
// none, or when they give several (which one the neighbour answers on is
// then not known). Failed, incomplete and invalid entries do not count.
func ARPAddress(recs []Record, mac string) string {
	found := ""
	for _, r := range recs {
		if m, ok := CleanMAC(r["mac-address"]); !ok || m != mac {
			continue
		}
		if r["invalid"] == "true" || r["status"] == "failed" || r["status"] == "incomplete" {
			continue
		}
		a, err := netip.ParseAddr(strings.TrimSpace(r["address"]))
		if err != nil || !a.Is4() {
			continue
		}
		switch s := a.String(); {
		case found == "":
			found = s
		case found != s:
			return ""
		}
	}
	return found
}

// FillFromARP gives each neighbour without an address the one its MAC has
// in the ARP entries read for it (byMAC: CleanMAC form -> entries).
func FillFromARP(list []Neighbor, byMAC map[string][]Record) {
	for i := range list {
		if strings.TrimSpace(list[i].Address) != "" {
			continue
		}
		if m, ok := CleanMAC(list[i].MAC); ok {
			if a := ARPAddress(byMAC[m], m); a != "" {
				list[i].Address = a
				list[i].FromARP = true
			}
		}
	}
}
