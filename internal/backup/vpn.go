package backup

// Routers that let people in over an old VPN (queue 161, SPEC M16.8). PPTP
// encrypts with what has been broken for years, and L2TP by itself encrypts
// nothing. Judged like the DNS of a router (dns.go): from the newest complete
// backup, no router is asked. What the firewall stops is only counted.
//
// The watch for login attacks does not see such logins: RouterOS writes a
// refused PPP login in another way than one to the router itself.

import (
	"mayak/internal/poller"
)

// OldVPN: a VPN server of a router that is better replaced.
type OldVPN struct {
	poller.Exposure        // Service: vpn-pptp or vpn-l2tp
	Problem         string `json:"problem"` // pptp; no-ipsec: L2TP without encryption; ipsec-optional: L2TP that also takes those who come without
	Users           int    `json:"users"`   // enabled /ppp secret entries that may use it
	Radius          bool   `json:"radius"`  // a RADIUS server lets people in too: who they are is not known here (queue 186)
	CheckedAt       int64  `json:"checkedAt"`
}

// oldVPN: the servers switched on in this configuration (off is the default
// of RouterOS, and an export leaves defaults out).
func oldVPN(commands []Statement, uplinks []string, tables []poller.ConfigTable) []OldVPN {
	users := func(service string) (n int) {
		for _, r := range records(commands, "/ppp secret") {
			if s := r["service"]; r["disabled"] != "yes" && (s == "" || s == "any" || s == service) {
				n++
			}
		}
		return n
	}
	var out []OldVPN
	if settings(commands, "/interface pptp-server server")["enabled"] == "yes" {
		out = append(out, OldVPN{Problem: "pptp", Users: users("pptp"), Exposure: poller.PortExposure("vpn-pptp", 1723, "tcp", uplinks, tables)})
	}
	if l := settings(commands, "/interface l2tp-server server"); l["enabled"] == "yes" && l["use-ipsec"] != "required" {
		problem := "no-ipsec"
		if l["use-ipsec"] == "yes" {
			problem = "ipsec-optional"
		}
		out = append(out, OldVPN{Problem: problem, Users: users("l2tp"), Exposure: poller.PortExposure("vpn-l2tp", 1701, "udp", uplinks, tables)})
	}
	for i := range out {
		out[i].Radius = settings(commands, "/ppp aaa")["use-radius"] == "yes"
	}
	return out
}
