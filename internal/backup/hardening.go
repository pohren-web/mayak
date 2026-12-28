package backup

// What to improve on a router (queue 166, SPEC M7.16): settings that are
// better another way, each with the command an admin may copy. Judged from the
// newest complete backup, as the DNS of a router is (dns.go): no router is
// asked, and Mayak runs none of the commands. Only what is right on nearly
// every router is listed; the reasons are said by the page.
//
// The defaults are those of RouterOS 7 (an export leaves them out), looked up
// on a CHR 7.24.4 (test/chr/hardening.test.js), where every command was run
// and Mayak still came in.

import (
	"slices"
	"strings"

	"mayak/internal/poller"
	"mayak/internal/routeros"
)

// Advice: one thing to improve.
type Advice struct {
	ID string `json:"id"`
	// Command: what sets it right; YourNetworks in it is to be replaced.
	// Empty: nothing that fits without looking at the router.
	Command string `json:"command"`
	// Names: which services it is about
	Names []string `json:"names,omitempty"`
}

// YourNetworks stands in a command for addresses only the admin knows.
// RouterOS refuses it: a command pasted as it is changes nothing.
const YourNetworks = "<YOUR-NETWORKS>"

// advise: uplinks are the names of the ones known; none: a device inside,
// where neighbours are wanted on every port.
func advise(commands []Statement, uplinks []string, tables []poller.ConfigTable) []Advice {
	out := []Advice{}
	add := func(id, command string, names ...string) {
		out = append(out, Advice{ID: id, Command: command, Names: names})
	}
	get := func(menu, key, byDefault string) string {
		if v := settings(commands, menu)[key]; v != "" {
			return v
		}
		return byDefault
	}
	services := servicesOf(commands)
	for _, n := range []string{"telnet", "ftp", "www", "api"} { // without encryption
		if services[n].on {
			add("service-"+n, "/ip service set "+n+" disabled=yes")
		}
	}
	ports := map[string]int{"ssh": 22, "winbox": 8291, "www-ssl": 443, "api-ssl": 8729}
	var wide []string
	for _, n := range []string{"ssh", "winbox", "www-ssl", "api-ssl"} {
		if s := services[n]; s.on && s.anybody(any4) && poller.PortExposure(n, ports[n], "tcp", uplinks, tables).Verdict != "closed" {
			wide = append(wide, n)
		}
	}
	if len(wide) > 0 {
		add("services-any", "/ip service set "+strings.Join(wide, ",")+" address="+YourNetworks, wide...)
	}
	lan := slices.ContainsFunc(records(commands, "/interface list"), func(r routeros.Record) bool { return r["name"] == "LAN" })
	if lan && len(uplinks) > 0 {
		open := func(v string) bool { return slices.Contains([]string{"all", "static", "!dynamic", "dynamic"}, v) }
		if open(get("/tool mac-server", "allowed-interface-list", "all")) {
			add("mac-server", "/tool mac-server set allowed-interface-list=LAN")
		}
		if open(get("/tool mac-server mac-winbox", "allowed-interface-list", "all")) {
			add("mac-winbox", "/tool mac-server mac-winbox set allowed-interface-list=LAN")
		}
		if open(get("/ip neighbor discovery-settings", "discover-interface-list", "static")) {
			add("neighbors", "/ip neighbor discovery-settings set discover-interface-list=LAN")
		}
	}
	if get("/tool bandwidth-server", "enabled", "yes") == "yes" {
		add("bandwidth-server", "/tool bandwidth-server set enabled=no")
	}
	if get("/ip ssh", "strong-crypto", "no") != "yes" {
		add("ssh-crypto", "/ip ssh set strong-crypto=yes")
	}
	if get("/system ntp client", "enabled", "no") != "yes" {
		command := "/system ntp client set enabled=yes"
		if len(records(commands, "/system ntp client servers")) == 0 && get("/system ntp client", "servers", "") == "" {
			command += "\n/system ntp client servers add address=pool.ntp.org"
		}
		add("ntp", command)
	}
	for _, x := range []struct{ id, menu string }{{"upnp", "/ip upnp"}, {"socks", "/ip socks"}, {"proxy", "/ip proxy"}} {
		if get(x.menu, "enabled", "no") == "yes" {
			add(x.id, x.menu+" set enabled=no")
		}
	}
	if get("/snmp", "enabled", "no") == "yes" && publicCommunity(commands) {
		add("snmp-public", "/snmp community set [find default=yes] addresses="+YourNetworks)
	}
	return out
}

// publicCommunity: the default community answers everybody under its default
// name: an export writes it only when it was changed.
func publicCommunity(commands []Statement) bool {
	for _, st := range commands {
		if st.Section != "/snmp community" {
			continue
		}
		if c, ok := ParseCommand(st.Text); ok && c.Verb == "set" && strings.Contains(c.Target, "default=yes") {
			p := paramsOf(st.Text)
			return p["disabled"] != "yes" && (p["name"] == "" || p["name"] == "public") && (p["addresses"] == "" || p["addresses"] == "::/0" || p["addresses"] == "0.0.0.0/0")
		}
	}
	return true
}
