package backup

import (
	"fmt"
	"strings"
	"testing"
)

// Queue 165: what of a change lets more in than before.
func TestNotableChanges(t *testing.T) {
	const wall = "/ip firewall filter\nadd action=accept chain=input connection-state=established,related\nadd action=drop chain=input comment=\"drop the rest\" in-interface-list=WAN\nadd action=drop chain=forward comment=fwd connection-state=invalid\n"
	for name, c := range map[string]struct{ a, b, want string }{
		"nothing":                     {wall, wall, ""},
		"the comment of a drop":       {wall, strings.Replace(wall, "drop the rest", "no strangers", 1), ""},
		"a drop removed":              {wall, strings.Replace(wall, "add action=drop chain=input comment=\"drop the rest\" in-interface-list=WAN\n", "", 1), "drop-removed drop the rest;"},
		"a drop switched off":         {wall, strings.Replace(wall, "comment=\"drop the rest\"", "comment=\"drop the rest\" disabled=yes", 1), "drop-removed drop the rest;"},
		"a drop narrowed":             {wall, strings.Replace(wall, "in-interface-list=WAN", "in-interface=ether9", 1), "drop-changed drop the rest;"},
		"a drop added":                {strings.Replace(wall, "add action=drop chain=forward comment=fwd connection-state=invalid\n", "", 1), wall, ""},
		"an accept for everybody":     {wall, strings.Replace(wall, "add action=drop chain=input", "add action=accept chain=input dst-port=8291 protocol=tcp\nadd action=drop chain=input", 1), "accept-added chain=input action=accept protocol=tcp dst-port=8291;"},
		"an accept for a list":        {wall, strings.Replace(wall, "add action=drop chain=input", "add action=accept chain=input dst-port=8291 protocol=tcp src-address-list=office\nadd action=drop chain=input", 1), ""},
		"ping":                        {wall, strings.Replace(wall, "add action=drop chain=input", "add action=accept chain=input protocol=icmp\nadd action=drop chain=input", 1), ""},
		"IPv6":                        {strings.ReplaceAll(wall, "/ip fire", "/ipv6 fire"), "/ipv6 firewall filter\nadd action=accept chain=input connection-state=established,related\nadd action=drop chain=forward comment=fwd connection-state=invalid\n", "drop-removed drop the rest;"},
		"telnet back on":              {"/ip service\nset telnet disabled=yes\n", "/ip dns\nset servers=192.0.2.1\n", "service-on telnet;"},
		"www-ssl on":                  {"/ip service\nset telnet disabled=yes\n", "/ip service\nset telnet disabled=yes\nset www-ssl certificate=x disabled=no\n", "service-on www-ssl;"},
		"ssh for everybody":           {"/ip service\nset ssh address=192.0.2.0/24\n", "/ip service\nset ssh port=2222\n", "service-wider ssh;"},
		"ssh for one network more":    {"/ip service\nset ssh address=192.0.2.0/24\n", "/ip service\nset ssh address=192.0.2.0/24,198.51.100.7/32\n", "service-wider ssh;"},
		"ssh for fewer":               {"/ip service\nset ssh address=192.0.2.0/24,198.51.100.7/32\n", "/ip service\nset ssh address=192.0.2.8/32\n", ""},
		"a service off, then widened": {"/ip service\nset api address=192.0.2.0/24 disabled=yes\n", "/ip service\nset api disabled=yes\n", ""},
		"VPN, proxies, DNS and SNMP": {"/ip dns\nset servers=192.0.2.1\n",
			"/interface pptp-server server\nset enabled=yes\n/ip dns\nset allow-remote-requests=yes servers=192.0.2.1\n/ip proxy\nset enabled=yes\n/ip socks\nset enabled=yes\n/snmp\nset enabled=yes\n",
			"vpn-on pptp;dns-on dns;proxy-on web-proxy;proxy-on socks;snmp-on snmp;"},
		"a VPN user":             {"/ppp secret\nadd name=anna\n", "/ppp secret\nadd name=anna\nadd name=boris\n", "vpn-user boris;"},
		"a VPN user off":         {"/ppp secret\nadd name=anna\n", "/ppp secret\nadd name=anna\nadd disabled=yes name=boris\n", ""},
		"a VPN user on again":    {"/ppp secret\nadd disabled=yes name=anna\n", "/ppp secret\nadd name=anna\n", "vpn-user anna;"},
		"a VPN user removed":     {"/ppp secret\nadd name=anna\nadd name=boris\n", "/ppp secret\nadd name=anna\n", ""},
		"a port forward":         {"", "/ip firewall nat\nadd action=dst-nat chain=dstnat comment=camera dst-port=8000 protocol=tcp to-addresses=192.0.2.9\n", "port-forward camera;"},
		"masquerade":             {"", "/ip firewall nat\nadd action=masquerade chain=srcnat out-interface=ether1\n", ""},
		"a script":               {"", "/system scheduler\nadd interval=1h name=u6 on-event=\"/tool fetch url=http://192.0.2.1/x\"\n", "scheduler-added u6;"},
		"a script and its timer": {"", "/system scheduler\nadd interval=1h name=probe on-event=probe\n/system script\nadd name=probe source=x\n", "scheduler-added probe;script-added probe;"},
		"Mayak's own timer":      {"", "/system scheduler\nadd interval=1h name=mayak-undo-12 on-event=x\n", ""},
		"the log goes nowhere":   {"/system logging\nadd action=mayak topics=info\n", "", "logging-removed mayak;"},
		"rules in another order": {wall, "/ip firewall filter\nadd action=drop chain=forward comment=fwd connection-state=invalid\nadd action=accept chain=input connection-state=established,related\nadd action=drop chain=input comment=\"drop the rest\" in-interface-list=WAN\n", ""},
	} {
		got := ""
		for _, n := range NotableChanges(c.a, c.b) {
			got += fmt.Sprintf("%s %s;", n.Kind, n.Name)
		}
		if got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

// The line said is where it stands in the newer export.
func TestNotableLine(t *testing.T) {
	b := "# x\n/ip service\nset telnet disabled=yes\nset www-ssl disabled=no\n/ppp secret\nadd name=anna\n"
	for _, n := range NotableChanges("# x\n/ip service\nset telnet disabled=yes\n", b) {
		if l := strings.Split(b, "\n")[n.Line-1]; !strings.Contains(l, n.Name) {
			t.Errorf("%+v: %q", n, l)
		}
	}
}
