package backup

import (
	"fmt"
	"strings"
	"testing"
)

const tidy = "/interface list\nadd name=WAN\nadd name=LAN\n/interface list member\nadd interface=ether1 list=WAN\n" +
	"/ip firewall filter\nadd action=drop chain=input in-interface-list=WAN\n" +
	"/ip neighbor discovery-settings\nset discover-interface-list=LAN\n" +
	"/ip service\nset telnet disabled=yes\nset ftp disabled=yes\nset www disabled=yes\nset api disabled=yes\n" +
	"/ip ssh\nset strong-crypto=yes\n/system ntp client\nset enabled=yes\n/system ntp client servers\nadd address=pool.ntp.org\n" +
	"/tool bandwidth-server\nset enabled=no\n/tool mac-server\nset allowed-interface-list=LAN\n/tool mac-server mac-winbox\nset allowed-interface-list=LAN\n"

func advice(text string, uplinks ...string) string {
	commands, got := Statements(text), []string{}
	for _, a := range advise(commands, uplinks, inputTables(commands)) {
		got = append(got, a.ID)
	}
	return strings.Join(got, " ")
}

// Queue 166: what is at its default is not in an export, and is judged all
// the same.
func TestAdvice(t *testing.T) {
	const inside = "service-telnet service-ftp service-www service-api services-any bandwidth-server ssh-crypto ntp"
	for name, c := range map[string]struct {
		text    string
		uplinks []string
		want    string
	}{
		"a tidy router":                 {tidy, []string{"ether1"}, ""},
		"an empty export":               {"", []string{"ether1"}, inside},
		"a switch inside":               {"/interface list\nadd name=LAN\n", nil, inside},
		"the defaults of a home router": {"/interface list\nadd name=LAN\n", []string{"ether1"}, "service-telnet service-ftp service-www service-api services-any mac-server mac-winbox neighbors bandwidth-server ssh-crypto ntp"},
		"telnet back on":                {strings.Replace(tidy, "set telnet disabled=yes\n", "", 1), []string{"ether1"}, "service-telnet"},
		"no firewall":                   {strings.Replace(tidy, "/ip firewall filter\nadd action=drop chain=input in-interface-list=WAN\n", "", 1), []string{"ether1"}, "services-any"},
		"no firewall, a list instead": {strings.Replace(strings.Replace(tidy, "/ip firewall filter\nadd action=drop chain=input in-interface-list=WAN\n", "", 1), "/ip ssh",
			"set ssh address=192.0.2.0/24\nset winbox address=192.0.2.0/24\nset api-ssl disabled=yes\n/ip ssh", 1), []string{"ether1"}, ""},
		"what a break-in leaves":     {tidy + "/ip socks\nset enabled=yes\n/ip proxy\nset enabled=yes\n/ip upnp\nset enabled=yes\n", []string{"ether1"}, "upnp socks proxy"},
		"SNMP as it comes":           {tidy + "/snmp\nset enabled=yes\n", []string{"ether1"}, "snmp-public"},
		"SNMP for one address":       {tidy + "/snmp community\nset [ find default=yes ] addresses=192.0.2.9/32\n/snmp\nset enabled=yes\n", []string{"ether1"}, ""},
		"SNMP under another name":    {tidy + "/snmp community\nset [ find default=yes ] name=Kx81\n/snmp\nset enabled=yes\n", []string{"ether1"}, ""},
		"SNMP, the public one off":   {tidy + "/snmp community\nset [ find default=yes ] disabled=yes\nadd name=Kx81\n/snmp\nset enabled=yes\n", []string{"ether1"}, ""},
		"NTP servers of the old way": {strings.Replace(tidy, "/system ntp client servers\nadd address=pool.ntp.org\n", "", 1), []string{"ether1"}, ""},
	} {
		if got := advice(c.text, c.uplinks...); got != c.want {
			t.Errorf("%s:\n got %s\nwant %s", name, got, c.want)
		}
	}
}

// Mayak never advises what would lock it out by itself: ssh, www-ssl and
// winbox are not switched off, and a list of addresses has to be filled in.
func TestAdviceLocksNobodyOut(t *testing.T) {
	commands := Statements("/interface list\nadd name=LAN\n/snmp\nset enabled=yes\n/ip socks\nset enabled=yes\n")
	for _, a := range advise(commands, []string{"ether1"}, inputTables(commands)) {
		for _, n := range []string{"ssh", "www-ssl", "winbox", "reverse-proxy"} {
			if strings.Contains(a.Command, n+" disabled=yes") {
				t.Errorf("%s: %s", a.ID, a.Command)
			}
		}
		if strings.Contains(a.Command, "address") && !strings.Contains(a.Command, "ntp") && !strings.Contains(a.Command, YourNetworks) {
			t.Errorf("%s names addresses: %s", a.ID, a.Command)
		}
		if a.Command == "" {
			t.Error(fmt.Sprintf("%s has no command", a.ID))
		}
	}
}
