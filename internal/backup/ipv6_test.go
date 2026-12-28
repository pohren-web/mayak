package backup

import (
	"fmt"
	"testing"

	"mayak/internal/poller"
)

// Queue 167: the services strangers reach over IPv6, by the IPv6 firewall and
// not by the one of IPv4.
func TestOver6(t *testing.T) {
	const base = "/interface list\nadd name=WAN\nadd name=LAN\n/interface list member\nadd interface=ether1 list=WAN\n/ip firewall filter\nadd action=drop chain=input\n" +
		"/ip service\nset telnet disabled=yes\nset ftp disabled=yes\nset www disabled=yes\nset api disabled=yes\nset api-ssl disabled=yes\nset winbox address=192.0.2.0/24\n"
	const wall = "/ipv6 firewall filter\nadd action=accept chain=input connection-state=established,related,untracked\nadd action=drop chain=input connection-state=invalid\n" +
		"add action=accept chain=input protocol=icmpv6\nadd action=accept chain=input dst-port=33434-33534 protocol=udp\n" +
		"add action=accept chain=input dst-port=546 protocol=udp src-address=fe80::/10\nadd action=accept chain=input dst-port=500,4500 protocol=udp\n" +
		"add action=accept chain=input ipsec-policy=in,ipsec\nadd action=drop chain=input in-interface-list=!LAN\n"
	for name, c := range map[string]struct {
		text    string
		uplinks []string
		want    string
	}{
		"no IPv6 rule at all":   {base, []string{"ether1"}, "open ssh/22"},
		"another port, and DNS": {base + "set ssh port=2222\n/ip dns\nset allow-remote-requests=yes\n", []string{"ether1"}, "open ssh/2222 dns/53"},
		"a drop":                {base + "/ipv6 firewall filter\nadd action=drop chain=input in-interface-list=WAN\n", []string{"ether1"}, ""},
		"a drop for ::/0":       {base + "/ipv6 firewall filter\nadd action=drop chain=input src-address=::/0\n", []string{"ether1"}, ""},
		"a drop in raw":         {base + "/ipv6 firewall raw\nadd action=drop chain=prerouting in-interface=ether1\n", []string{"ether1"}, ""},
		"the default firewall":  {base + wall, []string{"ether1"}, ""},
		"a rule not understood": {base + "/ipv6 firewall filter\nadd action=accept chain=input hop-limit=equal:1\nadd action=drop chain=input\n", []string{"ether1"}, "unclear ssh/22"},
		"out of a tunnel only":  {base + "/ipv6 firewall filter\nadd action=drop chain=input ipsec-policy=in,none\n", []string{"ether1"}, ""},
		"IPv6 is off":           {base + "/ipv6 settings\nset disable-ipv6=yes\n", []string{"ether1"}, ""},
		"no uplink known":       {base, nil, "unknown ssh/22"},
		"ssh for one network":   {base + "set ssh address=192.0.2.0/24\n", []string{"ether1"}, ""},
	} {
		got := ""
		if o := over6(Statements(c.text), c.uplinks, poller.KindsTable(nil), false); o != nil {
			got = o.Verdict
			for _, s := range o.Services {
				got += fmt.Sprintf(" %s/%d", s.Name, s.Port)
			}
		}
		if got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

// The reverse proxy is on by itself and not in the export: the poll says so
// (queue 181).
func TestOver6WithTheReverseProxy(t *testing.T) {
	const quiet = "/ip service\nset telnet disabled=yes\nset ftp disabled=yes\nset www disabled=yes\nset api disabled=yes\nset api-ssl disabled=yes\nset winbox disabled=yes\nset ssh disabled=yes\n"
	for text, want := range map[string]string{
		quiet: "reverse-proxy/443", quiet + "set reverse-proxy available-from=192.0.2.0/24\n": "", quiet + "set reverse-proxy port=8443\n": "reverse-proxy/8443",
	} {
		if o := over6(Statements(text), []string{"ether1"}, poller.KindsTable(nil), false); o != nil {
			t.Errorf("not seen on: %+v", o)
		}
		got := ""
		if o := over6(Statements(text), []string{"ether1"}, poller.KindsTable(nil), true); o != nil {
			got = fmt.Sprintf("%s/%d", o.Services[0].Name, o.Services[0].Port)
		}
		if got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
}

func TestPublic6(t *testing.T) {
	for a, want := range map[string]bool{"2001:db8::1/64": true, "2a02:1::5/128": true, "fe80::1/64": false, "fd00::1/64": false, "::1/128": false, "192.0.2.1/24": false, "x": false, "::ffff:192.0.2.1/128": false} {
		if public6([]string{a}) != want {
			t.Errorf("%s: %v", a, !want)
		}
	}
}
