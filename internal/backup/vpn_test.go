package backup

import (
	"fmt"
	"strings"
	"testing"

	"mayak/internal/fleet"
	"mayak/internal/poller"
)

// Queue 161: which old VPN servers a backup shows, who may use them, and
// whether the firewall lets strangers reach them.
func TestOldVPN(t *testing.T) {
	const head = "/interface list\nadd name=WAN\n/interface list member\nadd interface=ether1 list=WAN\n"
	const shut = "/ip firewall filter\nadd action=drop chain=input in-interface-list=WAN\n"
	const pptp, l2tp = "/interface pptp-server server\nset enabled=yes\n", "/interface l2tp-server server\nset default-profile=vpn enabled=yes"
	const people = "/ppp secret\nadd name=a service=pptp\nadd name=b\nadd name=c service=any\nadd name=d service=l2tp\nadd disabled=yes name=e service=pptp\nadd name=f service=ovpn\n"
	for name, c := range map[string]struct{ text, want string }{
		"neither":               {head + people, ""},
		"switched off":          {head + "/interface pptp-server server\nset authentication=mschap2 enabled=no\n", ""},
		"PPTP":                  {head + pptp + people, "vpn-pptp 1723 pptp 3 open;"},
		"PPTP, closed":          {head + pptp + people + shut, "vpn-pptp 1723 pptp 3 closed;"},
		"only PPTP let in":      {head + pptp + l2tp + "\n" + "/ip firewall filter\nadd action=accept chain=input dst-port=1723 protocol=tcp\nadd action=drop chain=input in-interface-list=WAN\n", "vpn-pptp 1723 pptp 0 open;vpn-l2tp 1701 no-ipsec 0 closed;"},
		"L2TP alone":            {head + l2tp + "\n" + people, "vpn-l2tp 1701 no-ipsec 3 open;"},
		"L2TP, IPsec if asked":  {head + l2tp + " use-ipsec=yes\n", "vpn-l2tp 1701 ipsec-optional 0 open;"},
		"L2TP, IPsec always":    {head + l2tp + " use-ipsec=required\n", ""},
		"wrapped by the export": {head + "/interface pptp-server server\nset authentication=mschap2 \\\n    enabled=yes\n", "vpn-pptp 1723 pptp 0 open;"},
	} {
		commands, got := Statements(c.text), ""
		for _, v := range oldVPN(commands, []string{"ether1"}, inputTables(commands)) {
			got += fmt.Sprintf("%s %d %s %d %s;", v.Service, v.Port, v.Problem, v.Users, v.Verdict)
		}
		if got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

// Queue 186: people a RADIUS server knows are said to exist.
func TestOldVPNWithRadius(t *testing.T) {
	const pptp = "/interface pptp-server server\nset enabled=yes\n"
	for text, want := range map[string]bool{pptp: false, pptp + "/ppp aaa\nset use-radius=yes\n": true, pptp + "/ppp aaa\nset accounting=no\n": false} {
		if v := oldVPN(Statements(text), nil, nil); len(v) != 1 || v[0].Radius != want {
			t.Errorf("%q: %+v", text, v)
		}
	}
}

// Queue 162: a port nothing is plugged into is still open, but it is said;
// one with a link that is open as well is named instead.
func TestOpenFromAnIdlePort(t *testing.T) {
	judge := func(text string, uplinks ...fleet.IfaceSnap) poller.Exposure {
		names, idle := poller.UplinkNames(uplinks)
		return poller.PortExposure("ssh", 22, "tcp", names, inputTables(Statements(text))).WithLinks(idle)
	}
	idle, live := fleet.IfaceSnap{Name: "ether1"}, fleet.IfaceSnap{Name: "ether2", Running: true}
	if e := judge("", idle); e.Verdict != "open" || !e.NoLink {
		t.Errorf("an idle port alone: %+v", e)
	}
	if e := judge("", idle, live); e.Verdict != "open" || e.NoLink || !strings.HasPrefix(e.Why, "from ether2:") {
		t.Errorf("a live one beside it: %+v", e)
	}
	if e := judge("/ip firewall filter\nadd action=drop chain=input in-interface=ether2\n", idle, live); e.Verdict != "open" || !e.NoLink {
		t.Errorf("the live one is closed: %+v", e)
	}
	if e := judge("/ip firewall filter\nadd action=drop chain=input\n", idle, live); e.Verdict != "closed" || e.NoLink {
		t.Errorf("all closed: %+v", e)
	}
}
