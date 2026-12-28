package backup

import "testing"

// Queue 67: a rule names the menu and whole words of a command, in any order.
func TestPattern(t *testing.T) {
	const export = "/interface bridge\nadd name=bridge\n/ip firewall filter\nadd action=accept chain=input src-address-list=admins\n" +
		"add action=drop chain=input comment=\"drop \\\"the\\\" rest\" in-interface-list=WAN\nadd action=drop chain=forward disabled=yes\n" +
		"/ip dns\nset allow-remote-requests=yes servers=192.0.2.1,192.0.2.53\n/ip service\nset telnet disabled=yes\nset www address=10.0.0.10/32\n" +
		"/system identity\nset name=\"\\D0\\9C\\D0\\B0\\D1\\8F\\D0\\BA\"\n/user\nadd group=full name=old\n"
	for text, want := range map[string]int{
		"/ip firewall filter add chain=input action=drop":     1, // the order does not matter
		"/ip/firewall/filter add chain=input action=drop":     1,
		"/ip firewall filter add chain=INPUT":                 2,
		"/ip firewall filter add chain=forward action=drop":   0, // switched off
		"/ip firewall filter add chain=forward disabled=yes":  1,
		`/ip firewall filter add comment="drop \"the\" rest"`: 1,
		`/ip firewall filter add comment="drop*"`:             1,
		"/ip firewall":                          0, // another menu
		"/ip service set telnet disabled=yes":   1,
		"/ip service set telnet":                0,
		"/ip service set www address=10.0.0.1*": 1,
		"/ip service set www address=10.0.0.1":  0, // a whole word
		"/ip dns set servers=*192.0.2.53*":      1,
		"/ip dns":                               1,
		"/system identity set name=Маяк":        1,
		"/user add name=*":                      1,
		"/user add name=o*x*d":                  0,
		"/ip proxy":                             0,
	} {
		p, err := ParsePattern(text)
		if err != nil {
			t.Errorf("%s: %v", text, err)
			continue
		}
		n := 0
		for _, st := range Statements(export) {
			if p.Match(st) {
				n++
			}
		}
		if n != want {
			t.Errorf("%s: %d commands, want %d", text, n, want)
		}
	}
	for _, bad := range []string{"", "/", "ip dns", `/ip dns set servers="1`, "//ip"} {
		if _, err := ParsePattern(bad); err == nil {
			t.Errorf("%q is taken", bad)
		}
	}
	if !like("aba", "a*a") || like("a", "a*a") {
		t.Error("the ends of a word must not overlap")
	}
}
