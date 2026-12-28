package backup

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// brief: a change in one line, for the tests.
func brief(c CommandChange) string {
	s := fmt.Sprintf("%s %s | %s", c.Op, c.Section, c.Text)
	for _, p := range c.Params {
		v := func(x *string) string {
			if x == nil {
				return "-"
			}
			return *x
		}
		s += fmt.Sprintf(" | %s: %s -> %s", p.Name, v(p.A), v(p.B))
	}
	return s
}

func TestChanges(t *testing.T) {
	const head = "# 2026-12-23 03:00:01 by RouterOS 7.24.4\n# software id = X\n#\n"
	const filter = "/ip firewall filter\n"
	r1, r2, r3 := "add action=accept chain=input comment=mgmt src-address-list=mgmt\n", "add action=drop chain=input in-interface-list=WAN\n", "add action=accept chain=forward\n"
	for name, c := range map[string]struct {
		a, b string
		want []string
	}{
		"nothing": {filter + r1, "# 2027-01-01 00:00:00 by RouterOS 7.24.4\n" + filter + r1, nil},
		"a line wrapped elsewhere, the parameters in another order": {
			filter + "add action=accept chain=input comment=\"a long comment of a rule\" \\\n    src-address-list=mgmt\n",
			filter + "add chain=input action=accept comment=\"a long com\\\n    ment of a rule\" src-address-list=mgmt\n", nil},
		"one parameter, and the wrap moves with it": {
			filter + "add action=accept chain=input comment=\"a long comment of a rule\" \\\n    src-address-list=mgmt\n" + r2,
			filter + "add action=drop chain=input comment=\"a long comment of\\\n    \\_a rule\" src-address-list=mgmt\n" + r2,
			[]string{"~ /ip firewall filter | add action=drop chain=input comment=\"a long comment of a rule\" src-address-list=mgmt | action: accept -> drop"}},
		"a parameter comes and goes": {filter + r1, filter + strings.Replace(r1, " comment=mgmt", "", 1)[:len(r1)-14] + " disabled=yes\n",
			[]string{"~ /ip firewall filter | add action=accept chain=input src-address-list=mgmt disabled=yes | comment: mgmt -> - | disabled: - -> yes"}},
		"added and removed": {filter + r1 + r2, filter + r2 + r3,
			[]string{"- /ip firewall filter | " + strings.TrimSpace(r1), "+ /ip firewall filter | " + strings.TrimSpace(r3)}},
		"a rule moved": {filter + r1 + r2 + r3, filter + r2 + r3 + r1, []string{"> /ip firewall filter | " + strings.TrimSpace(r1)}},
		"half in common, in its place": {filter + r3 + r2, filter + "add action=drop chain=forward\n" + r2,
			[]string{"~ /ip firewall filter | add action=drop chain=forward | action: accept -> drop"}},
		"half in common, elsewhere: another entry": {"/ip firewall address-list\nadd address=10.0.0.1 list=a\nadd address=10.0.0.2 list=b\nadd address=10.0.0.3 list=c\n",
			"/ip firewall address-list\nadd address=10.0.0.2 list=b\nadd address=10.0.0.3 list=c\nadd address=10.0.0.9 list=a\n",
			[]string{"- /ip firewall address-list | add address=10.0.0.1 list=a", "+ /ip firewall address-list | add address=10.0.0.9 list=a"}},
		"known by its name": {"/ppp secret\nadd name=anna profile=a service=l2tp\nadd name=boris profile=a service=l2tp\n", "/ppp secret\nadd name=boris profile=b service=any\nadd name=vera profile=a service=l2tp\n",
			[]string{"~ /ppp secret | add name=boris profile=b service=any | profile: a -> b | service: l2tp -> any", "~ /ppp secret | add name=vera profile=a service=l2tp | name: anna -> vera"}},
		"settings of a menu and of one thing": {"/ip dns\nset allow-remote-requests=yes servers=1.1.1.1\n/ip service\nset telnet disabled=yes\nset ssh port=22\n",
			"/ip dns\nset servers=8.8.8.8\n/ip service\nset telnet address=10.0.0.0/8\nset www port=80\n",
			[]string{"~ /ip dns | set servers=8.8.8.8 | allow-remote-requests: yes -> - | servers: 1.1.1.1 -> 8.8.8.8",
				"- /ip service | set ssh port=22",
				"~ /ip service | set telnet address=10.0.0.0/8 | address: - -> 10.0.0.0/8 | disabled: yes -> -", "+ /ip service | set www port=80"}},
		"unset": {"/interface gre\nadd keepalive=10s,10 name=g remote-address=1.1.1.1\n", "/interface gre\nadd !keepalive name=g remote-address=1.1.1.1\n",
			[]string{"~ /interface gre | add !keepalive name=g remote-address=1.1.1.1 | keepalive: 10s,10 -> !keepalive"}},
		"the same words in another menu": {"/ip pool\nadd name=a ranges=1\n", "/ipv6 pool\nadd name=a ranges=1\n",
			[]string{"- /ip pool | add name=a ranges=1", "+ /ipv6 pool | add name=a ranges=1"}},
		"not a command that can be read": {"/x\nadd name=\"a\n", "/x\nadd name=\"b\n", []string{"- /x | add name=\"a", "+ /x | add name=\"b"}},
		"against nothing":                {"", filter + r3, []string{"+ /ip firewall filter | " + strings.TrimSpace(r3)}},
	} {
		var got []string
		for _, x := range Changes(head+c.a, head+c.b) {
			got = append(got, brief(x))
		}
		if strings.Join(got, "\n") != strings.Join(c.want, "\n") {
			t.Errorf("%s:\n%s\nwant\n%s", name, strings.Join(got, "\n"), strings.Join(c.want, "\n"))
		}
	}
	// where they stand
	c := Changes(head+filter+r1+r2, head+filter+"add chain=x\n"+strings.Replace(r1, "accept", "drop", 1)+r2)
	if len(c) != 2 || c[0].Op != "+" || c[0].B != 5 || c[1].Op != "~" || c[1].A != 5 || c[1].B != 6 {
		t.Errorf("lines: %+v", c)
	}
}

// Every command of both sides is told once or is the same: from A and the
// changes the commands of B come out. Large ones are quick.
func TestChangesOfLargeExports(t *testing.T) {
	list := func(from, n int, name string) string {
		var b strings.Builder
		b.WriteString("/ip firewall address-list\n")
		for i := range n {
			fmt.Fprintf(&b, "add address=10.%d.%d.%d list=%s\n", (from+i)>>16, (from+i)>>8&255, (from+i)&255, name)
		}
		return b.String()
	}
	began := time.Now()
	for _, c := range []struct{ a, b string }{
		{list(0, 20000, "block"), list(20000, 20000, "block")},
		{list(0, 20000, "block"), list(0, 20000, "other")},
		{list(0, 20000, "block"), list(1, 20000, "block")},
	} {
		n := map[string]int{}
		for _, x := range Changes(c.a, c.b) {
			n[x.Op]++
		}
		same := 20000 - n["-"] - n["~"] - n[">"]
		if got := same + n["+"] + n["~"] + n[">"]; same < 0 || got != 20000 {
			t.Errorf("commands of B: %d, %v", got, n)
		}
	}
	if d := time.Since(began); d > 20*time.Second {
		t.Errorf("took %s", d)
	}
}
