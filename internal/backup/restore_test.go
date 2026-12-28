package backup

import (
	"os"
	"slices"
	"strings"
	"testing"

	"mayak/internal/routeros"
)

// testdata/branch.rsc is what RouterOS 7.24.4 exported to an account without the
// right "sensitive" (a CHR, 2026-12-24); testdata/branch-secrets.txt are the
// entries whose line had more in it with show-sensitive, by menu.
func TestMissingIsWhatTheRouterLeftOut(t *testing.T) {
	text, err := os.ReadFile("testdata/branch.rsc")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("testdata/branch-secrets.txt")
	if err != nil {
		t.Fatal(err)
	}
	var want []string
	for _, l := range strings.Split(strings.ReplaceAll(string(raw), "\r", ""), "\n") {
		if l != "" && !strings.HasPrefix(l, "#") {
			want = append(want, l)
		}
	}
	var got []string
	for _, m := range MissingOf(string(text)) {
		if m.What != "certificate" {
			got = append(got, m.Section+": "+m.What)
		}
	}
	for _, w := range want {
		if !slices.Contains(got, w) {
			t.Errorf("not said to be missing: %s", w)
		}
	}
	slices.Sort(got)
	if len(got) != len(want) {
		t.Errorf("%d said, %d really left out: %s", len(got), len(want), strings.Join(got, "\n"))
	}
}

func TestMissingOf(t *testing.T) {
	one := func(menu, cmd string) string {
		var out []string
		for _, m := range MissingOf(menu + "\n" + cmd + "\n") {
			s := m.Name + ":" + m.What
			if !m.Sure {
				s += "?"
			}
			if m.Off {
				s += "!"
			}
			out = append(out, s)
		}
		return strings.Join(out, " ")
	}
	for _, c := range [][3]string{
		{"/ppp secret", "add name=anna profile=vpn", "anna:password!"},
		{"/ppp secret", "add disabled=yes name=anna", "anna:password"},
		{"/ppp secret", "add name=anna password=seen", ""}, // taken by an account that may see it
		{"/ip service", "set www-ssl certificate=www disabled=no", "www:certificate"},
		{"/ip service", "set www-ssl certificate=none", ""},
		{"/interface wifi security", `add authentication-types=wpa2-psk,wpa3-psk name=home`, "home:passphrase"},
		{"/interface wifi", `set [ find default-name=wifi1 ] configuration.ssid=Office security.authentication-types=wpa2-psk`, "find default-name=wifi1:passphrase"},
		{"/interface wireless security-profiles", "add authentication-types=wpa2-psk mode=dynamic-keys name=p1", "p1:pre-shared-key"},
		{"/interface l2tp-server server", "set enabled=yes", ""},
		{"/ip ipsec identity", "add auth-method=digital-signature certificate=vpn peer=hq", "vpn:certificate"},
		{"/snmp community", "add addresses=::/0 name=public2", ""},
		{"/ip address", "add address=192.0.2.1/24 interface=ether1", ""},
	} {
		if got := one(c[0], c[1]); got != c[2] {
			t.Errorf("%s %s: %q, want %q", c[0], c[1], got, c[2])
		}
	}
}

func TestRestoreScript(t *testing.T) {
	text := "# 2026-12-24 by RouterOS 7.24.4\n/ip dhcp-client\nadd interface=ether1 name=client1\n/ppp secret\nadd disabled=no name=anna profile=vpn\n" +
		"/system keymat-provider\nadd disabled=yes name=default type=qkd\n/system script\nadd name=s source=\":log info \\\"\\$x\\\"\\r\\\n    \\n# Secret-in-a-script\"\n"
	s := RestoreScript(text, "gw — головний\nreboot")
	lines := strings.Split(strings.TrimSuffix(s, "\r\n"), "\r\n")
	if !strings.HasPrefix(lines[0], "# gw ? ") || strings.Contains(lines[0], "\n") || strings.HasPrefix(lines[1], "reboot") {
		t.Fatalf("the title: %q", lines[:2])
	}
	var ran []string
	for _, l := range lines {
		if strings.HasPrefix(l, ":do { [:parse ") {
			lit := routeros.Literals(l)
			ran = append(ran, lit[0])
			if strings.Contains(strings.Join(lit[1:], " "), "Secret") {
				t.Fatalf("the note holds the command: %s", l)
			}
		}
	}
	want := []string{"/ip dhcp-client add interface=ether1 name=client1", "/ppp secret add name=anna profile=vpn disabled=yes",
		`/system script add name=s source=":log info \"\$x\"\r\n# Secret-in-a-script"`}
	if !slices.Equal(ran, want) {
		t.Fatalf("runs\n%s\nwant\n%s", strings.Join(ran, "\n"), strings.Join(want, "\n"))
	}
	if !strings.Contains(s, `line 9: /system script add`) {
		t.Fatalf("the line of the copy is not said:\n%s", s)
	}
}
