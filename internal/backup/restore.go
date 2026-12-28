package backup

// Putting a router back from a copy (queue 155, SPEC M7.13). An export is no
// restore file by itself, measured on a CHR (docs/RESTORE.md):
//   - /import stops at the first command the router refuses - a DHCP client
//     that is there already - and leaves the router half configured, without
//     its firewall, which comes late in an export;
//   - passwords and keys are left out without a word, so a VPN user comes back
//     switched on with an empty password.
// RestoreScript makes a file of it in which every command stands alone, and
// Missing says what has to be entered by hand. Nothing here goes to a router:
// a person puts the file there.

import (
	"fmt"
	"strings"

	"mayak/internal/routeros"
)

// Missing: something the copy does not hold and the router had, or may have had.
type Missing struct {
	Line    int    `json:"line"` // of the copy
	Section string `json:"section"`
	Name    string `json:"name"` // of the entry, as people know it; "" = the menu itself
	What    string `json:"what"` // password, secret, ipsec-secret, private-key, preshared-key, key, passphrase, certificate
	Sure    bool   `json:"sure"` // false: only if it had one; an export does not tell
	Off     bool   `json:"off"`  // RestoreScript brings the entry back switched off: without its password it lets anybody in
}

// tunnels whose client signs in with a password
var clientMenus = map[string]bool{"/interface pptp-client": true, "/interface l2tp-client": true, "/interface sstp-client": true,
	"/interface ovpn-client": true, "/interface pppoe-client": true, "/interface lte apn": true}

// tunnels RouterOS encrypts by itself when they are given a secret
var ipsecMenus = map[string]bool{"/interface eoip": true, "/interface gre": true, "/interface ipip": true,
	"/interface eoipv6": true, "/interface gre6": true, "/interface ipipv6": true, "/interface 6to4": true}

// MissingOf goes through a copy for what an export leaves out without a word.
func MissingOf(text string) []Missing {
	out := []Missing{}
	for _, st := range Statements(text) {
		if c, ok := ParseCommand(st.Text); ok {
			out = append(out, missingIn(st, c)...)
		}
	}
	return out
}

func missingIn(st Statement, c Command) []Missing {
	if c.Verb != "add" && c.Verb != "set" {
		return nil
	}
	v := map[string]string{}
	for _, p := range c.Params {
		v[p.Name] = unquote(p.Value)
	}
	var out []Missing
	miss := func(what string, sure bool) {
		if _, there := v[what]; !there { // a copy of somebody who may see it
			out = append(out, Missing{Line: st.Line, Section: st.Section, Name: nameOf(c, v), What: what, Sure: sure})
		}
	}
	on := func(k string) bool { return v[k] != "" && v[k] != "no" && v[k] != "none" }
	psk := func() bool {
		return strings.Contains(v["authentication-types"], "psk") || strings.Contains(v["security.authentication-types"], "psk")
	}
	add := c.Verb == "add"
	switch menu := st.Section; {
	case menu == "/ppp secret" && add, menu == "/ip hotspot user" && add:
		miss("password", menu == "/ppp secret")
		if len(out) > 0 {
			out[0].Off = v["disabled"] != "yes"
		}
	case clientMenus[menu]:
		if v["user"] != "" {
			miss("password", true)
		}
		if on("use-ipsec") {
			miss("ipsec-secret", true)
		}
	case menu == "/interface l2tp-server server" && on("use-ipsec"):
		miss("ipsec-secret", true)
	case menu == "/interface wireguard" && add:
		miss("private-key", true)
	case menu == "/interface wireguard peers" && add:
		miss("preshared-key", false)
	case ipsecMenus[menu] && v["allow-fast-path"] == "no": // needed for a secret, but no proof of one
		miss("ipsec-secret", false)
	case menu == "/ip ipsec identity" && add:
		switch m := v["auth-method"]; {
		case m == "" || strings.HasPrefix(m, "pre-shared-key"):
			miss("secret", true)
		case strings.HasPrefix(m, "eap"):
			miss("password", true)
		}
	case menu == "/radius" && add, menu == "/user-manager router" && add:
		miss("secret", true)
	case menu == "/user-manager user" && add, menu == "/interface dot1x client" && add:
		miss("password", true)
	case menu == "/ip smb users" && add:
		miss("password", false)
	case menu == "/routing bgp connection" && add:
		miss("tcp-md5-key", false)
	case menu == "/routing ospf interface-template" && on("auth"):
		miss("auth-key", true)
	case menu == "/interface vrrp" && on("authentication"):
		miss("password", true)
	case menu == "/interface macsec" && add:
		miss("cak", true)
	case menu == "/snmp community" && on("security"):
		miss("authentication-password", true)
		if v["security"] == "private" {
			miss("encryption-password", true)
		}
	case menu == "/tool e-mail" && v["user"] != "":
		miss("password", true)
	case menu == "/tool romon" && on("enabled"):
		miss("secrets", false)
	case strings.HasPrefix(menu, "/interface wifi") && psk():
		miss("passphrase", true)
	case strings.HasPrefix(menu, "/caps-man") && psk():
		miss("passphrase", true)
	case menu == "/interface wireless security-profiles" && psk():
		miss("pre-shared-key", true)
	}
	for _, p := range c.Params {
		if p.Name == "certificate" || p.Name == "tls-certificate" {
			if n := unquote(p.Value); n != "" && n != "none" && !strings.HasPrefix(n, "*") {
				out = append(out, Missing{Line: st.Line, Section: st.Section, Name: n, What: "certificate", Sure: true})
			}
		}
	}
	return out
}

// nameOf: what people call the entry.
func nameOf(c Command, v map[string]string) string {
	for _, k := range []string{"name", "user", "peer", "address", "server", "remote.address", "interfaces", "interface", "comment"} {
		if v[k] != "" {
			return v[k]
		}
	}
	return strings.Trim(c.Target, "[] ")
}

// ownEntries: what every router makes itself and an export repeats all the
// same; the command always fails.
func ownEntry(st Statement) bool {
	return st.Section == "/system keymat-provider" && strings.Contains(st.Text, "name=default")
}

// RestoreScript: the commands of a copy as a file for /import or for
// run-after-reset=. Each command stands alone: one that the router refuses is
// noted, in its log and in the file mayak-restore.txt, and the rest goes on. It
// is read by the router only when its turn comes ([:parse]), so a menu this
// model does not have stops nothing either. The note has the line of the copy
// and the menu, never the command: a script may hold a password.
func RestoreScript(text, title string) string {
	list := Statements(text)
	var b strings.Builder
	line := func(format string, args ...any) { fmt.Fprintf(&b, format+"\r\n", args...) }
	line("# %s", ascii(title))
	line("# Made by Mayak from a copy of the configuration. Passwords, keys, accounts and")
	line("# certificates are not in it: Mayak lists them. How to use it: docs/RESTORE.md")
	line(":global mayakBad \"\"")
	line(":global mayakCount 0")
	line(":delay 10s") // after a reset the interfaces are not there at once
	for _, st := range list {
		if ownEntry(st) {
			continue
		}
		cmd := st.Text
		if c, ok := ParseCommand(cmd); ok {
			for _, m := range missingIn(st, c) {
				if m.Off {
					cmd = switchedOff(st.Text)
				}
			}
		}
		verb, _, _ := strings.Cut(st.Text, " ")
		note := routeros.Quote(fmt.Sprintf("line %d: %s %s", st.Line, st.Section, verb))
		line(":do { [:parse %s] } on-error={ :set mayakCount ($mayakCount + 1); :set mayakBad ($mayakBad . %s . \"\\r\\n\"); :log error (\"mayak-restore: not done, \" . %s) }",
			routeros.Quote(st.Section+" "+cmd), note, note)
	}
	line(":do { /file remove [find where name=\"mayak-restore.txt\"] } on-error={}")
	line(":do { /file add name=mayak-restore.txt contents=(\"not done: \" . $mayakCount . \"\\r\\n\" . $mayakBad) } on-error={}")
	line(":log warning (\"mayak-restore: end, not done: \" . $mayakCount)")
	line(":set mayakBad")
	line(":set mayakCount")
	return b.String()
}

// switchedOff: the "add" with disabled=yes.
func switchedOff(text string) string {
	words, ok := split(text)
	if !ok {
		return text
	}
	out := words[:0:0]
	for _, w := range words {
		if !strings.HasPrefix(w, "disabled=") {
			out = append(out, w)
		}
	}
	return strings.Join(append(out, "disabled=yes"), " ")
}

// ascii: a comment line of a file for the router.
func ascii(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r >= 0x7f {
			return '?'
		}
		return r
	}, s)
}
