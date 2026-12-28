package backup

// Changes of a configuration that matter for its protection (queue 165): of
// all that differs between two exports of a router, what lets more in than
// before - said by kind and name, so that nobody has to read a diff to notice
// it. It judges the change, not the state: what was open before is told by
// the Security page. Made to miss nothing obvious, not to be complete.
//
// Accounts are not in an export of RouterOS: a new one is noticed by the poll.

import (
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"mayak/internal/fleet"
)

// Notable: one such change.
type Notable = fleet.Notable

// The kinds.
const (
	NotableService     = "service-on"      // an IP service switched on
	NotableServiceWide = "service-wider"   // an IP service answers more addresses
	NotableDropGone    = "drop-removed"    // a firewall rule that drops was removed or switched off
	NotableDropChanged = "drop-changed"    // such a rule was changed
	NotableAccept      = "accept-added"    // a new rule accepts connections to the router itself
	NotableForward     = "port-forward"    // a port is sent on to a host behind the router
	NotableVPN         = "vpn-on"          // a VPN server switched on
	NotableVPNUser     = "vpn-user"        // a new VPN user or peer
	NotableDNS         = "dns-on"          // the router answers DNS requests of others
	NotableProxy       = "proxy-on"        // a web or SOCKS proxy switched on
	NotableSNMP        = "snmp-on"         // SNMP switched on
	NotableScript      = "script-added"    // a new script
	NotableScheduler   = "scheduler-added" // a new scheduler entry: what runs by itself
	NotableLogging     = "logging-removed" // a rule that sends the log somewhere was removed
)

// onByDefault: the IP services RouterOS switches on by itself; an export
// leaves out what has its default.
var onByDefault = []string{"telnet", "ftp", "www", "ssh", "api", "api-ssl", "winbox"}

// vpnServers: menus that are one record with enabled=.
var vpnServers = []string{"pptp", "l2tp", "sstp", "ovpn"}

type service struct {
	on   bool
	from []string // sorted; nil: any address
	port int      // 0: its default
	line int
}

// anybody: does it answer every address of one family? any: that family
// written out, 0.0.0.0/0 or ::/0.
func (s service) anybody(any string) bool { return s.from == nil || slices.Contains(s.from, any) }

const (
	any4 = "0.0.0.0/0"
	any6 = "::/0"
)

func servicesOf(commands []Statement) map[string]service {
	out := map[string]service{}
	for _, n := range onByDefault {
		out[n] = service{on: true}
	}
	for _, st := range commands {
		if st.Section != "/ip service" {
			continue
		}
		c, ok := ParseCommand(st.Text)
		if !ok || c.Verb != "set" || c.Target == "" {
			continue
		}
		name := unquote(c.Target)
		s := out[name]
		s.line = st.Line
		for _, p := range c.Params {
			switch v := unquote(p.Value); p.Name {
			case "disabled":
				s.on = v == "no"
			case "port":
				s.port, _ = strconv.Atoi(v)
			case "address", "available-from": // the export of 7.24 and 7.25 says available-from, older ones address
				if s.from = nil; v != "" {
					s.from = strings.Split(v, ",")
					slices.Sort(s.from)
				}
			}
		}
		out[name] = s
	}
	return out
}

// wider: does b let an address in that a did not? nil lets in everybody.
func wider(a, b []string) bool {
	if a == nil {
		return false
	}
	if b == nil {
		return true
	}
	return slices.ContainsFunc(b, func(x string) bool {
		n, err := prefixOf(x)
		return !slices.ContainsFunc(a, func(y string) bool {
			if x == y {
				return true
			}
			m, err2 := prefixOf(y)
			return err == nil && err2 == nil && m.Bits() <= n.Bits() && m.Contains(n.Addr())
		})
	})
}

func prefixOf(s string) (netip.Prefix, error) {
	if p, err := netip.ParsePrefix(s); err == nil {
		return p, nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(a, a.BitLen()), nil
}

var firewallMenus = []string{"/ip firewall filter", "/ip firewall raw", "/ipv6 firewall filter", "/ipv6 firewall raw"}

func paramsOf(text string) map[string]string {
	out := map[string]string{}
	if c, ok := ParseCommand(text); ok {
		for _, p := range c.Params {
			out[p.Name] = unquote(p.Value)
		}
	}
	return out
}

func drops(p map[string]string) bool {
	return p["disabled"] != "yes" && slices.Contains([]string{"drop", "reject", "tarpit"}, p["action"])
}

// lets: an enabled rule of the input chain that accepts new connections and
// does not say from whom.
func lets(p map[string]string) bool {
	if p["disabled"] == "yes" || p["chain"] != "input" || p["action"] != "accept" && p["action"] != "" {
		return false
	}
	if s := p["connection-state"]; s != "" && !strings.Contains(s, "new") {
		return false
	}
	return p["src-address"] == "" && p["src-address-list"] == "" && p["protocol"] != "icmp" && p["protocol"] != "icmpv6"
}

func ruleName(p map[string]string) string {
	if p["comment"] != "" {
		return p["comment"]
	}
	var w []string
	for _, k := range []string{"chain", "action", "protocol", "dst-port", "in-interface", "in-interface-list", "src-address-list"} {
		if p[k] != "" {
			w = append(w, k+"="+p[k])
		}
	}
	return strings.Join(w, " ")
}

// NotableChanges compares two exports of one router, a the older.
func NotableChanges(a, b string) []Notable {
	out := []Notable{}
	add := func(kind, name string, line int) { out = append(out, Notable{Kind: kind, Name: name, Line: line}) }
	x, y := Statements(a), Statements(b)

	before, after := servicesOf(x), servicesOf(y)
	names := make([]string, 0, len(after))
	for n := range after {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		switch was, is := before[n], after[n]; {
		case !is.on:
		case !was.on:
			add(NotableService, n, is.line)
		case wider(was.from, is.from):
			add(NotableServiceWide, n, is.line)
		}
	}
	on := func(menu, key, kind, name string) {
		if settings(x, menu)[key] != "yes" && settings(y, menu)[key] == "yes" {
			add(kind, name, lineOf(y, menu))
		}
	}
	for _, v := range vpnServers {
		on("/interface "+v+"-server server", "enabled", NotableVPN, v)
	}
	on("/ip dns", "allow-remote-requests", NotableDNS, "dns")
	on("/ip proxy", "enabled", NotableProxy, "web-proxy")
	on("/ip socks", "enabled", NotableProxy, "socks")
	on("/snmp", "enabled", NotableSNMP, "snmp")

	old := map[int]Statement{}
	for _, st := range x {
		old[st.Line] = st
	}
	for _, c := range Changes(a, b) {
		var was, is map[string]string
		if c.Op == "-" {
			was = paramsOf(c.Text)
		} else {
			is = paramsOf(c.Text)
			if c.Op != "+" {
				was = paramsOf(old[c.A].Text)
			}
		}
		if verb, _, _ := strings.Cut(c.Text, " "); verb != "add" || c.Op == ">" {
			continue
		}
		enabled := is != nil && is["disabled"] != "yes"
		fresh := enabled && (was == nil || was["disabled"] == "yes") // new, or switched on
		switch menu := c.Section; {
		case slices.Contains(firewallMenus, menu):
			switch {
			case was != nil && drops(was) && (is == nil || !drops(is)):
				add(NotableDropGone, ruleName(was), c.B)
			case was != nil && drops(was) && onlyNote(c.Params):
			case was != nil && drops(was):
				add(NotableDropChanged, ruleName(is), c.B)
			case is != nil && lets(is) && (was == nil || !lets(was)):
				add(NotableAccept, ruleName(is), c.B)
			}
		case menu == "/ip firewall nat" && fresh && (is["action"] == "dst-nat" || is["action"] == "netmap"):
			add(NotableForward, ruleName(is), c.B)
		case menu == "/ppp secret" && fresh, menu == "/interface wireguard peers" && fresh, menu == "/ip ipsec identity" && fresh:
			add(NotableVPNUser, firstOf(is, "name", "comment", "peer", "allowed-address"), c.B)
		case menu == "/interface ovpn-server server" && fresh:
			add(NotableVPN, "ovpn", c.B)
		case (menu == "/system scheduler" || menu == "/system script") && fresh && !strings.HasPrefix(is["name"], "mayak-"):
			kind := NotableScript
			if menu == "/system scheduler" {
				kind = NotableScheduler // often of the same name as the script it starts
			}
			add(kind, is["name"], c.B)
		case menu == "/system logging" && was != nil && was["disabled"] != "yes" && !enabled:
			add(NotableLogging, firstOf(was, "action", "topics"), c.B)
		}
	}
	return out
}

// onlyNote: nothing differs but the comment or whether it writes to the log.
func onlyNote(params []ParamChange) bool {
	return !slices.ContainsFunc(params, func(p ParamChange) bool { return p.Name != "comment" && p.Name != "log" && p.Name != "log-prefix" })
}

func firstOf(p map[string]string, keys ...string) string {
	for _, k := range keys {
		if p[k] != "" {
			return p[k]
		}
	}
	return ""
}

func lineOf(commands []Statement, menu string) int {
	for _, st := range commands {
		if st.Section == menu {
			return st.Line
		}
	}
	return 0
}
