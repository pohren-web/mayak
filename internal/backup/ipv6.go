package backup

// Services a stranger reaches over IPv6 (queue 167, SPEC M16.8). IPv6 has a
// firewall of its own, and a router whose IPv4 is closed is often open there:
// a CCR comes with no rule at all, and every address inside is public. Judged
// like the DNS of a router (dns.go): from the newest complete backup, by the
// rules of the IPv4 judge, and said only of a router that has a public IPv6
// address.

import (
	"net/netip"
	"slices"

	"mayak/internal/poller"
)

// Over6: the services of a router open to any address over IPv6.
type Over6 struct {
	Services  []poller.OpenPort `json:"-"`
	Verdict   string            `json:"verdict"` // open, unclear, unknown: of the worst of them
	Why       string            `json:"why"`
	CheckedAt int64             `json:"checkedAt"`
}

// servicePorts: where an IP service answers unless it is set otherwise.
var servicePorts = map[string]int{"ftp": 21, "ssh": 22, "telnet": 23, "www": 80, "www-ssl": 443, "reverse-proxy": 443, "winbox": 8291, "api": 8728, "api-ssl": 8729}

// inputTables6: the tables of the judge, with the IPv6 firewall in them.
func inputTables6(commands []Statement, kinds poller.ConfigTable) []poller.ConfigTable {
	out := []poller.ConfigTable{kinds}
	for _, t := range inputTables(commands) {
		switch t.Name {
		case "Filter":
			t.Rows = records(commands, "/ipv6 firewall filter")
		case "Raw":
			t.Rows = records(commands, "/ipv6 firewall raw")
		}
		t.Total = len(t.Rows)
		out = append(out, t)
	}
	return out
}

// over6: nil when the firewall closes everything, or nothing answers anybody.
// proxy: the poll saw the reverse proxy on, which an export does not say.
func over6(commands []Statement, uplinks []string, kinds poller.ConfigTable, proxy bool) *Over6 {
	if settings(commands, "/ipv6 settings")["disable-ipv6"] == "yes" {
		return nil
	}
	tables := inputTables6(commands, kinds)
	services, names := servicesOf(commands), []string{}
	if _, said := services["reverse-proxy"]; proxy && !said {
		services["reverse-proxy"] = service{}
	}
	for n, s := range services {
		if (s.on || proxy && n == "reverse-proxy") && s.anybody(any6) && (s.port != 0 || servicePorts[n] != 0) {
			names = append(names, n)
		}
	}
	slices.Sort(names)
	out := &Over6{}
	worse := []string{"", "unknown", "unclear", "open"}
	add := func(name string, port int, proto string) {
		e := poller.PortExposure(name, port, proto, uplinks, tables)
		if e.Verdict == "closed" {
			return
		}
		out.Services = append(out.Services, poller.OpenPort{Name: name, Port: port})
		if slices.Index(worse, e.Verdict) > slices.Index(worse, out.Verdict) {
			out.Verdict, out.Why = e.Verdict, e.Why
		}
	}
	for _, n := range names {
		port := services[n].port
		if port == 0 {
			port = servicePorts[n]
		}
		add(n, port, "tcp")
	}
	if settings(commands, "/ip dns")["allow-remote-requests"] == "yes" {
		add("dns", poller.DNSPort, "udp")
	}
	if len(out.Services) == 0 {
		return nil
	}
	return out
}

// public6: does the internet reach one of these addresses (2000::/3)?
func public6(addrs []string) bool {
	return slices.ContainsFunc(addrs, func(s string) bool {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return false
		}
		b := p.Addr().As16()
		return p.Addr().Is6() && !p.Addr().Is4In6() && b[0]>>5 == 1
	})
}
