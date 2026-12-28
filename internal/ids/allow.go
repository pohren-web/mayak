package ids

import (
	"fmt"
	"net/netip"
	"strings"
)

// Private: the ranges never counted (SPEC M9.4) — the LAN, loopback,
// link-local, carrier-grade NAT and IPv6 unique-local: a failure from there
// is a colleague or a script, and blocking it could cut the management off.
var Private = mustPrefixes("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16",
	"100.64.0.0/10", "0.0.0.0/8", "::1/128", "fc00::/7", "fe80::/10", "::/128")

func mustPrefixes(list ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(list))
	for i, s := range list {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

// ParseCIDR reads a whitelist entry: an address ("203.0.113.7",
// "2001:db8::1") or a network ("203.0.113.0/24"); host bits must be zero.
func ParseCIDR(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if !strings.Contains(s, "/") {
		a, err := netip.ParseAddr(s)
		if err != nil || a.Zone() != "" {
			return netip.Prefix{}, fmt.Errorf("%q: an IPv4 or IPv6 address or network (203.0.113.0/24)", s)
		}
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("%q: an IPv4 or IPv6 address or network (203.0.113.0/24)", s)
	}
	if p.Addr().Is4In6() { // "::ffff:203.0.113.0/120" is 203.0.113.0/24: as written it would cover nothing (queue 85, V8)
		if p.Bits() < 96 {
			return netip.Prefix{}, fmt.Errorf("%q: write the IPv4 network itself (203.0.113.0/24)", s)
		}
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	if p.Masked() != p {
		return netip.Prefix{}, fmt.Errorf("%q: host bits set; the network is %s", s, p.Masked())
	}
	if p.Bits() < 8 && p.Addr().Is4() || p.Bits() < 16 && p.Addr().Is6() {
		return netip.Prefix{}, fmt.Errorf("%q: too wide for a whitelist (at least /8 for IPv4, /16 for IPv6)", s)
	}
	return p, nil
}

// Allowed: why an address is never counted — "private", "whitelist" (by
// hand), "own" (Mayak's or a router's) — or "" when it is counted.
func Allowed(ip netip.Addr, manual []netip.Prefix, own map[netip.Addr]bool) string {
	ip = ip.Unmap()
	for _, p := range Private {
		if p.Contains(ip) {
			return "private"
		}
	}
	if own[ip] {
		return "own"
	}
	for _, p := range manual {
		if p.Contains(ip) {
			return "whitelist"
		}
	}
	return ""
}
