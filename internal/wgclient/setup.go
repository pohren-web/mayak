package wgclient

// The first WireGuard interface of a router (queue 191): a network nobody in
// the fleet has, and the commands an admin pastes. Mayak runs none of them.

import (
	"fmt"
	"net/netip"
	"slices"
)

// Port: the usual one of RouterOS.
const Port = 13231

// FreeNetwork: the first /24 from 10.99.0.0 up that touches none of the
// networks given.
func FreeNetwork(used []netip.Prefix) (netip.Prefix, bool) {
	for a := byte(99); a < 128; a++ {
		for b := 0; b < 256; b++ {
			p := netip.PrefixFrom(netip.AddrFrom4([4]byte{10, a, byte(b), 0}), 24)
			if !slices.ContainsFunc(used, p.Overlaps) {
				return p, true
			}
		}
	}
	return netip.Prefix{}, false
}

// Setup: the interface, its address, and one rule that lets the tunnel in,
// above the rules the router has (it opens this port only, and WireGuard
// answers nobody whose key it does not know). A router without rules needs
// none.
func Setup(net netip.Prefix, port int) string {
	return fmt.Sprintf(`/interface wireguard add name=wg-people listen-port=%[1]d comment="VPN for people"
/ip address add address=%[2]s/%[3]d interface=wg-people
:if ([:len [/ip firewall filter find where chain=input and !dynamic]] > 0) do={ /ip firewall filter add chain=input action=accept protocol=udp dst-port=%[1]d comment="WireGuard for people" place-before=[:pick [/ip firewall filter find where chain=input and !dynamic] 0] }`,
		port, net.Addr().Next(), net.Bits())
}
