package routeros

// A new WireGuard peer for a client (SPEC M4.7, queue 128). Only the public key
// goes to the router. RouterOS refuses a public key it has, but takes a second
// peer with the same address (measured on a CHR 7.24.4), and the first one
// then loses its connection: the script looks for the address first.

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

// WGPeer is a peer to be added.
type WGPeer struct {
	Interface, Name, PublicKey string
	Addresses                  []netip.Addr
}

const wgDone = "mayak-wg done"

// AddWGPeer adds the peer. Its name is the comment, too: a RouterOS before peers
// had names shows that one.
func AddWGPeer(p WGPeer) string {
	var allowed []string
	var looks strings.Builder
	for _, a := range p.Addresses {
		one := netip.PrefixFrom(a, a.BitLen()).String()
		allowed = append(allowed, one)
		// a single IPv6 address may come without its /128, as it does in JSON
		fmt.Fprintf(&looks, ":if ([:tostr $x] = %s or [:tostr $x] = %s) do={ :error %s }\n", Quote(one), Quote(a.String()), Quote("mayak-wg taken "+a.String()))
	}
	return fmt.Sprintf(`# mayak wg add
:local w %s
:local k %s
:local c %s
:if ([:len [/interface wireguard find where name=$w]] != 1) do={ :error "mayak-wg no-interface" }
:foreach p in=[/interface wireguard peers find where interface=$w] do={
:foreach x in=[/interface wireguard peers get $p allowed-address] do={
%s}
}
/interface wireguard peers add interface=$w public-key=$k comment=$c allowed-address=%s
:do { :local f [:parse %s]; $f } on-error={}
:if ([:len [/interface wireguard peers find where public-key=$k and interface=$w]] != 1) do={ :error "mayak-wg unconfirmed" }
:put "%s"`, Quote(p.Interface), Quote(p.PublicKey), Quote(p.Name), looks.String(), strings.Join(allowed, ","),
		Quote(fmt.Sprintf("/interface wireguard peers set [find where public-key=%s] name=%s", Quote(p.PublicKey), Quote(p.Name))), wgDone)
}

// WGPeerCommand is the same peer as one line an admin pastes into the terminal
// (queue 190).
func WGPeerCommand(p WGPeer) string {
	allowed := make([]string, len(p.Addresses))
	for i, a := range p.Addresses {
		allowed[i] = netip.PrefixFrom(a, a.BitLen()).String()
	}
	return fmt.Sprintf("/interface wireguard peers add interface=%s public-key=%s allowed-address=%s comment=%s", Quote(p.Interface), Quote(p.PublicKey), strings.Join(allowed, ","), Quote(p.Name))
}

var wgSays = regexp.MustCompile(`mayak-wg ([a-z-]+)(?: ([0-9a-f:.]+))?`)

// WGProblem: why the script gave up: a word and the address it is about.
func WGProblem(line string) (word, of string) {
	if m := wgSays.FindStringSubmatch(line); m != nil {
		return m[1], m[2]
	}
	return "", ""
}

func WGDone(out string) bool { return strings.Contains(out, wgDone) }
