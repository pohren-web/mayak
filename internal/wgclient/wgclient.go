// Package wgclient makes what a new WireGuard client needs (SPEC M4.7, queue
// 128): its key pair, the next free addresses of a router's interface, and the
// configuration file. No network, no database: whoever calls it hands the
// private key to the user once and keeps nothing.
package wgclient

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

// NewKey: a key pair in the form WireGuard writes it. The private one is
// clamped like that of `wg genkey`.
func NewKey() (private, public string, err error) {
	b := make([]byte, 32)
	rand.Read(b) // never fails (Go 1.24+)
	b[0] &= 248
	b[31] = b[31]&127 | 64
	k, err := ecdh.X25519().NewPrivateKey(b)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(b), base64.StdEncoding.EncodeToString(k.PublicKey().Bytes()), nil
}

// Interface of a router: its addresses with their networks, and what its
// peers may send from.
type Interface struct {
	Name      string         `json:"name"`
	Port      int            `json:"port"`
	PublicKey string         `json:"publicKey"`
	Addresses []netip.Prefix `json:"addresses"` // as set on the router: 10.99.0.1/24
	Peers     []netip.Prefix `json:"-"`
}

// Taken: why a client cannot have this address on the interface ("" = it can).
func (i Interface) Taken(a netip.Addr) string {
	var in *netip.Prefix
	for _, p := range i.Addresses {
		if p.Addr() == a {
			return "this is an address of the router itself"
		}
		if p.Masked().Contains(a) {
			in = &p
		}
	}
	if in == nil {
		return "the address is not in a network of this WireGuard interface"
	}
	if in.Bits() < a.BitLen()-1 && (a == in.Masked().Addr() || a.Is4() && a == last(*in)) {
		return "this is the address of the network itself or its broadcast address"
	}
	for _, p := range i.Peers {
		// a peer that may send from the whole network or more (0.0.0.0/0) holds
		// no address of it: the more exact entry wins in WireGuard
		if p.Bits() > in.Bits() && p.Contains(a) {
			return "another client has this address"
		}
	}
	return ""
}

func last(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().As4()
	for i := p.Bits(); i < 32; i++ {
		b[i/8] |= 1 << (7 - i%8)
	}
	return netip.AddrFrom4(b)
}

// lookAt: how many addresses of a network are tried for a free one.
const lookAt = 1 << 16

// Free: the first free IPv4 (or IPv6) address of the interface; false: it has
// no network of the kind, or none is free.
func (i Interface) Free(v4 bool) (netip.Addr, bool) {
	for _, p := range i.Addresses {
		if p.Addr().Is4() != v4 || p.Addr().IsLinkLocalUnicast() {
			continue
		}
		net := p.Masked()
		for a, n := net.Addr(), 0; a.IsValid() && net.Contains(a) && n < lookAt; a, n = a.Next(), n+1 {
			if i.Taken(a) == "" {
				return a, true
			}
		}
	}
	return netip.Addr{}, false
}

// Config is the file of a client.
type Config struct {
	PrivateKey string
	Addresses  []netip.Addr
	DNS        []netip.Addr
	ServerKey  string
	Endpoint   string // host:port
	Networks   []netip.Prefix
	Keepalive  int // seconds; 0 = none
}

func join[T fmt.Stringer](list []T) string {
	s := make([]string, len(list))
	for i, x := range list {
		s[i] = x.String()
	}
	return strings.Join(s, ", ")
}

func (c Config) String() string {
	var b strings.Builder
	own := make([]netip.Prefix, len(c.Addresses))
	for i, a := range c.Addresses {
		own[i] = netip.PrefixFrom(a, a.BitLen())
	}
	fmt.Fprintf(&b, "[Interface]\nPrivateKey = %s\nAddress = %s\n", c.PrivateKey, join(own))
	if len(c.DNS) > 0 {
		fmt.Fprintf(&b, "DNS = %s\n", join(c.DNS))
	}
	fmt.Fprintf(&b, "\n[Peer]\nPublicKey = %s\nAllowedIPs = %s\nEndpoint = %s\n", c.ServerKey, join(c.Networks), c.Endpoint)
	if c.Keepalive > 0 {
		fmt.Fprintf(&b, "PersistentKeepalive = %d\n", c.Keepalive)
	}
	return b.String()
}

var hostName = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)

// Endpoint checks "host:port" ("[v6]:port") and gives it back clean, or "".
func Endpoint(s string) string {
	host, port, err := net.SplitHostPort(strings.TrimSpace(s))
	if err != nil {
		return ""
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
		return ""
	}
	if a, err := netip.ParseAddr(host); err == nil {
		if a.Zone() != "" || a.IsUnspecified() {
			return ""
		}
	} else if !hostName.MatchString(host) {
		return ""
	}
	return net.JoinHostPort(host, port)
}

// List reads addresses or networks separated by commas or spaces.
func List[T any](s string, parse func(string) (T, error)) ([]T, error) {
	out := []T{}
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || unicode.IsSpace(r) }) {
		v, err := parse(f)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

// Allowed reads a network of a peer. RouterOS writes a single IPv6 address
// without its /128 in JSON (seen on a CHR 7.24.4).
func Allowed(s string) (netip.Prefix, error) {
	if a, err := netip.ParseAddr(s); err == nil {
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	return netip.ParsePrefix(s)
}

// FileName of the configuration: letters, digits, - and _ only, 15 at most:
// WireGuard on Linux and Windows names the tunnel after the file.
func FileName(name string) string {
	s := strings.Trim(strings.Map(func(r rune) rune {
		if r < 128 && (unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-' || r == '_') {
			return r
		}
		return '-'
	}, name), "-")
	if len(s) > 15 {
		s = strings.TrimRight(s[:15], "-")
	}
	if s == "" {
		s = "wireguard"
	}
	return s + ".conf"
}
