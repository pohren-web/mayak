// Package scan finds RouterOS devices at a range of addresses (SPEC M12,
// M2.8). A scan only knocks: it opens a TCP connection to the SSH port and
// reads the server's greeting, or asks the web ports for "/" and reads the
// answer. It never sends a user name, a password or a key, never follows a
// redirect and never uses a proxy. With the mock provider nothing is
// contacted at all: the answers are simulated. Documentation addresses
// (RFC 5737 / RFC 3849) and the addresses of demo devices are never
// contacted outside the mock provider (REVIEW SEC-16).
package scan

import (
	"errors"
	"fmt"
	"math/big"
	"net/netip"
	"strings"
)

// MaxAddresses: the most addresses one scan takes (a /20).
const MaxAddresses = 4096

// Ports: the port of each service knocked at; 0 skips it.
type Ports struct {
	SSH   int `json:"ssh"`
	HTTPS int `json:"https"`
	HTTP  int `json:"http"`
}

// DefaultPorts: the ports RouterOS listens on out of the box.
var DefaultPorts = Ports{SSH: 22, HTTPS: 443, HTTP: 80}

// Expand reads addresses: single addresses, CIDR prefixes (an IPv4 network
// and broadcast address left out below /31), ranges "a-b" or "10.0.0.5-40"
// (the last part of an IPv4 address), separated by spaces, commas or new
// lines. Duplicates are dropped; the order is kept.
func Expand(spec string) ([]netip.Addr, error) {
	fields := strings.FieldsFunc(spec, func(r rune) bool { return r == ',' || r == ';' || r == ' ' || r == '\n' || r == '\r' || r == '\t' })
	if len(fields) == 0 {
		return nil, errors.New("no addresses: give addresses, prefixes (10.0.0.0/24) or ranges (10.0.0.1-50)")
	}
	seen := map[netip.Addr]bool{}
	var out []netip.Addr
	add := func(a netip.Addr) error {
		if seen[a] {
			return nil
		}
		if len(out) >= MaxAddresses {
			return fmt.Errorf("at most %d addresses in one scan", MaxAddresses)
		}
		seen[a] = true
		out = append(out, a)
		return nil
	}
	for _, f := range fields {
		list, err := expandOne(f)
		if err != nil {
			return nil, fmt.Errorf("%q: %w", f, err)
		}
		for _, a := range list {
			if err := usable(a); err != nil {
				return nil, fmt.Errorf("%q: %s %w", f, a, err)
			}
			if err := add(a); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

func usable(a netip.Addr) error {
	switch {
	case a.IsUnspecified():
		return errors.New("is no host address")
	case a.IsMulticast():
		return errors.New("is a multicast address")
	case a.IsLinkLocalUnicast():
		return errors.New("is link-local: a scan goes through the routing table, give a routed address")
	case a == netip.AddrFrom4([4]byte{255, 255, 255, 255}):
		return errors.New("is the broadcast address")
	}
	return nil
}

func expandOne(f string) ([]netip.Addr, error) {
	if strings.Contains(f, "/") {
		p, err := netip.ParsePrefix(f)
		if err != nil {
			return nil, errors.New("not a prefix")
		}
		p = p.Masked()
		bits := p.Addr().BitLen() - p.Bits()
		if bits > 12 {
			return nil, fmt.Errorf("too wide: at most %d addresses in one scan (a /%d)", MaxAddresses, p.Addr().BitLen()-12)
		}
		n := 1 << bits
		var out []netip.Addr
		a := p.Addr()
		for i := 0; i < n; i++ {
			skip := p.Addr().Is4() && bits >= 2 && (i == 0 || i == n-1)
			if !skip {
				out = append(out, a)
			}
			a = a.Next()
		}
		return out, nil
	}
	if from, to, ok := strings.Cut(f, "-"); ok {
		a, err := netip.ParseAddr(from)
		if err != nil {
			return nil, errors.New("not a range: give 10.0.0.1-10.0.0.50 or 10.0.0.1-50")
		}
		var b netip.Addr
		if a.Is4() && !strings.ContainsAny(to, ".:") {
			var last int
			if _, err := fmt.Sscanf(to, "%d", &last); err != nil || last < 0 || last > 255 || fmt.Sprint(last) != to {
				return nil, errors.New("not a range: the last part is 0 to 255")
			}
			v := a.As4()
			v[3] = byte(last)
			b = netip.AddrFrom4(v)
		} else if b, err = netip.ParseAddr(to); err != nil {
			return nil, errors.New("not a range: give 10.0.0.1-10.0.0.50 or 10.0.0.1-50")
		}
		if a.Is4() != b.Is4() || b.Less(a) {
			return nil, errors.New("a range goes from the lower address to the higher one, of the same kind")
		}
		span := new(big.Int).Sub(new(big.Int).SetBytes(b.AsSlice()), new(big.Int).SetBytes(a.AsSlice()))
		if span.Cmp(big.NewInt(MaxAddresses)) >= 0 {
			return nil, fmt.Errorf("too wide: at most %d addresses in one scan", MaxAddresses)
		}
		var out []netip.Addr
		for x := a; ; x = x.Next() {
			out = append(out, x)
			if x == b {
				break
			}
		}
		return out, nil
	}
	a, err := netip.ParseAddr(strings.Trim(f, "[]"))
	if err != nil {
		return nil, errors.New("not an address, a prefix or a range (DNS names are not scanned)")
	}
	if a.Zone() != "" {
		return nil, errors.New("an address with a zone is link-local")
	}
	return []netip.Addr{a.Unmap()}, nil
}
