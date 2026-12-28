package wgclient

import (
	"crypto/ecdh"
	"encoding/base64"
	"net/netip"
	"strings"
	"testing"
)

func pfx(list ...string) (out []netip.Prefix) {
	for _, s := range list {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

func TestKeysMatch(t *testing.T) {
	priv, pub, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := base64.StdEncoding.DecodeString(priv)
	k, err := ecdh.X25519().NewPrivateKey(b)
	if err != nil || base64.StdEncoding.EncodeToString(k.PublicKey().Bytes()) != pub || b[0]&7 != 0 || b[31]&192 != 64 {
		t.Errorf("%v: not a pair of WireGuard keys", err)
	}
	if again, _, _ := NewKey(); again == priv {
		t.Error("the same key twice")
	}
}

func TestFreeAddress(t *testing.T) {
	for _, c := range []struct {
		own, peers []string
		four, six  string
	}{
		{[]string{"10.99.0.1/24", "fd99::1/64", "fe80::1/64"}, []string{"10.99.0.2/32", "10.99.0.3/32", "fd99::2/128"}, "10.99.0.4", "fd99::3"},
		{[]string{"10.99.0.1/24"}, nil, "10.99.0.2", ""},
		// a gap is filled; a whole site behind a peer (10.5.0.0/16) and one that may send anything take nothing here
		{[]string{"10.99.0.1/24"}, []string{"10.99.0.2/32", "10.99.0.4/32", "10.5.0.0/16", "0.0.0.0/0", "10.99.0.0/24"}, "10.99.0.3", ""},
		// a peer with a part of the network has all of it
		{[]string{"10.99.0.1/24"}, []string{"10.99.0.0/29"}, "10.99.0.8", ""},
		// the router in the middle, a network of two, a full one
		{[]string{"10.99.0.2/30"}, nil, "10.99.0.1", ""},
		{[]string{"10.99.0.0/31"}, nil, "10.99.0.1", ""},
		{[]string{"10.99.0.1/30"}, []string{"10.99.0.2/32"}, "", ""},
		{[]string{"10.99.0.1/32"}, nil, "", ""},
		{nil, nil, "", ""},
	} {
		i := Interface{Addresses: pfx(c.own...), Peers: pfx(c.peers...)}
		for v4, want := range map[bool]string{true: c.four, false: c.six} {
			got, ok := i.Free(v4)
			if ok != (want != "") || ok && got.String() != want {
				t.Errorf("%v %v: %v %v, want %q", c.own, c.peers, got, ok, want)
			}
		}
	}
	i := Interface{Addresses: pfx("10.99.0.1/24"), Peers: pfx("10.99.0.9/32")}
	for a, why := range map[string]string{"10.99.0.1": "router itself", "10.99.0.0": "network itself", "10.99.0.255": "broadcast", "10.99.1.5": "not in a network", "fd00::1": "not in a network", "10.99.0.9": "another client", "10.99.0.10": ""} {
		if got := i.Taken(netip.MustParseAddr(a)); (got == "") != (why == "") || !strings.Contains(got, why) {
			t.Errorf("%s: %q", a, got)
		}
	}
}

func TestConfig(t *testing.T) {
	c := Config{PrivateKey: "PRIV=", Addresses: []netip.Addr{netip.MustParseAddr("10.99.0.4"), netip.MustParseAddr("fd99::3")}, DNS: []netip.Addr{netip.MustParseAddr("10.99.0.1")},
		ServerKey: "PUB=", Endpoint: "vpn.example.com:13231", Networks: pfx("10.0.0.0/8", "::/0"), Keepalive: 25}
	want := "[Interface]\nPrivateKey = PRIV=\nAddress = 10.99.0.4/32, fd99::3/128\nDNS = 10.99.0.1\n\n[Peer]\nPublicKey = PUB=\nAllowedIPs = 10.0.0.0/8, ::/0\nEndpoint = vpn.example.com:13231\nPersistentKeepalive = 25\n"
	if got := c.String(); got != want {
		t.Errorf("%s", got)
	}
	for in, want := range map[string]string{"vpn.example.com:13231": "vpn.example.com:13231", " 203.0.113.5:1 ": "203.0.113.5:1", "[2001:db8::1]:51820": "[2001:db8::1]:51820",
		"vpn.example.com": "", "a b:1": "", "x:0": "", "x:70000": "", "x:+5": "", "x\nPostUp=calc:5": "", "[fe80::1%eth0]:5": "", ":5": "", "0.0.0.0:5": ""} {
		if got := Endpoint(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
	for in, want := range map[string]string{"anna phone": "anna-phone.conf", "Телефон": "wireguard.conf", "a/../b": "a----b.conf", "a-very-long-name-of-a-laptop": "a-very-long-nam.conf"} {
		if got := FileName(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
	if l, err := List("10.128.0.2/32,fd28::2,10.44.0.0/16", Allowed); err != nil || len(l) != 3 || l[1].String() != "fd28::2/128" {
		t.Error(l, err)
	}
	if _, err := List("10.0.0.0/8, x", netip.ParsePrefix); err == nil {
		t.Error("a list with rubbish read")
	}
	if l, err := List(" 1.1.1.1,9.9.9.9 ", netip.ParseAddr); err != nil || len(l) != 2 {
		t.Error(l, err)
	}
}
