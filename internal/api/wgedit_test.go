package api

import (
	"net/netip"
	"strings"
	"testing"

	"mayak/internal/fleet"
	"mayak/internal/poller"
	"mayak/internal/routeros"
)

func wgTables(peers ...routeros.Record) []poller.ConfigTable {
	return []poller.ConfigTable{
		{Name: "Interfaces", Rows: []routeros.Record{{"name": "wg", "public-key": "S"}}, Total: 1},
		{Name: "Peers", Rows: peers, Total: len(peers)},
		{Name: "IPv4", Rows: []routeros.Record{{"address": "10.99.0.1/24", "interface": "wg"}}, Total: 1},
	}
}

func way(remote, out string) routeros.WGWay {
	return routeros.WGWay{Remote: netip.MustParseAddr(remote), Out: out}
}

// Queue 139: a peer that carries Mayak is not touched; everything else is.
func TestWGPlan(t *testing.T) {
	peer := func(off bool, ways ...routeros.WGWay) routeros.WGPeerNow {
		return routeros.WGPeerNow{Found: true, HasName: true, Name: "anna", Comment: "anna", Disabled: off, Ways: ways,
			Allowed: []netip.Prefix{netip.MustParsePrefix("10.99.0.2/32")}}
	}
	site := peer(false)
	site.Allowed = append(site.Allowed, netip.MustParsePrefix("10.20.0.0/16"))
	named := peer(false)
	named.Comment = "ticket 7"
	auto := peer(false)
	auto.Name = "peer4"
	tables := wgTables(routeros.Record{"interface": "wg", "public-key": "K", "name": "anna", "allowed-address": "10.99.0.2/32"},
		routeros.Record{"interface": "wg", "public-key": "B", "name": "boris", "allowed-address": "10.99.0.3/32"},
		routeros.Record{"interface": "wg", "public-key": "C", "name": "twin", "allowed-address": "10.99.0.2/32", "disabled": "true"})
	in := func(action string) wgEditInput {
		return wgEditInput{Interface: "wg", PublicKey: "K", Action: action}
	}
	change := func(name, a4, a6 *string) wgEditInput {
		x := in("change")
		x.Name, x.Address4, x.Address6 = name, a4, a6
		return x
	}
	own := way("10.99.0.2", "wg")
	for _, c := range []struct {
		what  string
		in    wgEditInput
		peer  routeros.WGPeerNow
		want  string // in the refusal, or in the commands
		no    bool
		timer bool
	}{
		{"off", in("disable"), peer(false, way("192.0.2.9", "ether1")), "disabled=yes", false, true},
		{"off, Mayak in the tunnel", in("disable"), peer(false, own), wgOwnWay, true, false},
		{"off, Mayak through another client of it", in("disable"), peer(false, way("10.99.0.3", "wg")), "disabled=yes", false, true},
		{"delete, one of two connections in the tunnel", in("delete"), peer(false, way("192.0.2.9", "ether1"), own), wgOwnWay, true, false},
		{"delete one that is off", in("delete"), peer(true, own), "", false, false},
		{"off twice", in("disable"), peer(true), "off already", true, false},
		{"on", in("enable"), peer(true, way("192.0.2.9", "ether1")), "disabled=no", false, true},
		{"on, would take Mayak's way over", in("enable"), peer(true, own), wgOwnWay, true, false},
		{"on twice", in("enable"), peer(false), "on already", true, false},
		{"a name only, even of Mayak's own tunnel", change(strp("Anna, laptop"), nil, nil), peer(false, own), `name=\"Anna, laptop\"`, false, false},
		{"a name taken", change(strp("Boris"), nil, nil), peer(false), "a client with this name", true, false},
		{"an address", change(nil, strp("10.99.0.9"), nil), peer(false), "allowed-address=10.99.0.9/32", false, true},
		{"an address taken", change(nil, strp("10.99.0.3"), nil), peer(false), "another client has this address: 10.99.0.3", true, false},
		{"an address of another network", change(nil, strp("10.98.0.3"), nil), peer(false), "not in a network of this WireGuard interface", true, false},
		{"an address, Mayak in the tunnel", change(nil, strp("10.99.0.9"), nil), peer(false, own), wgOwnWay, true, false},
		{"no address left", change(nil, strp(""), nil), peer(false), "needs an address", true, false},
		{"networks behind it", change(nil, strp("10.99.0.9"), nil), site, "routed through it", true, false},
		{"a name for one with networks", change(strp("office 2"), nil, nil), site, "10.20.0.0/16", false, false},
		{"nothing", change(strp("anna"), strp("10.99.0.2"), nil), peer(false), "nothing to change", true, false},
		{"gone", in("disable"), routeros.WGPeerNow{}, wgRefusals["gone"], true, false},
	} {
		plan, status, why := wgPlan(&c.in, c.peer, tables)
		if (why != "") != c.no || c.no && status != 409 || !strings.Contains(why+plan.do, c.want) || (plan.undo != "") != c.timer {
			t.Errorf("%s: status %d %q, do %q, undo %q", c.what, status, why, plan.do, plan.undo)
		}
	}
	// a comment that says something else is no name: it stays
	x := change(strp("new"), nil, nil)
	if plan, _, _ := wgPlan(&x, named, tables); !strings.Contains(plan.do, `:local c "ticket 7"`) || plan.name != "anna" {
		t.Errorf("%q %s", plan.name, plan.do)
	}
	if plan, _, _ := wgPlan(&x, auto, tables); !strings.Contains(plan.do, `:local c "new"`) || plan.name != "anna" {
		t.Errorf("%q %s", plan.name, plan.do)
	}
	// switched on beside another that has its address by now
	tables[1].Rows[2]["disabled"] = "false"
	y := in("enable")
	if _, _, why := wgPlan(&y, peer(true), tables); !strings.Contains(why, "another client has this address: 10.99.0.2") {
		t.Errorf("%q", why)
	}
}

// What needs no undo timer: only a way no tunnel can lie under.
func TestWGSurely(t *testing.T) {
	list := func(kinds ...string) (out []fleet.Interface) {
		for i := 0; i < len(kinds); i += 2 {
			out = append(out, fleet.Interface{Name: kinds[i], Type: &kinds[i+1]})
		}
		return out
	}
	plain := list("ether1", "ether", "lan", "bridge", "wg", "wg", "pppoe-out1", "pppoe-out")
	eoip := append(list("tun", "eoip"), plain...)
	for _, c := range []struct {
		what string
		ways []routeros.WGWay
		on   []fleet.Interface
		want bool
	}{
		{"not known", nil, plain, false},
		{"a cable", []routeros.WGWay{way("192.0.2.9", "ether1")}, plain, true},
		{"the provider", []routeros.WGWay{way("192.0.2.9", "pppoe-out1")}, eoip, true},
		{"a bridge", []routeros.WGWay{way("192.0.2.9", "lan")}, plain, true},
		{"a bridge that may hold a tunnel", []routeros.WGWay{way("192.0.2.9", "lan")}, eoip, false},
		{"another tunnel", []routeros.WGWay{way("192.0.2.9", "tun")}, eoip, false},
		{"the interface itself", []routeros.WGWay{way("10.99.0.3", "wg")}, plain, false},
		{"one of two not known", []routeros.WGWay{way("192.0.2.9", "ether1"), {Out: "ether1"}}, plain, false},
		{"an interface not read", []routeros.WGWay{way("192.0.2.9", "ether7")}, plain, false},
	} {
		if got := wgSurely(c.ways, c.on); got != c.want {
			t.Errorf("%s: %v", c.what, got)
		}
	}
}

func strp(s string) *string { return &s }
