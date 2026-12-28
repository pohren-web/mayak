package poller

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"mayak/internal/routeros"
)

// SPEC M17.1: a big table is counted first and read only when it fits; JSON
// first, as-value when :serialize is refused; secrets dropped.
func TestReadSSH(t *testing.T) {
	var asked []string
	run := func(answers map[string]string) func(string) (string, error) {
		return func(cmd string) (string, error) {
			asked = append(asked, cmd)
			for k, v := range answers {
				if strings.Contains(cmd, k) {
					if v == "ERR" {
						return "", errors.New("bad command name serialize")
					}
					return v, nil
				}
			}
			return "", errors.New("unexpected " + cmd)
		}
	}
	tb := readSSH(run(map[string]string{"count-only": "123456\r\n123456"}), configQuery{name: "Routes", menu: "/ip route", big: true})
	if !tb.Truncated || tb.Total != 123456 || len(tb.Rows) != 0 || len(asked) != 1 {
		t.Fatalf("too big: %+v, asked %v", tb, asked)
	}
	asked = nil
	tb = readSSH(run(map[string]string{"count-only": "1", "serialize": `[{".id":"*1","dst-address":"0.0.0.0/0","comment":"ISP; main"}]`}),
		configQuery{name: "Routes", menu: "/ip route", where: "static or connect", big: true})
	if tb.Total != 1 || tb.Rows[0]["comment"] != "ISP; main" || tb.Note != "only static or connect entries" {
		t.Fatalf("routes: %+v", tb)
	}
	if asked[0] != ":put [/ip route print count-only where static or connect]" || asked[1] != ":put [:serialize to=json [/ip route print as-value where static or connect]]" {
		t.Fatalf("asked %q", asked)
	}
	asked = nil
	tb = readSSH(run(map[string]string{"serialize": "ERR", "print as-value": ".id=*1;interface=wg1;public-key=pub;preshared-key=secret"}),
		configQuery{name: "Peers", menu: "/interface wireguard peers"})
	if tb.Error != "" || len(tb.Rows) != 1 || tb.Rows[0]["public-key"] != "pub" || tb.Rows[0]["preshared-key"] != "" || len(asked) != 2 {
		t.Fatalf("as-value: %+v, asked %v", tb, asked)
	}
}

// M17.7: a list with its members and the firewall rules that name it.
func TestInterfaceLists(t *testing.T) {
	rows := func(r ...routeros.Record) []routeros.Record { return r }
	out := finishArea("interface-lists", []ConfigTable{
		{Name: "Lists", Rows: rows(routeros.Record{"name": "WAN"}, routeros.Record{"name": "LAN"}, routeros.Record{"name": "MGMT"})},
		{Name: "Members", Rows: rows(routeros.Record{"list": "WAN", "interface": "ether1"}, routeros.Record{"list": "WAN", "interface": "lte1"},
			routeros.Record{"list": "LAN", "interface": "bridge", "disabled": "true"})},
		{Name: "Filter", Rows: rows(routeros.Record{"in-interface-list": "WAN"}, routeros.Record{"in-interface-list": "!LAN"})},
		{Name: "NAT", Rows: rows(routeros.Record{"out-interface-list": "WAN"})},
		{Name: "Mangle"}, {Name: "Raw", Error: "refused"},
	})
	if len(out) != 3 || out[0].Name != "Lists" || out[1].Name != "Members" || out[2].Name != "By interface" {
		t.Fatalf("tables: %+v", out)
	}
	got := map[string][2]string{}
	for _, r := range out[0].Rows {
		got[r["name"]] = [2]string{r["members"], r["firewall-rules"]}
	}
	want := map[string][2]string{"WAN": {"ether1,lte1", "2"}, "LAN": {"", "1"}, "MGMT": {"", "0"}}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: %v, want %v", k, got[k], v)
		}
	}
	if out[0].Note != "firewall rules not counted for: Raw" {
		t.Errorf("note %q", out[0].Note)
	}
}

// M17.7: the lists each interface is in, through include and exclude too;
// RouterOS's own lists are noted, a list that includes itself ends.
func TestInterfaceListsByInterface(t *testing.T) {
	rows := func(r ...routeros.Record) []routeros.Record { return r }
	out := finishArea("interface-lists", []ConfigTable{
		{Name: "Lists", Rows: rows(routeros.Record{"name": "WAN"}, routeros.Record{"name": "LAN"},
			routeros.Record{"name": "INSIDE", "include": "LAN,GUEST", "exclude": "IOT"},
			routeros.Record{"name": "GUEST", "include": "INSIDE"}, // a loop
			routeros.Record{"name": "IOT"}, routeros.Record{"name": "EVERY", "include": "all"},
			routeros.Record{"name": "OLD", "disabled": "true"})},
		{Name: "Members", Rows: rows(routeros.Record{"list": "WAN", "interface": "ether1"},
			routeros.Record{"list": "LAN", "interface": "bridge"}, routeros.Record{"list": "LAN", "interface": "vlan20"},
			routeros.Record{"list": "IOT", "interface": "vlan20"}, routeros.Record{"list": "GUEST", "interface": "wifi2"},
			routeros.Record{"list": "OLD", "interface": "ether5"}, routeros.Record{"list": "WAN", "interface": "lte1", "disabled": "true"})},
	})
	by := out[2]
	got := map[string]string{}
	for _, r := range by.Rows {
		got[r["interface"]] = r["lists"]
	}
	want := map[string]string{"ether1": "WAN", "bridge": "GUEST,INSIDE,LAN", "vlan20": "IOT,LAN", "wifi2": "GUEST,INSIDE"}
	if len(got) != len(want) {
		t.Fatalf("by interface: %v", got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: %q, want %q", k, got[k], v)
		}
	}
	if by.Note != "members decided by RouterOS not listed: EVERY includes all" {
		t.Errorf("note %q", by.Note)
	}
	failed := finishArea("interface-lists", []ConfigTable{{Name: "Lists", Rows: rows(routeros.Record{"name": "WAN"})}, {Name: "Members", Error: "refused"}})
	if failed[2].Error == "" || len(failed[2].Rows) != 0 {
		t.Errorf("members not read: %+v", failed[2])
	}
}

// A plain as-value leaves the firewall counters out (CHR 7.24.4) and the
// "stats" print leaves the matchers out (a real RouterOS 7, 2026-12-16):
// both are read and joined by .id; a rule added between the two prints
// shows without counters, and a stats print refused keeps the rules.
func TestReadSSHCounters(t *testing.T) {
	var asked []string
	statsErr := error(nil)
	run := func(cmd string) (string, error) {
		asked = append(asked, cmd)
		if strings.Contains(cmd, " stats ") {
			if statsErr != nil {
				return "", statsErr
			}
			return `[{".id":"*1","chain":"input","action":"drop","bytes":1234,"packets":5}]`, nil
		}
		return `[{".id":"*1","chain":"input","action":"drop","protocol":"tcp","dst-port":23.000000,"in-interface-list":"!LAN"},` +
			`{".id":"*2","chain":"input","action":"accept","protocol":"icmp"}]`, nil
	}
	tb := readSSH(run, configQuery{name: "Filter", menu: "/ip firewall filter", counters: true})
	want := []string{":put [:serialize to=json [/ip firewall filter print as-value]]", ":put [:serialize to=json [/ip firewall filter print stats as-value]]"}
	if !slices.Equal(asked, want) {
		t.Fatalf("asked %q", asked)
	}
	r := tb.Rows[0]
	if r["bytes"] != "1234" || r["packets"] != "5" || r["protocol"] != "tcp" || r["dst-port"] != "23" || r["in-interface-list"] != "!LAN" {
		t.Fatalf("not joined: %+v", r)
	}
	if _, ok := tb.Rows[1]["bytes"]; ok || tb.Rows[1]["protocol"] != "icmp" || tb.Note != "" {
		t.Fatalf("a rule the stats print did not have: %+v (note %q)", tb.Rows[1], tb.Note)
	}
	asked, statsErr = nil, errors.New("no such command")
	tb = readSSH(run, configQuery{name: "Filter", menu: "/ip firewall filter", counters: true})
	if tb.Error != "" || len(tb.Rows) != 2 || tb.Rows[0]["protocol"] != "tcp" || !strings.HasPrefix(tb.Note, "counters not read") {
		t.Fatalf("stats refused: %+v", tb)
	}
}

// M17.1: how full a DHCP pool is; a bridge host named by its DHCP lease.
func TestPoolsAndHostNames(t *testing.T) {
	rows := func(r ...routeros.Record) []routeros.Record { return r }
	out := finishArea("dhcp", []ConfigTable{
		{Name: "Leases", Rows: rows(routeros.Record{"address": "10.0.0.10"}, routeros.Record{"address": "10.0.0.20"}, routeros.Record{"address": "10.0.1.5"})},
		{Name: "Pools", Rows: rows(routeros.Record{"name": "a", "ranges": "10.0.0.10-10.0.0.19,10.0.0.20-10.0.0.29"},
			routeros.Record{"name": "b", "ranges": "10.0.1.0/30"}, routeros.Record{"name": "v6", "ranges": "2001:db8::/64"})},
	})
	p := out[1].Rows
	if p[0]["size"] != "20" || p[0]["used"] != "2 (10%)" || p[1]["size"] != "4" || p[1]["used"] != "0 (0%)" || p[2]["size"] != "" {
		t.Fatalf("pools: %+v", p)
	}
	br := finishArea("bridge", []ConfigTable{
		{Name: "Hosts", Rows: rows(routeros.Record{"mac-address": "02:00:00:AA:00:01"}, routeros.Record{"mac-address": "02:00:00:AA:00:02"})},
		{Name: "Ports"},
		{Name: "Leases", Rows: rows(routeros.Record{"mac-address": "02:00:00:aa:00:01", "host-name": "printer"})},
	})
	if len(br) != 2 || br[0].Rows[0]["dhcp-name"] != "printer" || br[0].Rows[1]["dhcp-name"] != "" {
		t.Fatalf("bridge: %+v", br)
	}
}
