package poller

import (
	"slices"
	"strings"
	"testing"

	"mayak/internal/routeros"
)

func TestAreasOf(t *testing.T) {
	if got := AreasOf(nil); !slices.Equal(got, ConfigAreaNames) {
		t.Fatalf("nothing polled yet: every area, got %v", got)
	}
	got := AreasOf([]string{"ether", "vlan"})
	if slices.Contains(got, "wireguard") || slices.Contains(got, "bridge") || !slices.Contains(got, "dhcp") || !slices.Contains(got, "firewall") {
		t.Fatalf("no wg, no bridge: %v", got)
	}
	got = AreasOf([]string{"ether", "wg", "Bridge"})
	if !slices.Contains(got, "wireguard") || !slices.Contains(got, "bridge") || len(got) != len(ConfigAreaNames) {
		t.Fatalf("wg and bridge: %v", got)
	}
}

func TestFastTrackWarning(t *testing.T) {
	filter := ConfigTable{Name: "Filter", Rows: []routeros.Record{
		{"chain": "forward", "action": "accept"},
		{"chain": "forward", "action": "fasttrack-connection", "disabled": "true"},
		{"chain": "forward", "action": "fasttrack-connection"},
	}}
	mangle := ConfigTable{Name: "Mangle", Rows: []routeros.Record{{"action": "mark-routing"}, {"action": "mark-packet", "disabled": "true"}}}
	out := finishArea("firewall", []ConfigTable{filter, {Name: "NAT"}, mangle})
	w := out[0].Warning
	if !strings.Contains(w, "rule #2)") || strings.Contains(w, "#1") || !strings.Contains(w, "1 enabled mangle rule") {
		t.Fatalf("warning: %q", w)
	}
	off := ConfigTable{Name: "Filter", Rows: []routeros.Record{{"action": "fasttrack-connection", "disabled": "true"}}}
	if w := finishArea("firewall", []ConfigTable{off})[0].Warning; w != "" {
		t.Fatalf("only a disabled rule: %q", w)
	}
}
