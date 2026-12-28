package fleet

import (
	"strings"
	"testing"
)

// Queue 24: an edit is logged as old → new; secrets only as changed.
func TestDeviceChanges(t *testing.T) {
	s1, s2 := int64(1), int64(2)
	name := func(id *int64) string {
		if id == nil {
			return ""
		}
		return map[int64]string{1: "HQ", 2: "East"}[*id]
	}
	a := &Device{Name: "gw", Host: "192.0.2.1", SiteID: &s1, SSHPort: 22, Tags: []string{"core"}, Notes: ptr("old note")}
	b := &Device{Name: "gw", Host: "192.0.2.9", SiteID: &s2, SSHPort: 2222, Tags: []string{"core", "edge"}, Notes: ptr(strings.Repeat("x", 80))}
	pw, comm := "secret-pass", ""
	got := DeviceChanges(a, b, DeviceInput{Password: &pw, SNMPCommunity: &comm}, name)
	for _, want := range []string{"host: 192.0.2.1 → 192.0.2.9", "site: HQ → East", "SSH port: 22 → 2222", "tags: core → core, edge",
		"notes: old note → " + strings.Repeat("x", 59) + "…", "password changed", "SNMP community removed"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in %q", want, got)
		}
	}
	if strings.Contains(got, "name:") || strings.Contains(got, "secret-pass") {
		t.Errorf("unchanged field or a secret in %q", got)
	}
	if DeviceChanges(a, a, DeviceInput{}, name) != "" {
		t.Error("no change, no text")
	}
	loc := "Kyiv"
	if got := SiteChanges(&Site{Name: "HQ"}, &Site{Name: "HQ", Location: &loc}); got != "location: – → Kyiv" {
		t.Errorf("site: %q", got)
	}
}
