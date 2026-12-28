package fleet

import "testing"

func TestRoleOfModel(t *testing.T) {
	for model, want := range map[string]string{
		"CRS326-24G-2S+": "switch", "CSS610-8G-2S+": "switch", "netPower 16P": "switch",
		"cAP ac": "ap", "RBcAPGi-5acD2nD": "ap", "wAP ax": "ap",
		"CCR2004-16G-2S+": "router", "hAP ax^3": "router", "RB4011iGS+5HacQ2HnD": "router", "CHR": "router",
		"Chateau LTE6 ax": "router", "mAP lite": "router", "": "router",
	} {
		m := model
		if got := RoleOfModel(&m); got != want {
			t.Errorf("%q: %s, want %s", model, got, want)
		}
	}
	if RoleOfModel(nil) != "router" {
		t.Error("a model not read yet is not a router")
	}
}
