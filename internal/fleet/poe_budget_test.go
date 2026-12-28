package fleet

import (
	"math"
	"strings"
	"testing"
)

func poePort(name string, w float64) Interface { return Interface{Name: name, PoeWatts: &w} }
func ptr[T any](v T) *T                        { return &v }

// SPEC M4.2: the ceiling from the model's product page, or from the device's
// own budget; groups; the voltage the total depends on; the warnings.
func TestPoEBudget(t *testing.T) {
	if PoEFor(ptr("RB5009UPr+S+IN"), nil, nil, nil, []Interface{{Name: "ether1"}}) != nil {
		t.Fatal("no PoE, no budget: no card")
	}
	b := PoEFor(ptr("RB5009UPr+S+IN"), ptr(48.0), nil, nil, []Interface{poePort("ether2", 20), poePort("ether3", 100)})
	if b.Delivered != 120 || b.Ports != 2 || *b.Ceiling != 130 || b.From != "model" || *b.PortW != 25 || !strings.Contains(b.Warning, "near the budget: 92%") {
		t.Fatalf("rb5009: %+v", b)
	}
	b = PoEFor(ptr("CRS328-24P-4S+RM"), nil, nil, nil, []Interface{poePort("ether1", 100), poePort("ether8", 60), poePort("ether9", 10)})
	if *b.Ceiling != 450 || len(b.Groups) != 3 || b.Groups[0].Delivered != 160 || b.Groups[1].Delivered != 10 || !strings.Contains(b.Warning, "ether1–ether8 over its 150 W") {
		t.Fatalf("crs328: %+v", b)
	}
	b = PoEFor(ptr("CRS112-8P-4S-IN"), ptr(24.0), nil, nil, []Interface{poePort("ether1", 10)})
	if math.Abs(*b.Ceiling-67.2) > 1e-9 || b.Warning != "" {
		t.Fatalf("crs112 at 24 V: %+v", b)
	}
	b = PoEFor(ptr("CRS112-8P-4S-IN"), ptr(53.0), nil, nil, []Interface{poePort("ether1", 10)})
	if math.Abs(*b.Ceiling-74.2) > 1e-9 {
		t.Fatalf("crs112 at 53 V: %+v", b)
	}
	b = PoEFor(ptr("CRS112-8P-4S-IN"), ptr(40.0), nil, nil, []Interface{poePort("ether1", 10)})
	if b.Ceiling != nil || !strings.Contains(b.Warning, "18–30 V or 48–57 V") {
		t.Fatalf("crs112 at 40 V: %+v", b)
	}
	b = PoEFor(ptr("RB5009UPr+S+IN"), ptr(12.0), nil, nil, []Interface{poePort("ether2", 5)})
	if !strings.Contains(b.Warning, "below the 24 V") {
		t.Fatalf("low voltage: %+v", b)
	}
	// the device's own supply wins over the model; an unknown model has only it
	b = PoEFor(ptr("RB5009UPr+S+IN"), ptr(48.0), ptr(60.0), nil, []Interface{poePort("ether2", 70)})
	if *b.Ceiling != 60 || b.From != "device" || !strings.Contains(b.Warning, "over the budget") {
		t.Fatalf("set: %+v", b)
	}
	b = PoEFor(ptr("hAP ax^2"), nil, nil, nil, []Interface{poePort("ether1", 3)})
	if b.Ceiling != nil || b.From != "" || b.Warning != "" {
		t.Fatalf("unknown model: %+v", b)
	}
}

// Queue 19: more models; a board-name without the product code's suffix;
// limits given in amperes, at the input voltage.
func TestPoEModelsByBoardName(t *testing.T) {
	for board, want := range map[string]string{
		"RB5009UPr+S+": "https://mikrotik.com/product/rb5009upr_s_in", "CRS328-24P-4S+": "https://mikrotik.com/product/crs328_24p_4s_rm",
		"CRS112-8P-4S": "https://mikrotik.com/product/crs112_8p_4s_in", "RB4011iGS+": "https://mikrotik.com/product/rb4011igs_rm",
		"L009UiGS": "https://mikrotik.com/product/l009uigs_rm", "crs354-48p-4s+2q+": "https://mikrotik.com/product/crs354_48p_4s_2q_rm",
	} {
		if m, ok := modelOf(board); !ok || m.Source != want {
			t.Errorf("%s: %v %s", board, ok, m.Source)
		}
	}
	for _, board := range []string{"RB5009UG+S+", "CRS326-24G-2S+", "", "IN"} {
		if _, ok := modelOf(board); ok {
			t.Errorf("%q matched a model", board)
		}
	}
	// hEX PoE lite at 24 V: 2 A total = 48 W, 1 A a port = 24 W
	b := PoEFor(ptr("RB750UPr2"), ptr(24.0), nil, nil, []Interface{poePort("ether2", 30), poePort("ether3", 15)})
	if *b.Ceiling != 48 || *b.PortW != 24 || !strings.Contains(b.Warning, "ether2 draws 30.0 W, over the 24.0 W a port") || !strings.Contains(b.Warning, "near the budget") {
		t.Fatalf("hex poe lite: %+v %s", b, b.Warning)
	}
	// hEX PoE at 53 V: 450 mA a port = 23.85 W, no total stated
	b = PoEFor(ptr("RB960PGS"), ptr(53.0), nil, nil, []Interface{poePort("ether2", 5)})
	if b.Ceiling != nil || math.Abs(*b.PortW-23.85) > 1e-9 || b.Warning != "" {
		t.Fatalf("hex poe: %+v", b)
	}
	// between 30 and 48 V: the smaller per-port limit
	b = PoEFor(ptr("RB4011iGS+"), ptr(36.0), nil, nil, []Interface{poePort("ether10", 5)})
	if math.Abs(*b.PortW-0.42*36) > 1e-9 || math.Abs(*b.Ceiling-0.6*36) > 1e-9 {
		t.Fatalf("rb4011 at 36 V: %+v", b)
	}
	b = PoEFor(ptr("CRS354-48P-4S+2Q+"), ptr(53.0), nil, nil, []Interface{poePort("ether1", 10)})
	if *b.Ceiling != 700 || math.Abs(*b.PortW-0.57*53) > 1e-9 {
		t.Fatalf("crs354: %+v", b)
	}
}

// Queue 22: the budget from the MikroTik supply the device runs on — its
// watts less the model's own use, never above the model; CRS320 with one or
// two built-in supplies; a supply whose voltage the model does not take.
func TestPoEFromPowerSupply(t *testing.T) {
	// RB5009 on a 48V2A96W: 96 − 16 = 80 W, below the model's 130 W
	b := PoEFor(ptr("RB5009UPr+S+IN"), nil, nil, ptr("48V2A96W"), []Interface{poePort("ether2", 10)})
	if *b.Ceiling != 80 || b.From != "psu" || b.PSU != "48V2A96W" || !strings.Contains(b.Note, "less the model's own 16 W") || len(b.PSUs) != len(PSUs) {
		t.Fatalf("rb5009 + 48V2A96W: %+v", b)
	}
	// on a 250 W supply the model's 130 W stays the ceiling
	b = PoEFor(ptr("RB5009UPr+S+IN"), ptr(53.0), nil, ptr("MTP250-53V47-OD"), []Interface{poePort("ether2", 10)})
	if *b.Ceiling != 130 || b.From != "model" || !strings.Contains(b.Note, "model's 130 W is lower") {
		t.Fatalf("rb5009 + 250 W: %+v", b)
	}
	// hEX PoE lite takes 8–30 V: a 48 V supply is warned; no reading yet: the adapter's 24 V
	b = PoEFor(ptr("RB750UPr2"), nil, nil, ptr("48POW"), []Interface{poePort("ether2", 5)})
	if !strings.Contains(b.Warning, "48POW gives 48 V, this model takes 8–30 V") {
		t.Fatalf("hex lite + 48POW: %+v", b)
	}
	b = PoEFor(ptr("RB750UPr2"), nil, nil, ptr("24HPOW"), []Interface{poePort("ether2", 5)})
	if *b.Ceiling != 48 || *b.PortW != 24 || b.Warning != "" {
		t.Fatalf("hex lite + 24HPOW: %+v", b) // 2 A × 24 V = 48 W < 60 − 3
	}
	// CRS320: the built-in 600 W unless a second is chosen
	b = PoEFor(ptr("CRS320-8P-8B-4S+"), nil, nil, nil, []Interface{poePort("ether9", 60)})
	if *b.Ceiling != 564 || b.From != "psu" || b.PSU != "CRS320 built-in" || len(b.PSUs) != 2 {
		t.Fatalf("crs320 one supply: %+v", b)
	}
	b = PoEFor(ptr("CRS320-8P-8B-4S+"), nil, nil, ptr("CRS320 built-in + G1317-0600W"), []Interface{poePort("ether9", 60)})
	if *b.Ceiling != 963 || b.From != "model" {
		t.Fatalf("crs320 two supplies: %+v", b)
	}
	// an AC switch offers no adapters; an adapter for it is warned, the model kept
	b = PoEFor(ptr("CRS328-24P-4S+RM"), nil, nil, ptr("24HPOW"), []Interface{poePort("ether1", 10)})
	if len(b.PSUs) != 0 || *b.Ceiling != 450 || !strings.Contains(b.Warning, "not a supply for this model") {
		t.Fatalf("crs328 + adapter: %+v", b)
	}
	// watts set by hand win over a supply
	b = PoEFor(ptr("RB5009UPr+S+IN"), nil, ptr(50.0), ptr("48V2A96W"), []Interface{poePort("ether2", 10)})
	if *b.Ceiling != 50 || b.From != "device" || b.PSU != "" {
		t.Fatalf("hand set: %+v", b)
	}
	// an unknown model: the adapter's watts, own use included
	b = PoEFor(ptr("RB9999"), nil, nil, ptr("24HPOW"), nil)
	if b == nil || *b.Ceiling != 60 || !strings.Contains(b.Note, "own use included") {
		t.Fatalf("unknown model: %+v", b)
	}
	if !KnownPSU("48POW") || !KnownPSU("CRS320 built-in") || KnownPSU("48pow") {
		t.Fatal("KnownPSU")
	}
}
