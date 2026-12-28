package fleet

// PoE budget (SPEC M4.2): what a device delivers over PoE against what it
// can. The ceiling is the device's own budget when one is set (its power
// supply, in watts), else the model's from MikroTik's product pages; a
// model whose total depends on the input voltage gets it from the voltage
// as last read. Only what Mayak shows: nothing is sent to the router.

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"mayak/internal/auth"
)

// poeModel: one model's PoE-out limits as MikroTik's product page states
// them (read 2026-12-18). A total in amperes depends on the input voltage:
// Low* below 30 V, High* from 48 V; between them PoE-out is not specified.
type poeModel struct {
	TotalW              float64 // total output, W (0: given in A)
	LowA, HighA         float64 // total output current at 18–28/30 V and 48–57 V
	TotalA              float64 // "Max total out (A)" at any input voltage (the ports pass the input on)
	PortW               float64 // per port, W (0: not stated)
	PortLowA, PortHighA float64 // per-port current limit at low (< 30 V) and high (>= 48 V) input
	MinV                float64 // lowest input voltage the page gives for PoE-out
	MaxV                float64 // highest DC input voltage (0: not checked)
	OwnW                float64 // "Max power consumption without attachments", W (0: not stated)
	PSUs                []PSU   // built-in supplies to choose from (the first is what ships); nil: an external adapter
	Groups              []poeGroup
	Source, Comment     string
}

type poeGroup struct {
	From, To int // ether numbers, inclusive
	W        float64
}

var poeModels = map[string]poeModel{
	// "All the ports combined are limited to 130W"; "Each PoE-out port can supply up to 25W"; 24-57 V
	"RB5009UPr+S+IN": {TotalW: 130, PortW: 25, MinV: 24, MaxV: 57, OwnW: 16, Source: "https://mikrotik.com/product/rb5009upr_s_in"},
	// "guaranteed 450 W (3x150 W per every 8 Ethernet ports)"; "Each port can provide up to 30 W"; AC input
	"CRS328-24P-4S+RM": {TotalW: 450, PortW: 30, OwnW: 44, Groups: []poeGroup{{1, 8, 150}, {9, 16, 150}, {17, 24, 150}},
		Source: "https://mikrotik.com/product/crs328_24p_4s_rm"},
	// "Total limit is 2.8A@24V and 1.4A@48-57V"; DC 18-28 V / 48-57 V
	"CRS112-8P-4S-IN": {LowA: 2.8, HighA: 1.4, MinV: 18, MaxV: 57, OwnW: 10, Source: "https://mikrotik.com/product/crs112_8p_4s_in"},
	// read 2026-12-18; "PoE-Out current limit" per port, "Max total out (A)" / "Total output power"
	"RB960PGS":            {PortLowA: 1, PortHighA: 0.45, MinV: 12, MaxV: 57, OwnW: 6, Source: "https://mikrotik.com/product/RB960PGS"},                     // hEX PoE: no total stated
	"RB960PGS-PB":         {PortLowA: 1, PortHighA: 0.45, TotalA: 2, MinV: 12, MaxV: 57, OwnW: 6, Source: "https://mikrotik.com/product/RB960PGS-PB"},       // PowerBox Pro
	"RB750UPr2":           {PortLowA: 1, TotalA: 2, MinV: 8, MaxV: 30, OwnW: 3, Source: "https://mikrotik.com/product/RB750UPr2"},                           // hEX PoE lite, 8–30 V
	"RB4011iGS+RM":        {PortLowA: 0.6, PortHighA: 0.42, TotalA: 0.6, MinV: 12, MaxV: 57, OwnW: 18, Source: "https://mikrotik.com/product/rb4011igs_rm"}, // ether10
	"L009UiGS-RM":         {PortLowA: 1, PortHighA: 0.45, TotalA: 1, MinV: 24, MaxV: 56, OwnW: 8, Source: "https://mikrotik.com/product/l009uigs_rm"},       // ether8
	"RB962UiGS-5HacT2HnT": {PortLowA: 0.7, PortHighA: 0.35, TotalA: 0.7, MinV: 11, MaxV: 57, Source: "https://mikrotik.com/product/RB962UiGS-5HacT2HnT"},    // hAP ac, ether5
	// "comes with a reliable 600 W power supply", a slot for a second (1150 W); 963 W PoE total; 36 W own
	"CRS320-8P-8B-4S+RM": {TotalW: 963, OwnW: 36, PSUs: []PSU{{Name: "CRS320 built-in", W: 600}, {Name: "CRS320 built-in + G1317-0600W", W: 1150}},
		Source: "https://mikrotik.com/product/crs320_8p_8b_4s_rm"},
	"CRS354-48P-4S+2Q+RM": {TotalW: 700, PortLowA: 1, PortHighA: 0.57, OwnW: 85, Source: "https://mikrotik.com/product/crs354_48p_4s_2q_rm"}, // "27A at 26V OR 13.2A at 53V", 700 W
}

// PSU: a MikroTik power supply (SPEC M4.2, queue 22). V is 0 for a built-in
// one of a switch (it does not set the PoE voltage).
type PSU struct {
	Name string  `json:"name"`
	V    float64 `json:"v,omitempty"`
	W    float64 `json:"w"`
}

// PSUs: MikroTik's DC adapters for routers with PoE-out, from its
// accessories catalogue (read 2026-12-18), smallest first.
var PSUs = []PSU{
	{Name: "18POW", V: 24, W: 19.2},            // 24 V 0.8 A
	{Name: "SAW30-240-1200GA", V: 24, W: 28.8}, // 24 V 1.2 A
	{Name: "SAW36-240-1500", V: 24, W: 36},     // 24 V 1.5 A
	{Name: "MT48-480095-11DG", V: 48, W: 45.6}, // 48 V 0.95 A
	{Name: "MT48-570080-11DG", V: 57, W: 45.6}, // 57 V 0.8 A
	{Name: "24HPOW", V: 24, W: 60},             // 24 V 2.5 A
	{Name: "48POW", V: 48, W: 70},              // 48 V 1.46 A 70 W
	{Name: "48V2A96W", V: 48, W: 96},           // 48 V 2 A 96 W
	{Name: "MTP250-26V94-OD", V: 26, W: 250},   // outdoor 26 V 250 W
	{Name: "MTP250-53V47-OD", V: 53, W: 250},   // outdoor 53 V 250 W
}

// PSUSource: where the adapters' figures come from.
const PSUSource = "https://mikrotik.com/products/group/accessories"

// psuOptions: the supplies a device of this model can run on.
func psuOptions(m poeModel, known bool) []PSU {
	if known && m.PSUs != nil {
		return m.PSUs
	}
	if known && m.MaxV == 0 && m.MinV == 0 {
		return []PSU{} // an AC switch with its own supply
	}
	return PSUs
}

// KnownPSU: whether a name is one of the supplies Mayak knows.
func KnownPSU(name string) bool {
	for _, p := range PSUs {
		if p.Name == name {
			return true
		}
	}
	for _, m := range poeModels {
		for _, p := range m.PSUs {
			if p.Name == name {
				return true
			}
		}
	}
	return false
}

// boardKey: a model name as RouterOS's board-name gives it — the product
// code without its trailing IN, RM or OUT (a real Chateau reports
// S53UG+5HaxD2HaxD, its product code has a suffix more), any case.
func boardKey(s string) string {
	s = strings.ToUpper(strings.TrimSpace(s))
	for _, suf := range []string{"IN", "RM", "OUT"} {
		if strings.HasSuffix(s, suf) && len(s) > len(suf) {
			if c := s[len(s)-len(suf)-1]; c == '+' || c == '-' {
				s = s[:len(s)-len(suf)]
				break
			}
		}
	}
	return strings.TrimSuffix(s, "-")
}

// modelOf: the model's PoE figures by the device's board-name.
func modelOf(board string) (poeModel, bool) {
	if m, ok := poeModels[strings.TrimSpace(board)]; ok {
		return m, true
	}
	k := boardKey(board)
	for name, m := range poeModels {
		if boardKey(name) == k {
			return m, true
		}
	}
	return poeModel{}, false
}

// PoEGroup is the draw of one group of ports against its own ceiling.
type PoEGroup struct {
	Ports     string  `json:"ports"` // e.g. "ether1–ether8"
	Delivered float64 `json:"delivered"`
	Ceiling   float64 `json:"ceiling"`
}

// PoEBudget is the PoE card of a device page.
type PoEBudget struct {
	Delivered float64    `json:"delivered"` // W, the sum of the ports' draw as last read
	Ports     int        `json:"ports"`     // ports delivering power
	Ceiling   *float64   `json:"ceiling"`   // W; null: not known (set one on the device)
	From      string     `json:"from"`      // "device" (set by hand), "model", or "" (none)
	PortW     *float64   `json:"portW"`     // per-port limit of the model, W
	Groups    []PoEGroup `json:"groups"`    // per-group ceilings of the model
	Warning   string     `json:"warning"`   // low input voltage, over or near the ceiling; "" = none
	Source    string     `json:"source"`    // where the model's figures come from
	SetW      *float64   `json:"setW"`      // the device's own budget, W; null: none
	PSU       string     `json:"psu"`       // the supply the ceiling is from ("" = none)
	PSUs      []PSU      `json:"psus"`      // the supplies that can be chosen for this model
	Note      string     `json:"note"`      // how a supply's ceiling was worked out
}

func etherNumber(name string) (int, bool) {
	n, err := strconv.Atoi(strings.TrimPrefix(name, "ether"))
	return n, err == nil && strings.HasPrefix(name, "ether")
}

// PoEFor builds the PoE card; nil when no port delivers power and no budget
// is set. psu: the MikroTik supply chosen for the device (nil: none).
func PoEFor(board *string, voltage *float64, setW *float64, psu *string, ifaces []Interface) *PoEBudget {
	b := &PoEBudget{SetW: setW, Groups: []PoEGroup{}}
	draw := map[int]float64{}
	for _, i := range ifaces {
		if i.PoeWatts != nil && *i.PoeWatts > 0 {
			b.Delivered += *i.PoeWatts
			b.Ports++
			if n, ok := etherNumber(i.Name); ok {
				draw[n] += *i.PoeWatts
			}
		}
	}
	if b.Ports == 0 && setW == nil && psu == nil {
		return nil
	}
	m, known := poeModel{}, false
	if board != nil {
		m, known = modelOf(*board)
	}
	b.PSUs = psuOptions(m, known)
	var supply *PSU
	if setW == nil {
		for i := range b.PSUs {
			if psu != nil && b.PSUs[i].Name == *psu {
				supply = &b.PSUs[i]
			}
		}
		if supply == nil && psu == nil && known && len(m.PSUs) > 0 {
			supply = &m.PSUs[0] // a built-in supply: the one that ships
		}
	}
	if voltage == nil && supply != nil && supply.V > 0 {
		v := supply.V // no reading yet: the adapter's voltage is what the ports pass on
		voltage = &v
	}
	if known {
		b.Source = m.Source
		if m.PortW > 0 {
			pw := m.PortW
			b.PortW = &pw
		} else if voltage != nil && (m.PortLowA > 0 || m.PortHighA > 0) {
			// a current limit: watts at the input voltage (the ports pass it on);
			// between 30 and 48 V the smaller one, as neither is stated there
			v, a := *voltage, m.PortLowA
			if v >= 30 && m.PortHighA > 0 && (v >= 48 || m.PortHighA < a) {
				a = m.PortHighA
			}
			if a > 0 {
				pw := a * v
				b.PortW = &pw
			}
		}
		for _, g := range m.Groups {
			pg := PoEGroup{Ports: fmt.Sprintf("ether%d–ether%d", g.From, g.To), Ceiling: g.W}
			for n, w := range draw {
				if n >= g.From && n <= g.To {
					pg.Delivered += w
				}
			}
			b.Groups = append(b.Groups, pg)
		}
	}
	var warn []string
	if psu != nil && setW == nil && supply == nil {
		warn = append(warn, fmt.Sprintf("%s is not a supply for this model", *psu))
	}
	switch {
	case setW != nil:
		c := *setW
		b.Ceiling, b.From = &c, "device"
	case known && m.TotalW > 0:
		c := m.TotalW
		b.Ceiling, b.From = &c, "model"
	case known && voltage != nil && m.TotalA > 0:
		c := m.TotalA * *voltage
		b.Ceiling, b.From = &c, "model"
	case known && voltage != nil:
		v := *voltage
		switch {
		case v >= 48 && m.HighA > 0:
			c := m.HighA * v
			b.Ceiling, b.From = &c, "model"
		case v >= m.MinV && v <= 30 && m.LowA > 0:
			c := m.LowA * v
			b.Ceiling, b.From = &c, "model"
		}
	}
	if supply != nil {
		// the supply feeds the device too: its watts less the model's own use,
		// and never above what the model can put out
		c := supply.W - m.OwnW
		if m.OwnW > 0 {
			b.Note = fmt.Sprintf("%s: %.0f W less the model's own %.0f W", supply.Name, supply.W, m.OwnW)
		} else {
			b.Note = fmt.Sprintf("%s: %.0f W, the device's own use included (not stated for this model)", supply.Name, supply.W)
		}
		if b.Ceiling == nil || c < *b.Ceiling {
			b.Ceiling, b.From = &c, "psu"
		} else {
			b.Note += fmt.Sprintf("; the model's %.0f W is lower", *b.Ceiling)
		}
		b.PSU = supply.Name
		if supply.V > 0 && m.MaxV > 0 && (supply.V > m.MaxV || supply.V < m.MinV) {
			warn = append(warn, fmt.Sprintf("%s gives %.0f V, this model takes %.0f–%.0f V", supply.Name, supply.V, m.MinV, m.MaxV))
		}
	}
	if known && voltage != nil && m.MinV > 0 && *voltage < m.MinV {
		warn = append(warn, fmt.Sprintf("input %.1f V is below the %.0f V this model needs for PoE-out", *voltage, m.MinV))
	} else if known && voltage != nil && m.LowA > 0 && *voltage > 30 && *voltage < 48 {
		warn = append(warn, fmt.Sprintf("input %.1f V: PoE-out is specified for 18–30 V or 48–57 V only", *voltage))
	}
	if b.Ceiling != nil && *b.Ceiling > 0 {
		switch pct := b.Delivered / *b.Ceiling * 100; {
		case pct > 100:
			warn = append(warn, fmt.Sprintf("over the budget: %.0f%%", pct))
		case pct >= 90:
			warn = append(warn, fmt.Sprintf("near the budget: %.0f%%", pct))
		}
	}
	if b.PortW != nil {
		for _, i := range ifaces {
			if i.PoeWatts != nil && *i.PoeWatts > *b.PortW*1.02 {
				warn = append(warn, fmt.Sprintf("%s draws %.1f W, over the %.1f W a port", i.Name, *i.PoeWatts, *b.PortW))
			}
		}
	}
	for _, g := range b.Groups {
		if g.Delivered > g.Ceiling {
			warn = append(warn, fmt.Sprintf("%s over its %.0f W", g.Ports, g.Ceiling))
		}
	}
	b.Warning = strings.Join(warn, "; ")
	return b
}

// SetPoEBudget sets a device's own PoE budget: watts by hand, or the
// MikroTik supply it runs on, or neither (nil, nil: the model's).
func (s *Store) SetPoEBudget(ctx context.Context, u *auth.User, id int64, watts *float64, psu *string) error {
	if _, err := s.GetDevice(ctx, u, id); err != nil {
		return err
	}
	if watts != nil && psu != nil {
		return fail(ErrInvalid, "watts or psu, not both")
	}
	if watts != nil && (*watts <= 0 || *watts > 10000) {
		return fail(ErrInvalid, "watts: more than 0 and at most 10000, or null for the model's")
	}
	if psu != nil && !KnownPSU(*psu) {
		return fail(ErrInvalid, "psu: not a MikroTik power supply Mayak knows")
	}
	_, err := s.DB.ExecContext(ctx, "UPDATE devices SET poe_budget_w=?, poe_psu=?, updated_at="+nowMs+" WHERE id=?", watts, psu, id)
	return err
}
