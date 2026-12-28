package vlan

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// model runs the commands of a plan on a State as RouterOS would: the forms
// PlanFor writes and no others. A VLAN in two rows of a bridge is refused, as
// the CHR does ("vlan already added").
type model struct{ s State }

func (m *model) clone() *model {
	c := m.s
	c.Bridges, c.Ports = slices.Clone(c.Bridges), slices.Clone(c.Ports)
	c.Rows = slices.Clone(c.Rows)
	return &model{c}
}

var (
	literal = regexp.MustCompile(`"([^"]*)"`)
	field   = regexp.MustCompile(` (pvid|frame-types|ether-type|vlan-filtering|vlan-ids|tagged|untagged)=(\([^)]*\)|"[^"]*"|[^ \]]+)`)
	nextRow = 100
)

func (m *model) run(cmd string) error {
	head, where, _ := strings.Cut(cmd, "[")
	args := map[string]string{}
	rest := cmd
	if where != "" {
		var find string
		find, rest, _ = strings.Cut(where, "]")
		where = find
	}
	for _, f := range field.FindAllStringSubmatch(rest, -1) {
		args[f[1]] = f[2]
	}
	list := func(k string) []string {
		out := []string{}
		for _, l := range literal.FindAllStringSubmatch(args[k], -1) {
			if l[1] != "" {
				out = append(out, l[1])
			}
		}
		return out
	}
	number := func(k string) int { n, _ := strconv.Atoi(args[k]); return n }
	names := literal.FindAllStringSubmatch(where, -1)
	free := func(bridge, not string, vlans []int) error {
		for _, r := range m.s.Rows {
			for _, v := range vlans {
				if r.Bridge == bridge && r.ID != not && has(r.VLANs, v) {
					return fmt.Errorf("vlan already added: %d (%s)", v, cmd)
				}
			}
		}
		return nil
	}
	switch strings.TrimSpace(head) {
	case "/interface bridge set":
		b := m.s.bridge(names[0][1])
		if v, ok := args["vlan-filtering"]; ok {
			b.Filtering = v == "yes"
		}
		if _, ok := args["pvid"]; ok {
			b.PVID = number("pvid")
		}
		if v, ok := args["frame-types"]; ok {
			b.FrameTypes = v
		}
	case "/interface bridge port set":
		p := m.s.port(names[0][1], names[1][1])
		p.PVID, p.FrameTypes = number("pvid"), args["frame-types"]
	case "/interface bridge vlan set":
		id := strings.TrimPrefix(where, "find where .id=")
		for i := range m.s.Rows {
			r := &m.s.Rows[i]
			if r.ID != id {
				continue
			}
			if v, ok := args["vlan-ids"]; ok {
				l, err := ParseIDs(strings.Split(v, ","))
				if err != nil {
					return err
				}
				if err := free(r.Bridge, r.ID, l); err != nil {
					return err
				}
				r.VLANs = l
			}
			if _, ok := args["tagged"]; ok {
				r.Tagged, r.Untagged = list("tagged"), list("untagged")
			}
		}
	case "/interface bridge vlan remove":
		v, _ := strconv.Atoi(regexp.MustCompile(`vlan-ids=(\d+)`).FindStringSubmatch(where)[1])
		m.s.Rows = slices.DeleteFunc(m.s.Rows, func(r Row) bool { return r.Bridge == names[0][1] && slices.Equal(r.VLANs, []int{v}) })
	default:
		if after, ok := strings.CutPrefix(cmd, "/interface bridge vlan add bridge="); ok {
			bridge := literal.FindStringSubmatch(after)[1]
			l := []int{number("vlan-ids")}
			if err := free(bridge, "", l); err != nil {
				return err
			}
			nextRow++
			m.s.Rows = append(m.s.Rows, Row{ID: fmt.Sprintf("*N%d", nextRow), Bridge: bridge, VLANs: l, Tagged: list("tagged"), Untagged: list("untagged")})
			return nil
		}
		return fmt.Errorf("a command the model does not know: %s", cmd)
	}
	return nil
}

// seen: the state as RouterOS shows it: without filtering not what the bridge's
// own port was set to.
func (m *model) seen() *State {
	c := m.clone()
	for i := range c.s.Bridges {
		if b := &c.s.Bridges[i]; !b.Filtering {
			b.PVID, b.FrameTypes = 0, ""
		}
	}
	return &c.s
}

func (m *model) all(cmds []string) error {
	for _, c := range cmds {
		if err := m.run(c); err != nil {
			return err
		}
	}
	return nil
}

// settings: what counts, whatever the order of rows and names.
func (m *model) settings() string {
	var out []string
	for _, b := range m.seen().Bridges {
		out = append(out, fmt.Sprintf("bridge %+v", b))
	}
	for _, p := range m.s.Ports {
		out = append(out, fmt.Sprintf("port %+v", p))
	}
	for _, r := range m.s.Rows {
		t, u := slices.Sorted(slices.Values(r.Tagged)), slices.Sorted(slices.Values(r.Untagged))
		out = append(out, fmt.Sprintf("row %s %v %v %v", r.Bridge, r.VLANs, t, u))
	}
	slices.Sort(out)
	return strings.Join(out, "\n")
}

func pickSome[T any](r *rand.Rand, list []T, part float64) []T {
	out := []T{}
	for _, x := range list {
		if r.Float64() < part {
			out = append(out, x)
		}
	}
	return out
}

func randomState(r *rand.Rand) (State, []string) {
	ports := []string{"ether1", "ether2", "sfp 1", "bond-1"}[:2+r.IntN(3)]
	s := State{Bridges: []Bridge{{ID: "*1", Name: "br lan", Filtering: r.IntN(2) == 0, PVID: 1 + r.IntN(2)*19, FrameTypes: admitAll}, {ID: "*2", Name: "other", PVID: 1, FrameTypes: admitAll}}}
	for i, n := range ports {
		s.Ports = append(s.Ports, Port{ID: fmt.Sprint("*", i), Bridge: "br lan", Interface: n, PVID: []int{1, 10, 20}[r.IntN(3)], FrameTypes: []string{admitAll, admitTagged, admitUntagged}[r.IntN(3)], Ingress: r.IntN(3) > 0})
	}
	s.Ports = append(s.Ports, Port{ID: "*9", Bridge: "other", Interface: "ether9", PVID: 1, FrameTypes: admitAll})
	vlans := pickSome(r, []int{10, 11, 12, 20, 30, 31}, 0.7)
	odd := r.IntN(8) == 0 // a table with what a plan does not understand
	for i := 0; len(vlans) > 0; i++ {
		n := 1 + r.IntN(min(3, len(vlans)))
		row := Row{ID: fmt.Sprintf("*A%d", i), Bridge: "br lan", VLANs: vlans[:n:n], Tagged: pickSome(r, append([]string{"br lan"}, ports...), 0.5), Untagged: []string{}}
		for _, p := range s.Ports { // listed untagged where its PVID is, as many people write it
			if p.Bridge == "br lan" && n == 1 && p.PVID == row.VLANs[0] && p.FrameTypes != admitTagged && !has(row.Tagged, p.Interface) && r.IntN(2) == 0 {
				row.Untagged = append(row.Untagged, p.Interface)
			}
		}
		if odd {
			row.Untagged = append(row.Untagged, pickSome(r, ports, 0.3)...)
			row.Tagged = append(row.Tagged, pickSome(r, []string{"ether7", "a list"}, 0.3)...)
		}
		s.Rows = append(s.Rows, row)
		vlans = vlans[n:]
	}
	s.Rows = append(s.Rows, Row{ID: "*B", Bridge: "other", VLANs: []int{10, 11}, Tagged: []string{"other"}, Untagged: []string{}})
	return s, ports
}

func randomWant(r *rand.Rand, ports []string) Want {
	w := Want{Bridge: "br lan", Filtering: r.IntN(4) > 0, PVID: []int{1, 10}[r.IntN(2)], Ports: map[string]PortWant{}}
	all := []int{10, 11, 12, 20, 30, 31, 99}
	not := func(list []int, v int) []int { return slices.DeleteFunc(list, func(x int) bool { return x == v }) }
	w.Tagged = not(pickSome(r, all, 0.4), w.PVID)
	for _, n := range ports {
		x := PortWant{PVID: []int{0, 1, 10, 20}[r.IntN(4)]}
		x.Tagged = not(pickSome(r, all, 0.4), x.PVID)
		if x.PVID == 0 && len(x.Tagged) == 0 {
			x.PVID = 1
		}
		w.Ports[n] = x
	}
	return w
}

// Whatever a router has and whatever is wanted: the commands lead there, what
// takes them back leads to exactly what was, also when it runs twice or the
// commands broke off at any place; the other bridge is not touched.
func TestPlansLeadThereAndBack(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 130))
	changed, odd := 0, 0
	for n := range 5000 {
		s, ports := randomState(r)
		want := randomWant(r, ports)
		before := (&model{s}).settings()
		seen := (&model{s}).seen()
		// nothing asked, nothing done: or refused, when it is not understood
		same, err := seen.Current("br lan")
		if err != nil {
			t.Fatal(err)
		}
		still, serr := seen.PlanFor(same)
		if serr == nil && len(still.Do) != 0 {
			t.Fatalf("%d: a plan that changes nothing does: %v\n%s", n, still.Do, before)
		}
		p, err := seen.PlanFor(want)
		// a port that has its own VLAN tagged, too, must be said anew: want does
		twice := serr != nil && strings.Contains(serr.Error(), "with and without a tag")
		if (err == nil) != (serr == nil) && !twice {
			t.Fatalf("%d: %v, %v", n, err, serr)
		}
		if err != nil {
			if !strings.Contains(err.Error(), "which is no port of") && !strings.Contains(err.Error(), "own untagged frames") {
				t.Fatalf("%d: %v", n, err)
			}
			odd++
			continue
		}
		if (&model{s}).settings() != before {
			t.Fatal("planning changed the state")
		}
		m := (&model{s}).clone()
		if err := m.all(p.Do); err != nil {
			t.Fatalf("%d: %v\n%s\n%s", n, err, before, Script(p.Do))
		}
		if left, err := m.seen().PlanFor(want); err != nil || len(left.Do) > 0 {
			t.Fatalf("%d: left to do %v %v\nbefore:\n%s\nwant %+v\ndid:\n%s", n, left, err, before, want, Script(p.Do))
		}
		if len(p.Do) == 0 {
			continue
		}
		changed++
		if want.Filtering && m.s.bridge("br lan").PVID != want.PVID {
			t.Fatalf("%d: the bridge's own VLAN is %d, want %d", n, m.s.bridge("br lan").PVID, want.PVID)
		}
		now, _ := m.s.Current("br lan")
		for port, x := range want.Ports { // membership as asked, read back independently of PlanFor
			if !slices.Equal(now.Ports[port].Tagged, tidy(x.Tagged)) || want.Filtering && now.Ports[port].PVID != x.PVID {
				t.Fatalf("%d: %s is %+v, want %+v", n, port, now.Ports[port], x)
			}
		}
		for stop := 0; stop <= len(p.Do); stop++ {
			back := (&model{s}).clone()
			if err := back.all(p.Do[:stop]); err != nil {
				t.Fatal(err)
			}
			for twice := range 2 {
				if err := back.all(p.Undo); err != nil {
					t.Fatalf("%d: undo %d after %d commands: %v\n%s\nundo:\n%s", n, twice, stop, err, Script(p.Do), Script(p.Undo))
				}
				if got := back.settings(); got != before {
					t.Fatalf("%d: undo %d after %d commands\nbefore:\n%s\nafter:\n%s\ndid:\n%s\nundo:\n%s", n, twice, stop, before, got, Script(p.Do[:stop]), Script(p.Undo))
				}
			}
		}
		on, off := slices.Index(p.Do, `/interface bridge set [find where name="br lan"] vlan-filtering=yes`), slices.Index(p.Do, `/interface bridge set [find where name="br lan"] vlan-filtering=no`)
		if on >= 0 && on != len(p.Do)-1 || off > 0 {
			t.Fatalf("filtering must be switched on last and off first: %v", p.Do)
		}
	}
	if changed < 4000 || odd < 200 {
		t.Fatalf("only %d plans changed anything, %d tables were not understood", changed, odd)
	}
}

func a(s string) netip.Addr { return netip.MustParseAddr(s) }

// lan: Mayak at 10.0.0.9 (its MAC behind ether1) reaches 10.0.0.1 on `on`.
func lan(on string, filtering bool) State {
	b := Bridge{ID: "*1", Name: "br"} // as RouterOS shows it without filtering
	if filtering {
		b.Filtering, b.PVID, b.FrameTypes = true, 1, admitAll
	}
	return State{
		Bridges: []Bridge{b},
		Ports:   []Port{{ID: "*1", Bridge: "br", Interface: "ether1", PVID: 1, FrameTypes: admitAll, Ingress: true}, {ID: "*2", Bridge: "br", Interface: "ether2", PVID: 1, FrameTypes: admitAll, Ingress: true}},
		Ifaces:  []Iface{{Name: "mgmt", On: "br", VLAN: 99}},
		Kinds:   map[string]string{"br": "bridge", "ether1": "ether", "ether2": "ether", "ether5": "ether", "mgmt": "vlan", "wg1": "wg", "vrrp1": "vrrp"},
		Rows:    []Row{{ID: "*1", Bridge: "br", VLANs: []int{99}, Tagged: []string{"br", "ether1"}, Untagged: []string{}}},

		Addresses: map[netip.Addr]string{a("10.0.0.1"): on}, Conns: []Conn{{Local: a("10.0.0.1"), Remote: a("10.0.0.9"), Out: on, Hop: a("10.0.0.9")}},
		Neighbors: map[netip.Addr]string{a("10.0.0.9"): "02:00:00:00:00:09"}, Hosts: []Host{{Bridge: "br", MAC: "02:00:00:00:00:09", Port: "ether1"}},
	}
}

func TestTheWayOfMayakIsNotCut(t *testing.T) {
	change := func(s State, f func(*Want)) *Plan {
		t.Helper()
		w, err := s.Current("br")
		if err != nil {
			t.Fatal(err)
		}
		w.Filtering = true
		f(&w)
		p, err := s.PlanFor(w)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	port := func(n string, x PortWant) func(*Want) { return func(w *Want) { w.Ports[n] = x } }
	routed := lan("ether5", false) // the address is on a port of no bridge
	far := lan("mgmt", false)      // through a gateway: its MAC, not that of Mayak
	far.Conns[0].Hop, far.Conns[0].Remote = a("10.0.0.254"), a("192.0.2.7")
	far.Neighbors[a("10.0.0.254")] = "02:00:00:00:00:FE"
	far.Hosts = append(far.Hosts, Host{Bridge: "br", MAC: "02:00:00:00:00:FE", Port: "ether2"})
	lost := lan("br", false)
	lost.Hosts = nil
	inner := lan("inner", false) // a VLAN on a VLAN on the bridge
	inner.Ifaces = append(inner.Ifaces, Iface{Name: "inner", On: "mgmt", VLAN: 7})
	none := lan("br", false)
	none.Conns = nil
	for _, c := range []struct {
		what         string
		s            State
		f            func(*Want)
		refused, not string // a part of the refusal ("" = allowed), of a warning
	}{
		{"filtering on, all as it was", lan("br", false), func(*Want) {}, "", ""},
		{"another port changes", lan("br", false), port("ether2", PortWant{PVID: 20}), "", ""},
		{"the untagged VLAN of the port", lan("br", false), port("ether1", PortWant{PVID: 20, Tagged: []int{99}}), "its untagged VLAN must be 1", ""},
		{"only tagged on the port", lan("br", false), port("ether1", PortWant{Tagged: []int{99}}), "its untagged VLAN must be 1", ""},
		{"port and bridge move together", lan("br", false), func(w *Want) { w.PVID = 20; w.Ports["ether1"] = PortWant{PVID: 20, Tagged: []int{99}} }, "", ""},
		{"the bridge's own VLAN", lan("br", true), func(w *Want) { w.PVID = 20 }, "the bridge's own VLAN must stay that", ""},
		{"over a VLAN: as it was", lan("mgmt", false), func(*Want) {}, "", ""},
		{"over a VLAN: the port loses it", lan("mgmt", false), port("ether1", PortWant{PVID: 1}), "the port must be tagged in it", ""},
		{"over a VLAN: the bridge loses it", lan("mgmt", true), func(w *Want) { w.Tagged = nil }, "the bridge itself must be tagged in VLAN 99", ""},
		{"over a VLAN: untagged of the port", lan("mgmt", false), port("ether1", PortWant{PVID: 20, Tagged: []int{99}}), "", ""},
		{"over a VLAN: untagged instead of tagged", lan("mgmt", true), port("ether1", PortWant{PVID: 99}), "the port must be tagged in it", ""},
		{"no filtering", lan("mgmt", true), func(w *Want) { w.Filtering = false; w.Tagged = nil }, "", ""},
		{"not over the bridge", routed, port("ether1", PortWant{PVID: 20}), "", ""},
		// without filtering the VLAN passed ether2 though no table names it there
		{"over a gateway behind ether2: filtering on, all else as it was", far, func(*Want) {}, "Mayak comes in by ether2 in VLAN 99 with a tag", ""},
		{"over a gateway behind ether2: tagged there, ether1 may change", far, func(w *Want) {
			w.Ports["ether1"], w.Ports["ether2"] = PortWant{PVID: 1}, PortWant{PVID: 1, Tagged: []int{99}}
		}, "", ""},
		{"the port is not known", lost, port("ether1", PortWant{PVID: 20}), "", "not known through which port"},
		{"the port is not known, the bridge's VLAN is", lost, func(w *Want) { w.PVID = 20 }, "", "not known through which port"},
		{"over a VLAN in a VLAN", inner, port("ether1", PortWant{PVID: 1}), "in VLAN 99 with a tag", ""},
		{"over WireGuard", lan("wg1", false), port("ether1", PortWant{PVID: 20}), "", "on wg1 (wg): what carries that is not known"},
		{"over VRRP", lan("vrrp1", false), port("ether1", PortWant{PVID: 20}), "", "on vrrp1 (vrrp)"},
		{"over something made by RouterOS", lan("<l2tp-x>", false), port("ether1", PortWant{PVID: 20}), "", "of an unknown kind"},
		{"nothing is known", none, port("ether1", PortWant{PVID: 20}), "", "not known over which address"},
	} {
		p := change(c.s, c.f)
		if got := strings.Join(p.Refused, "; "); (got == "") != (c.refused == "") || !strings.Contains(got, c.refused) {
			t.Errorf("%s: refused %q, want %q (%v)", c.what, got, c.refused, p.Do)
		}
		if got := strings.Join(p.Warnings, "; "); (got == "") != (c.not == "") || !strings.Contains(got, c.not) {
			t.Errorf("%s: warned %q, want %q", c.what, got, c.not)
		}
	}
}

func TestWhatIsNotPlanned(t *testing.T) {
	for what, c := range map[string]struct {
		s func(*State)
		w func(*Want)
	}{
		"no bridge":                          {w: func(w *Want) { w.Bridge = "nope" }},
		"there is no VLAN 4095":              {w: func(w *Want) { w.Ports["ether1"] = PortWant{PVID: 4095} }},
		"with and without a tag":             {w: func(w *Want) { w.Ports["ether1"] = PortWant{PVID: 5, Tagged: []int{5}} }},
		"no VLAN at all":                     {w: func(w *Want) { w.Ports["ether1"] = PortWant{} }},
		"nothing is said about ether2":       {w: func(w *Want) { delete(w.Ports, "ether2") }},
		"ether7 is no port":                  {w: func(w *Want) { w.Ports["ether7"] = PortWant{PVID: 1} }},
		"in the switch chip":                 {s: func(s *State) { s.ChipVLANs = 2 }},
		"joins VLAN interfaces":              {s: func(s *State) { s.Ifaces = append(s.Ifaces, Iface{Name: "ether2", On: "ether8", VLAN: 5}) }},
		"has a row in the table that is swi": {s: func(s *State) { s.Rows[0].Disabled = true }, w: func(w *Want) { w.Ports["ether2"] = PortWant{PVID: 1, Tagged: []int{99}} }},
		"names ether7, which is no port":     {s: func(s *State) { s.Rows[0].Tagged = append(s.Rows[0].Tagged, "ether7") }},
		"ether2 is untagged in VLAN 20": {s: func(s *State) {
			s.Rows = append(s.Rows, Row{ID: "*2", Bridge: "br", VLANs: []int{20}, Tagged: []string{}, Untagged: []string{"ether2"}})
		}},
		"ether-type 0x88a8":  {s: func(s *State) { s.Bridges[0].EtherType = 0x88a8 }},
		"tag-stacking":       {s: func(s *State) { s.Ports[0].Stacking = true }},
		"by RouterOS itself": {s: func(s *State) { s.Ports[1].Dynamic = true }, w: func(w *Want) { w.Ports["ether2"] = PortWant{PVID: 7} }},
		"is switched off":    {s: func(s *State) { s.Bridges[0].Disabled = true }},
	} {
		s := lan("br", true)
		if c.s != nil {
			c.s(&s)
		}
		w, err := s.Current("br")
		if err != nil {
			t.Fatal(err)
		}
		if c.w != nil {
			c.w(&w)
		}
		if _, err := s.PlanFor(w); err == nil || !strings.Contains(err.Error(), what) {
			t.Errorf("%s: %v", what, err)
		}
	}
	s := lan("br", false)
	s.Chips = []string{"QCA8337"}
	w, _ := s.Current("br")
	w.Filtering = true
	if p, err := s.PlanFor(w); err != nil || len(p.Warnings) != 1 || !strings.Contains(p.Warnings[0], "through the CPU") {
		t.Errorf("%+v %v", p, err)
	}
	s.Chips = []string{"Marvell-98DX3236"}
	if p, _ := s.PlanFor(w); len(p.Warnings) != 0 {
		t.Errorf("%+v", p)
	}
}

func TestParse(t *testing.T) {
	// as a CHR 7.24.4 answers ReadScript
	out := `bridge *7 {"disabled":false,"frame-types":"admit-all","ether-type":33024.000000,"name":"br 1","pvid":1,"vlan-filtering":true}
port *0 {"bridge":"br 1","disabled":false,"dynamic":false,"frame-types":"admit-all","ingress-filtering":true,"interface":"ether2","pvid":1}
row *3 {"bridge":"br 1","disabled":false,"tagged":["br 1","ether3"],"untagged":[],"vlan-ids":["20-22",30.000000]}
iface *6 {"disabled":false,"interface":"br 1","name":"v10","vlan-id":10}
kind *1 {"name":"ether1","type":"ether"}
address *1 {"address":"10.0.2.15/24","interface":"ether1"}
conn *C {"interface":"ether1","local":"::ffff:10.0.2.15","nexthop":"10.0.2.2","remote":"10.0.2.2"}
arp *1 {"address":"10.0.2.2","mac-address":"52:55:0A:00:02:02"}
host *2 {"bridge":"br 1","mac-address":"52:55:0a:00:02:02","on-interface":"ether2","vid":10}
end * {}
`
	s, err := Parse(strings.ReplaceAll(out, "\n", "\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	want := &State{Bridges: []Bridge{{ID: "*7", Name: "br 1", Filtering: true, PVID: 1, FrameTypes: admitAll, EtherType: 0x8100}}, Kinds: map[string]string{"ether1": "ether"}, Ports: []Port{{ID: "*0", Bridge: "br 1", Interface: "ether2", PVID: 1, FrameTypes: admitAll, Ingress: true}},
		Rows:   []Row{{ID: "*3", Bridge: "br 1", VLANs: []int{20, 21, 22, 30}, Tagged: []string{"br 1", "ether3"}, Untagged: []string{}}},
		Ifaces: []Iface{{Name: "v10", On: "br 1", VLAN: 10}}, Addresses: map[netip.Addr]string{a("10.0.2.15"): "ether1"},
		Conns:     []Conn{{Local: a("10.0.2.15"), Remote: a("10.0.2.2"), Out: "ether1", Hop: a("10.0.2.2")}},
		Neighbors: map[netip.Addr]string{a("10.0.2.2"): "52:55:0A:00:02:02"}, Hosts: []Host{{Bridge: "br 1", MAC: "52:55:0A:00:02:02", Port: "ether2", VLAN: 10}}}
	if !reflect.DeepEqual(s, want) {
		t.Errorf("%+v\nwant %+v", s, want)
	}
	for _, bad := range []string{"", strings.Replace(out, "end * {}", "", 1), out[:300], "port *1 {\"pvid\"", strings.Replace(out, `"20-22"`, `"x"`, 1), "bad command name bridge (line 1 column 2)\nend * {}"} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("read: %q", bad)
		}
	}
	if got := ids([]int{10, 20, 21, 22, 30, 4093, 4094}); got != "10,20-22,30,4093-4094" {
		t.Error(got)
	}
}
