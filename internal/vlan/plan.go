package vlan

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"mayak/internal/routeros"
)

// PortWant: the VLANs of a port. PVID 0: nothing without a tag.
type PortWant struct {
	PVID   int
	Tagged []int
}

// Want is a bridge as it shall be: every port of it, and the bridge's own port
// (the router itself): PVID is the VLAN of the bridge interface, Tagged those
// its VLAN interfaces are in. Without filtering PVID does nothing and is not
// changed.
type Want struct {
	Bridge    string
	Filtering bool
	PVID      int
	Tagged    []int
	Ports     map[string]PortWant
}

// Current: a bridge as it is, to be changed and given to Plan.
func (s *State) Current(bridge string) (Want, error) {
	b := s.bridge(bridge)
	if b == nil {
		return Want{}, fmt.Errorf("the router has no bridge %q", bridge)
	}
	w := Want{Bridge: b.Name, Filtering: b.Filtering, PVID: b.PVID, Ports: map[string]PortWant{}}
	if w.PVID == 0 { // not shown: the VLAN the table has it untagged in, else RouterOS' default
		w.PVID = 1
		for _, r := range s.Rows {
			if r.Bridge == bridge && !r.Disabled && has(r.Untagged, bridge) {
				w.PVID = r.VLANs[0]
			}
		}
	}
	for _, r := range s.Rows {
		if r.Bridge == bridge && !r.Disabled && has(r.Tagged, bridge) {
			w.Tagged = append(w.Tagged, r.VLANs...)
		}
	}
	for _, i := range s.Ifaces { // RouterOS tags the bridge for them by itself; the table shall say so
		if i.On == bridge && !i.Disabled {
			w.Tagged = append(w.Tagged, i.VLAN)
		}
	}
	w.Tagged = tidy(w.Tagged)
	for _, p := range s.Ports {
		if p.Bridge != bridge {
			continue
		}
		x := PortWant{PVID: p.PVID}
		if p.FrameTypes == admitTagged {
			x.PVID = 0
		}
		for _, r := range s.Rows {
			if r.Bridge == bridge && !r.Disabled && has(r.Tagged, p.Interface) {
				x.Tagged = append(x.Tagged, r.VLANs...)
			}
		}
		x.Tagged = tidy(x.Tagged)
		w.Ports[p.Interface] = x
	}
	return w, nil
}

func tidy(list []int) []int {
	list = slices.Clone(list)
	slices.Sort(list)
	return slices.Compact(list)
}

// Plan is the way from what is to what is wanted.
type Plan struct {
	Do   []string // the commands, in order; none = nothing to change
	Undo []string // take them back; may run twice, and after a part of Do only
	// Refused: why it must not be run: it cuts the way Mayak reaches the router
	Refused  []string
	Warnings []string
}

func (p *Plan) do(format string, a ...any) { p.Do = append(p.Do, fmt.Sprintf(format, a...)) }

// Script joins commands into one.
func Script(commands []string) string { return strings.Join(commands, "\n") }

const (
	brMenu   = "/interface bridge"
	portMenu = "/interface bridge port"
	rowMenu  = "/interface bridge vlan"
)

// PlanFor works out the commands. An error: what is wanted makes no sense, or
// this router keeps its VLANs in a way this plan does not know.
func (s *State) PlanFor(want Want) (*Plan, error) {
	b := s.bridge(want.Bridge)
	if b == nil {
		return nil, fmt.Errorf("the router has no bridge %q", want.Bridge)
	}
	if err := s.check(b, want); err != nil {
		return nil, err
	}
	p := &Plan{}
	cur, err := s.Current(b.Name)
	if err != nil {
		return nil, err
	}
	q := routeros.Quote
	theBridge := fmt.Sprintf("[find where name=%s]", q(b.Name))

	// filtering off comes first, on comes last: in between, the table counts
	// for nothing or is whole
	if b.Filtering && !want.Filtering {
		p.do("%s set %s vlan-filtering=no", brMenu, theBridge)
	}
	var undoRows, undoNew, undoPorts []string
	if !b.Filtering && want.Filtering {
		p.Undo = append(p.Undo, fmt.Sprintf("%s set %s vlan-filtering=no", brMenu, theBridge))
	}

	// the table
	left := map[int]bool{} // VLANs that must be in it and have no row yet
	tagged := func(v int) (out []string) {
		if has(want.Tagged, v) {
			out = append(out, b.Name)
		}
		for _, n := range slices.Sorted(maps.Keys(want.Ports)) {
			if has(want.Ports[n].Tagged, v) {
				out = append(out, n)
			}
		}
		return out
	}
	untagged := func(v int, now []string) (out []string) { // what is listed and still is so; the PVID does it for the others
		for _, n := range now {
			if x, port := want.Ports[n]; port && x.PVID == v || n == b.Name && want.PVID == v {
				out = append(out, n)
			}
		}
		return out
	}
	for _, v := range want.Tagged {
		left[v] = true
	}
	for _, x := range want.Ports {
		for _, v := range x.Tagged {
			left[v] = true
		}
	}
	add := func(v int, tag, untag []string) {
		p.do("%s add bridge=%s vlan-ids=%d tagged=%s untagged=%s", rowMenu, q(b.Name), v, names(tag), names(untag))
		undoNew = append(undoNew, fmt.Sprintf("%s remove [find where bridge=%s and vlan-ids=%d and !dynamic]", rowMenu, q(b.Name), v))
	}
	for _, r := range s.Rows {
		if r.Bridge != b.Name || r.Disabled {
			continue
		}
		var same, other []int
		for _, v := range r.VLANs {
			delete(left, v)
			if equal(tagged(v), r.Tagged) && equal(untagged(v, r.Untagged), r.Untagged) {
				same = append(same, v)
			} else {
				other = append(other, v)
			}
		}
		if len(other) == 0 {
			continue
		}
		row := fmt.Sprintf("[find where .id=%s]", r.ID)
		undoRows = append(undoRows, fmt.Sprintf("%s set %s vlan-ids=%s tagged=%s untagged=%s", rowMenu, row, ids(r.VLANs), names(r.Tagged), names(r.Untagged)))
		alike := true // all that change become the same: the row can say it alone
		for _, v := range other[1:] {
			alike = alike && equal(tagged(v), tagged(other[0])) && equal(untagged(v, r.Untagged), untagged(other[0], r.Untagged))
		}
		if len(same) == 0 && alike {
			p.do("%s set %s tagged=%s untagged=%s", rowMenu, row, names(tagged(other[0])), names(untagged(other[0], r.Untagged)))
			continue
		}
		if len(same) == 0 { // the row keeps the first, the others get rows of their own
			p.do("%s set %s vlan-ids=%d tagged=%s untagged=%s", rowMenu, row, other[0], names(tagged(other[0])), names(untagged(other[0], r.Untagged)))
			other = other[1:]
		} else {
			p.do("%s set %s vlan-ids=%s", rowMenu, row, ids(same))
		}
		for _, v := range other {
			add(v, tagged(v), untagged(v, r.Untagged))
		}
	}
	for _, v := range slices.Sorted(maps.Keys(left)) {
		add(v, tagged(v), nil)
	}

	// the ports
	for _, now := range s.Ports {
		if now.Bridge != b.Name {
			continue
		}
		x := want.Ports[now.Interface]
		if want.Filtering && !now.Ingress {
			p.Warnings = append(p.Warnings, fmt.Sprintf("%s has ingress filtering off: it takes frames of VLANs it is not in; that is left so", now.Interface))
		}
		if was := cur.Ports[now.Interface]; was.PVID == x.PVID && slices.Equal(was.Tagged, tidy(x.Tagged)) {
			continue // nothing is asked of it: whatever else is set there stays
		}
		pvid, types := x.PVID, admitAll
		switch {
		case x.PVID == 0:
			pvid, types = now.PVID, admitTagged
		case len(x.Tagged) == 0:
			types = admitUntagged
		}
		if !want.Filtering { // these settings do nothing then: only the PVID is kept as asked
			types = now.FrameTypes
		}
		if types == admitUntagged && now.FrameTypes == admitAll {
			types = admitAll // an access port that takes tagged frames too is left so: ingress filtering drops them
		}
		if pvid == now.PVID && types == now.FrameTypes {
			continue
		}
		at := fmt.Sprintf("[find where bridge=%s and interface=%s]", q(b.Name), q(now.Interface))
		p.do("%s set %s pvid=%d frame-types=%s", portMenu, at, pvid, types)
		undoPorts = append(undoPorts, fmt.Sprintf("%s set %s pvid=%d frame-types=%s", portMenu, at, now.PVID, now.FrameTypes))
	}
	if b.Filtering && want.Filtering && b.PVID != want.PVID {
		p.do("%s set %s pvid=%d", brMenu, theBridge, want.PVID)
		undoPorts = append(undoPorts, fmt.Sprintf("%s set %s pvid=%d", brMenu, theBridge, b.PVID))
	}
	if !b.Filtering && want.Filtering {
		// said even when it looks right: what was set once and is not shown now
		// would come back with the filtering, and could cut the router off
		p.do("%s set %s pvid=%d frame-types=%s ether-type=0x8100", brMenu, theBridge, want.PVID, admitAll)
		p.do("%s set %s vlan-filtering=yes", brMenu, theBridge)
	}

	// back: new rows go before the old ones take their VLANs again
	p.Undo = slices.Concat(p.Undo, undoNew, undoRows, undoPorts)
	if b.Filtering && !want.Filtering {
		p.Undo = append(p.Undo, fmt.Sprintf("%s set %s vlan-filtering=yes", brMenu, theBridge))
	}
	if len(p.Do) == 0 {
		return &Plan{}, nil // no warnings either: nothing is about to happen
	}

	ways, unsure := s.Ways()
	for _, w := range ways {
		if why := w.cuts(want); why != "" && !has(p.Refused, why) {
			p.Refused = append(p.Refused, why)
		}
	}
	p.Warnings = append(p.Warnings, unsure...)
	if want.Filtering && !b.Filtering {
		for _, c := range s.Chips {
			if !offloads(c) {
				p.Warnings = append(p.Warnings, fmt.Sprintf("the switch chip %s may not filter VLANs of a bridge itself: the traffic between the ports would go through the CPU", c))
			}
		}
	}
	return p, nil
}

// offloads: chips that filter VLANs of a bridge in hardware, by MikroTik's
// documentation; any other is warned about.
func offloads(chip string) bool {
	return strings.Contains(chip, "98DX") || strings.Contains(chip, "98CX") ||
		has([]string{"RTL8367", "88E6393X", "88E6191X", "88E6190", "MT7621", "MT7531"}, strings.TrimPrefix(chip, "Marvell-"))
}

func (s *State) check(b *Bridge, want Want) error {
	if b.Disabled {
		return fmt.Errorf("the bridge %s is switched off", b.Name)
	}
	if s.ChipVLANs > 0 {
		return fmt.Errorf("this router keeps its VLANs in the switch chip, not in the bridge: such a scheme is not changed from here")
	}
	if b.EtherType != 0 && b.EtherType != 0x8100 {
		return fmt.Errorf("the bridge %s uses tags of another type (ether-type 0x%x): not changed from here", b.Name, b.EtherType)
	}
	// what this plan does not understand is refused, not dropped: another port
	// would lose its VLANs without a word (check of queue 130, finding 1)
	untaggedIn := map[string]int{}
	for _, r := range s.Rows {
		if r.Bridge != b.Name || r.Disabled {
			continue
		}
		for _, n := range slices.Concat(r.Tagged, r.Untagged) {
			if n != b.Name && s.port(b.Name, n) == nil {
				return fmt.Errorf("the row of VLAN %s names %s, which is no port of %s now: put it back or take it out of the row first", ids(r.VLANs), n, b.Name)
			}
		}
		for _, n := range r.Untagged {
			pvid := b.PVID
			if port := s.port(b.Name, n); port != nil {
				pvid = port.PVID
				if port.FrameTypes == admitTagged {
					pvid = -1
				}
			}
			if pvid == 0 { // the bridge's own, not shown: one VLAN at most
				if untaggedIn[n] == 0 {
					untaggedIn[n] = r.VLANs[0]
				}
				pvid = untaggedIn[n]
			}
			if len(r.VLANs) != 1 || r.VLANs[0] != pvid || has(r.Tagged, n) {
				return fmt.Errorf("%s is untagged in VLAN %s, but that is not the VLAN of its own untagged frames: such a table is not changed from here", n, ids(r.VLANs))
			}
		}
	}
	vlan := func(v int, where string) error {
		if v < 1 || v > 4094 {
			return fmt.Errorf("%s: there is no VLAN %d", where, v)
		}
		for _, r := range s.Rows {
			if r.Bridge == b.Name && r.Disabled && has(r.VLANs, v) {
				return fmt.Errorf("VLAN %d has a row in the table that is switched off: switch it on or remove it first", v)
			}
		}
		return nil
	}
	if err := vlan(want.PVID, b.Name); err != nil {
		return err
	}
	for _, v := range want.Tagged {
		if err := vlan(v, b.Name); err != nil {
			return err
		}
		if v == want.PVID {
			return fmt.Errorf("%s: VLAN %d with and without a tag at once", b.Name, v)
		}
	}
	cur, err := s.Current(b.Name)
	if err != nil {
		return err
	}
	mine := 0
	for _, p := range s.Ports {
		if p.Bridge != b.Name {
			continue
		}
		mine++
		if p.Stacking {
			return fmt.Errorf("%s puts tags on tagged frames (tag-stacking): not changed from here", p.Interface)
		}
		x, ok := want.Ports[p.Interface]
		if !ok {
			return fmt.Errorf("nothing is said about %s, a port of %s", p.Interface, b.Name)
		}
		for _, i := range s.Ifaces {
			if i.Name == p.Interface {
				return fmt.Errorf("%s joins VLAN interfaces (%s): an older scheme, not changed from here", b.Name, i.Name)
			}
		}
		if p.Dynamic {
			if was := cur.Ports[p.Interface]; was.PVID != x.PVID || !slices.Equal(was.Tagged, tidy(x.Tagged)) {
				return fmt.Errorf("%s was put into the bridge by RouterOS itself: it cannot be changed here", p.Interface)
			}
		}
		if x.PVID != 0 {
			if err := vlan(x.PVID, p.Interface); err != nil {
				return err
			}
		}
		if was := cur.Ports[p.Interface]; x.PVID == 0 && len(x.Tagged) == 0 && (was.PVID != 0 || len(was.Tagged) != 0) { // one that is so already may stay
			return fmt.Errorf("%s: no VLAN at all; switch the port off instead", p.Interface)
		}
		for _, v := range x.Tagged {
			if err := vlan(v, p.Interface); err != nil {
				return err
			}
			if v == x.PVID {
				return fmt.Errorf("%s: VLAN %d with and without a tag at once", p.Interface, v)
			}
		}
	}
	if mine != len(want.Ports) {
		for n := range want.Ports {
			if s.port(b.Name, n) == nil {
				return fmt.Errorf("%s is no port of %s", n, b.Name)
			}
		}
	}
	return nil
}

// equal: the same names, whatever the order.
func equal(a, b []string) bool {
	a, b = slices.Clone(a), slices.Clone(b)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(slices.Compact(a), slices.Compact(b))
}

// names writes a list of interfaces; any name may have a space in it.
func names(list []string) string {
	if len(list) == 0 {
		return `""`
	}
	out := make([]string, len(list))
	for i, n := range list {
		out[i] = routeros.Quote(n)
	}
	return "(" + strings.Join(out, ",") + ")"
}

// Member: who is in a VLAN of a bridge; the bridge's own name is the router.
type Member struct {
	VLAN     int      `json:"vlan"`
	Tagged   []string `json:"tagged"`
	Untagged []string `json:"untagged"`
}

// Members: the VLANs of a bridge as they are with w, in order. Without
// filtering it is what would count with it.
func (w Want) Members() []Member {
	by := map[int]*Member{}
	at := func(v int) *Member {
		if by[v] == nil {
			by[v] = &Member{VLAN: v, Tagged: []string{}, Untagged: []string{}}
		}
		return by[v]
	}
	put := func(name string, pvid int, tagged []int) {
		if pvid != 0 {
			at(pvid).Untagged = append(at(pvid).Untagged, name)
		}
		for _, v := range tidy(tagged) {
			at(v).Tagged = append(at(v).Tagged, name)
		}
	}
	put(w.Bridge, w.PVID, w.Tagged)
	for _, n := range slices.Sorted(maps.Keys(w.Ports)) {
		put(n, w.Ports[n].PVID, w.Ports[n].Tagged)
	}
	out := []Member{}
	for _, v := range slices.Sorted(maps.Keys(by)) {
		out = append(out, *by[v])
	}
	return out
}
