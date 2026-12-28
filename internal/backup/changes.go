package backup

import (
	"slices"
	"sort"
	"strings"
)

// Comparison by command (SPEC M7.6, queue 94): what was added, removed,
// changed or moved, as commands and not as lines. Where RouterOS wraps a line
// and in which order it writes the parameters is no difference.

// CommandChange is one command that differs: Op '+' only in B, '-' only in A, '~'
// changed (Params says what), '>' the same command in another place.
type CommandChange struct {
	Op      string        `json:"op"`
	Section string        `json:"section"`
	A       int           `json:"a,omitempty"` // the line it starts on in A, from 1
	B       int           `json:"b,omitempty"`
	Text    string        `json:"text"` // as it is in B; a removed one: in A
	Params  []ParamChange `json:"params,omitempty"`
}

// ParamChange: a parameter before and after; nil: not written there (it has
// its default).
type ParamChange struct {
	Name string  `json:"name"`
	A    *string `json:"a"`
	B    *string `json:"b"`
}

// maxPairs: how many pairs of a menu are compared to find out which command
// became which. Over it (a list of thousands of addresses replaced) only
// commands in the same place are.
const maxPairs = 250_000

type parsed struct {
	Statement
	Command
	ok     bool
	params map[string]string
	key    string // equal: the same command
	block  int    // between which two unchanged commands it stands
}

func parse(text string) []parsed {
	list := Statements(text)
	out := make([]parsed, len(list))
	for i, st := range list {
		p := parsed{Statement: st, key: st.Section + "\n" + st.Text}
		if p.Command, p.ok = ParseCommand(st.Text); p.ok {
			p.params = make(map[string]string, len(p.Command.Params))
			words := make([]string, 0, len(p.Command.Params))
			for _, x := range p.Command.Params {
				name, value := x.Name, x.Value
				if strings.HasPrefix(name, "!") {
					name, value = name[1:], name
				}
				p.params[name] = value
				words = append(words, name+"="+value)
			}
			slices.Sort(words)
			p.key = strings.Join(append([]string{st.Section, p.Verb, p.Target}, words...), "\n")
		}
		out[i] = p
	}
	return out
}

// Changes compares two exports command by command.
func Changes(a, b string) []CommandChange {
	x, y := parse(a), parse(b)
	kx, ky := make([]string, len(x)), make([]string, len(y))
	for i := range x {
		kx[i] = x[i].key
	}
	for j := range y {
		ky[j] = y[j].key
	}
	sameA, sameB := same(kx, ky)
	number := func(list []parsed, same []bool) (left []int) {
		block := 0
		for i := range list {
			if same[i] {
				block++
				continue
			}
			list[i].block = block
			left = append(left, i)
		}
		return left
	}
	goneX, newY := number(x, sameA), number(y, sameB)

	// the same command somewhere else
	from := make(map[int]int) // y -> x
	taken := make(map[int]bool)
	at := map[string][]int{}
	for _, i := range goneX {
		at[x[i].key] = append(at[x[i].key], i)
	}
	for _, j := range newY {
		if l := at[y[j].key]; len(l) > 0 {
			from[j], taken[l[0]], at[y[j].key] = l[0], true, l[1:]
		}
	}
	// what became what, menu by menu
	bySection := map[string][2][]int{}
	for _, i := range goneX {
		if !taken[i] && x[i].ok {
			s := bySection[x[i].Section]
			s[0] = append(s[0], i)
			bySection[x[i].Section] = s
		}
	}
	for _, j := range newY {
		if _, ok := from[j]; !ok && y[j].ok {
			s := bySection[y[j].Section]
			s[1] = append(s[1], j)
			bySection[y[j].Section] = s
		}
	}
	for _, s := range bySection {
		for _, p := range pairs(x, y, s[0], s[1]) {
			from[p[1]], taken[p[0]] = p[0], true
		}
	}

	out := []CommandChange{}
	menus := map[string]int{} // in the order of the exports
	see := func(section string) {
		if _, ok := menus[section]; !ok {
			menus[section] = len(menus)
		}
	}
	i, j := 0, 0
	for i < len(x) || j < len(y) {
		switch {
		case i < len(x) && !sameA[i]:
			see(x[i].Section)
			if !taken[i] {
				out = append(out, CommandChange{Op: "-", Section: x[i].Section, A: x[i].Line, Text: x[i].Text})
			}
			i++
		case j < len(y) && !sameB[j]:
			see(y[j].Section)
			c := CommandChange{Op: "+", Section: y[j].Section, B: y[j].Line, Text: y[j].Text}
			if k, ok := from[j]; ok {
				c.A = x[k].Line
				if c.Op = ">"; x[k].key != y[j].key {
					c.Op, c.Params = "~", paramChanges(x[k], y[j])
				}
			}
			out = append(out, c)
			j++
		default:
			see(x[i].Section)
			i, j = i+1, j+1
		}
	}
	// what differs of one menu stands together
	slices.SortStableFunc(out, func(p, q CommandChange) int { return menus[p.Section] - menus[q.Section] })
	return out
}

// pairs finds which of the commands gone from a menu became which of the new
// ones: a "set" of the same thing, an entry of the same name, else the two
// with the most in common - more than half of their parameters; half will do
// in the same place.
func pairs(x, y []parsed, gone, added []int) [][2]int {
	type pair struct{ i, j, score, far int }
	var list []pair
	try := func(i, j int) {
		if s := alike(x[i], y[j]); s > 0 {
			list = append(list, pair{i, j, s, max(i-j, j-i)})
		}
	}
	if len(gone)*len(added) <= maxPairs {
		for _, i := range gone {
			for _, j := range added {
				try(i, j)
			}
		}
	} else { // the n-th gone from a place with the n-th that came there
		blocks := map[int][]int{}
		for _, j := range added {
			blocks[y[j].block] = append(blocks[y[j].block], j)
		}
		for _, i := range gone {
			if l := blocks[x[i].block]; len(l) > 0 {
				try(i, l[0])
				blocks[x[i].block] = l[1:]
			}
		}
	}
	sort.SliceStable(list, func(p, q int) bool {
		if list[p].score != list[q].score {
			return list[p].score > list[q].score
		}
		return list[p].far < list[q].far
	})
	usedI, usedJ := map[int]bool{}, map[int]bool{}
	var out [][2]int
	for _, p := range list {
		if !usedI[p.i] && !usedJ[p.j] {
			usedI[p.i], usedJ[p.j] = true, true
			out = append(out, [2]int{p.i, p.j})
		}
	}
	return out
}

// alike: how sure it is that a became b; 0: another command.
func alike(a, b parsed) int {
	if a.Verb != b.Verb || a.Target != b.Target {
		return 0
	}
	if a.Verb != "add" {
		return 3000
	}
	equal := 0
	for name, v := range a.params {
		if w, ok := b.params[name]; ok && w == v {
			equal++
		}
	}
	share := 1000 * equal / max(len(a.params), len(b.params), 1)
	if n, ok := a.params["name"]; ok && n == b.params["name"] {
		return 2000 + share
	}
	near := a.block == b.block
	if share > 500 || share == 500 && near {
		if near {
			share++ // of two equally alike the one in its place
		}
		return share
	}
	return 0
}

func paramChanges(a, b parsed) []ParamChange {
	var out []ParamChange
	names := make([]string, 0, len(a.params)+len(b.params))
	for n := range a.params {
		names = append(names, n)
	}
	for n := range b.params {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range slices.Compact(names) {
		va, inA := a.params[n]
		vb, inB := b.params[n]
		if inA && inB && va == vb {
			continue
		}
		c := ParamChange{Name: n}
		if inA {
			c.A = &va
		}
		if inB {
			c.B = &vb
		}
		out = append(out, c)
	}
	return out
}
