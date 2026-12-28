// Package backup takes configuration backups (SPEC M7): the text export of
// every router on a schedule, kept without duplicates, checked for
// completeness, compared, pruned.
package backup

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"
)

// Info describes one export.
type Info struct {
	RouterOS string // from the header
	SHA256   string // of the export without its time line
	Size     int
	Complete bool
	Problem  string // why it is not complete
}

var headerRe = regexp.MustCompile(`^# (\S+ \S+|\w{3}/\d\d/\d{4} \d\d:\d\d:\d\d) by RouterOS (\S+)`)

// Normalize: the export without the header line that carries the time (and
// the version, which is compared separately), with uniform line ends — two
// exports of an unchanged configuration are then equal (M7.1, M7.6).
func Normalize(text string) string {
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	out := lines[:0]
	for i, l := range lines {
		if i == 0 && headerRe.MatchString(l) {
			continue
		}
		out = append(out, strings.TrimRight(l, " "))
	}
	return strings.TrimRight(strings.Join(out, "\n"), "\n") + "\n"
}

// Analyze checks an export (M7.2). Complete means: it starts with the
// RouterOS header, and no menu failed to export ("#error exporting ..." since
// RouterOS 7.11). A truncated or failed export is kept for inspection but is
// never offered as a restore point.
func Analyze(text string) Info {
	norm := Normalize(text)
	sum := sha256.Sum256([]byte(norm))
	info := Info{SHA256: hex.EncodeToString(sum[:]), Size: len(text)}
	first, _, _ := strings.Cut(strings.TrimLeft(text, "\r\n"), "\n")
	m := headerRe.FindStringSubmatch(strings.TrimRight(first, "\r"))
	switch {
	case strings.TrimSpace(text) == "":
		info.Problem = "empty export"
	case m == nil:
		info.Problem = "no RouterOS export header: not a complete export"
	default:
		info.RouterOS = m[2]
		info.Complete = true
	}
	for _, l := range strings.Split(norm, "\n") {
		if strings.HasPrefix(l, "#error exporting") {
			info.Complete = false
			info.Problem = "the router could not export every menu: " + strings.TrimPrefix(l, "#error exporting ")
			break
		}
	}
	return info
}

// ---- diff ------------------------------------------------------------------

// Line is one line of a comparison: Op ' ' same, '-' only in A, '+' only in B.
type Line struct {
	Op   string `json:"op"`
	A    int    `json:"a,omitempty"` // 1-based line number in A
	B    int    `json:"b,omitempty"` // 1-based line number in B
	Text string `json:"text"`
}

// Diff compares two exports line by line (normalized: the time line is
// ignored): Myers' algorithm in its linear-space form, so memory grows with
// the size of the exports and not with the square of their difference
// (audit D8: 3000 different lines took 593 MB). Within a changed block the
// removed lines come before the added ones.
func Diff(a, b string) []Line {
	x := strings.Split(strings.TrimRight(Normalize(a), "\n"), "\n")
	y := strings.Split(strings.TrimRight(Normalize(b), "\n"), "\n")
	sameA, sameB := same(x, y)
	out := make([]Line, 0, max(len(x), len(y)))
	i, j := 0, 0
	for i < len(x) || j < len(y) {
		switch {
		case i < len(x) && !sameA[i]:
			out = append(out, Line{Op: "-", A: i + 1, Text: x[i]})
			i++
		case j < len(y) && !sameB[j]:
			out = append(out, Line{Op: "+", B: j + 1, Text: y[j]})
			j++
		default:
			out = append(out, Line{Op: " ", A: i + 1, B: j + 1, Text: x[i]})
			i, j = i+1, j+1
		}
	}
	return out
}

// same marks what x and y have in common, in its order: the longest such row,
// or nearly (diffEffort).
func same(x, y []string) (sameA, sameB []bool) {
	// lines as numbers; a line the other side does not have at all can only
	// be a change: left out of the search, which makes two exports with little
	// in common the quick case
	seen := map[string]int32{}
	number := func(lines []string) []int32 {
		out := make([]int32, len(lines))
		for i, l := range lines {
			n, ok := seen[l]
			if !ok {
				n = int32(len(seen))
				seen[l] = n
			}
			out[i] = n
		}
		return out
	}
	nx, ny := number(x), number(y)
	inX, inY := make([]bool, len(seen)), make([]bool, len(seen))
	for _, n := range nx {
		inX[n] = true
	}
	for _, n := range ny {
		inY[n] = true
	}
	d := differ{sameA: make([]bool, len(x)), sameB: make([]bool, len(y))}
	for i, n := range nx {
		if inY[n] {
			d.a, d.atA = append(d.a, n), append(d.atA, i)
		}
	}
	for j, n := range ny {
		if inX[n] {
			d.b, d.atB = append(d.b, n), append(d.atB, j)
		}
	}
	d.compare(0, len(d.a), 0, len(d.b))
	return d.sameA, d.sameB
}

// differ marks the lines both sides keep.
type differ struct {
	a, b         []int32 // the lines worth comparing, as numbers
	atA, atB     []int   // where they stand in the exports
	sameA, sameB []bool
	fwd, back    []int32 // the furthest points of one search, by diagonal
}

// diffEffort: after so many steps from each end a search takes the furthest
// point it reached instead of the best one. The result is a correct
// comparison, perhaps not the shortest; the time stays in proportion to the
// size of the exports.
const diffEffort = 2048

func (d *differ) compare(a0, a1, b0, b1 int) {
	for {
		for a0 < a1 && b0 < b1 && d.a[a0] == d.b[b0] {
			d.same(a0, b0)
			a0, b0 = a0+1, b0+1
		}
		for a0 < a1 && b0 < b1 && d.a[a1-1] == d.b[b1-1] {
			a1, b1 = a1-1, b1-1
			d.same(a1, b1)
		}
		if a0 == a1 || b0 == b1 {
			return
		}
		i, j := d.split(a0, a1, b0, b1)
		if i == a0 && j == b0 || i == a1 && j == b1 {
			return // nothing in common is left
		}
		d.compare(a0, i, b0, j)
		a0, b0 = i, j
	}
}

func (d *differ) same(i, j int) { d.sameA[d.atA[i]], d.sameB[d.atB[j]] = true, true }

// split: a point on a shortest way from (a0, b0) to (a1, b1), about its
// middle: searched from both ends at once until the two meet.
func (d *differ) split(a0, a1, b0, b1 int) (int, int) {
	n, m := a1-a0, b1-b0
	delta := n - m
	steps := min((n+m+1)/2, diffEffort)
	off := steps + 1
	if len(d.fwd) < 2*off+1 {
		d.fwd, d.back = make([]int32, 2*off+1), make([]int32, 2*off+1)
	}
	f, r := d.fwd, d.back
	f[off+1], r[off+1] = 0, 0
	bestI, bestJ := 0, 0
	for s := 0; s <= steps; s++ {
		for k := -s; k <= s; k += 2 {
			var i int
			if k == -s || k != s && f[off+k-1] < f[off+k+1] {
				i = int(f[off+k+1])
			} else {
				i = int(f[off+k-1]) + 1
			}
			j := i - k
			for i < n && j < m && i >= 0 && j >= 0 && d.a[a0+i] == d.b[b0+j] {
				i, j = i+1, j+1
			}
			f[off+k] = int32(i)
			if i <= n && j <= m && j >= 0 && i+j > bestI+bestJ {
				bestI, bestJ = i, j
			}
			if c := delta - k; delta&1 != 0 && c >= -(s-1) && c <= s-1 && i+int(r[off+c]) >= n {
				return a0 + min(i, n), b0 + min(max(j, 0), m)
			}
		}
		for k := -s; k <= s; k += 2 {
			var i int
			if k == -s || k != s && r[off+k-1] < r[off+k+1] {
				i = int(r[off+k+1])
			} else {
				i = int(r[off+k-1]) + 1
			}
			j := i - k
			for i < n && j < m && i >= 0 && j >= 0 && d.a[a1-1-i] == d.b[b1-1-j] {
				i, j = i+1, j+1
			}
			r[off+k] = int32(i)
			if c := delta - k; delta&1 == 0 && c >= -s && c <= s && i+int(f[off+c]) >= n {
				return a1 - min(i, n), b1 - min(max(j, 0), m)
			}
		}
	}
	return a0 + bestI, b0 + bestJ
}

// Statement: one command of an export with the section it stands in.
type Statement struct {
	Line    int    `json:"line"` // where it starts, from 1
	Section string `json:"section"`
	Text    string `json:"text"`
}

// Statements splits an export into its commands. RouterOS wraps a long one
// with a backslash at the end of the line - in the middle of a word, too -
// and indents the rest: such lines are joined. A space that would begin the
// rest is written "\_": it is a space again. Comments of the export (#) are
// left out.
func Statements(text string) []Statement {
	var out []Statement
	section := ""
	lines := strings.Split(text, "\n")
	for i := 0; i < len(lines); i++ {
		start, l := i+1, strings.TrimRight(lines[i], "\r")
		for wrapped(l) && i+1 < len(lines) {
			i++
			rest := strings.TrimLeft(strings.TrimRight(lines[i], "\r"), " \t")
			if after, ok := strings.CutPrefix(rest, `\_`); ok {
				rest = " " + after
			}
			l = l[:len(l)-1] + rest
		}
		switch {
		case strings.TrimSpace(l) == "" || strings.HasPrefix(l, "#"):
		case strings.HasPrefix(l, "/"):
			section = strings.TrimSpace(l)
		default:
			out = append(out, Statement{Line: start, Section: section, Text: l})
		}
	}
	return out
}

// wrapped: the line ends with a backslash that is not itself escaped.
func wrapped(l string) bool {
	n := 0
	for n < len(l) && l[len(l)-1-n] == '\\' {
		n++
	}
	return n%2 == 1
}

// Find returns the commands with q in them (any case) and how many there
// are, at most limit of them. A q that starts with "/" is looked for in the
// section and the command together ("/ip dns set").
func Find(text, q string, limit int) (hits []Statement, total int) {
	q = strings.ToLower(q)
	for _, st := range Statements(text) {
		in := st.Text
		if strings.HasPrefix(q, "/") {
			in = st.Section + " " + st.Text
		}
		if !strings.Contains(strings.ToLower(in), q) {
			continue
		}
		if total++; len(hits) < limit {
			hits = append(hits, st)
		}
	}
	return hits, total
}
