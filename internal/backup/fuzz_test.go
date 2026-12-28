package backup

// Fuzz test of the export comparison (overnight fuzzing,
// the review of 2026-12-17): the router writes the exports.

import (
	"strings"
	"testing"
)

// FuzzDiff: Diff is an edit script - its lines rebuild both normalized
// exports in order; an export compared with itself has no change; Analyze
// never panics.
func FuzzDiff(f *testing.F) {
	later := strings.Replace(exportA, "home", "office", 1)
	for _, p := range [][2]string{{exportA, later}, {exportA, exportA}, {"", exportA}, {"a\r\nb\r\n", "b\nc"},
		{"# 2026-09-27 03:00:01 by RouterOS 7.24.4\n#error exporting /x\n", "x"}, {"\n\n\n", ""}} {
		f.Add(p[0], p[1])
	}
	f.Fuzz(func(t *testing.T, a, b string) {
		Analyze(a)
		x := strings.Split(strings.TrimRight(Normalize(a), "\n"), "\n")
		y := strings.Split(strings.TrimRight(Normalize(b), "\n"), "\n")
		lines := Diff(a, b)
		i, j := 0, 0
		for _, l := range lines {
			switch l.Op {
			case " ":
				if l.A != i+1 || l.B != j+1 || i >= len(x) || j >= len(y) || x[i] != l.Text || y[j] != l.Text {
					t.Fatalf("same line %+v at a%d b%d", l, i+1, j+1)
				}
				i, j = i+1, j+1
			case "-":
				if l.A != i+1 || i >= len(x) || x[i] != l.Text {
					t.Fatalf("removed line %+v at a%d", l, i+1)
				}
				i++
			case "+":
				if l.B != j+1 || j >= len(y) || y[j] != l.Text {
					t.Fatalf("added line %+v at b%d", l, j+1)
				}
				j++
			default:
				t.Fatalf("op %q", l.Op)
			}
		}
		if i != len(x) || j != len(y) {
			t.Fatalf("the script covers a%d/%d b%d/%d", i, len(x), j, len(y))
		}
		for _, l := range Diff(a, a) {
			if l.Op != " " {
				t.Fatalf("an export differs from itself: %+v", l)
			}
		}
	})
}
