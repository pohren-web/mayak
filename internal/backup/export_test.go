package backup

import (
	"fmt"
	"math/rand/v2"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

const exportA = `# 2026-09-27 03:00:01 by RouterOS 7.24.4
# software id = AB12-CD34
#
# model = S53UG+5HaxD2HaxD&FG621-EA
# serial number = HGB0000000
/interface bridge
add admin-mac=02:00:00:00:00:01 auto-mac=no comment=defconf name=bridge
/ip address
add address=192.168.88.1/24 comment=defconf interface=bridge network=192.168.88.0
/system identity
set name=home
`

func TestAnalyzeAndNormalize(t *testing.T) {
	a := Analyze(exportA)
	if !a.Complete || a.RouterOS != "7.24.4" || a.Size != len(exportA) || len(a.SHA256) != 64 {
		t.Fatalf("complete export: %+v", a)
	}
	// the same configuration exported later: only the time line differs
	later := strings.Replace(exportA, "03:00:01", "09:15:44", 1)
	if Analyze(later).SHA256 != a.SHA256 {
		t.Fatal("an unchanged configuration exported later counts as a change")
	}
	// CRLF from another path, trailing spaces: still the same
	if Analyze(strings.ReplaceAll(exportA, "\n", " \r\n")).SHA256 != a.SHA256 {
		t.Fatal("line ends or trailing spaces count as a change")
	}
	changed := strings.Replace(exportA, "set name=home", "set name=home-2", 1)
	if Analyze(changed).SHA256 == a.SHA256 {
		t.Fatal("a real change is not seen")
	}
}

func TestIncompleteExports(t *testing.T) {
	for name, text := range map[string]string{
		"empty":     "",
		"no header": "/ip address\nadd address=10.0.0.1/24 interface=ether1\n",
		"failed menu": strings.Replace(exportA, "/system identity",
			`#error exporting "/ip/ipsec/policy" (timeout)`+"\n/system identity", 1),
	} {
		if info := Analyze(text); info.Complete || info.Problem == "" {
			t.Errorf("%s: counted complete: %+v", name, info)
		}
	}
	// older RouterOS header date format (mmm/dd/yyyy)
	old := strings.Replace(exportA, "2026-09-27 03:00:01", "sep/27/2026 03:00:01", 1)
	if info := Analyze(old); !info.Complete || info.RouterOS != "7.24.4" {
		t.Fatalf("older header format: %+v", info)
	}
}

func TestDiff(t *testing.T) {
	b := strings.Replace(exportA, "set name=home", "set name=home-2", 1)
	b = strings.Replace(b, "/ip address\n", "/ip address\nadd address=10.9.9.1/24 interface=ether5 network=10.9.9.0\n", 1)
	b = strings.Replace(b, "09:15:44", "", 1)
	lines := Diff(exportA, strings.Replace(b, "03:00:01", "11:11:11", 1))
	var minus, plus []string
	for _, l := range lines {
		switch l.Op {
		case "-":
			minus = append(minus, l.Text)
		case "+":
			plus = append(plus, l.Text)
		}
	}
	if strings.Join(minus, "|") != "set name=home" ||
		strings.Join(plus, "|") != "add address=10.9.9.1/24 interface=ether5 network=10.9.9.0|set name=home-2" {
		t.Fatalf("diff -%v +%v", minus, plus)
	}
	// every line of both sides appears once, in order, with its line numbers
	na, nb := 0, 0
	for _, l := range lines {
		if l.Op != "+" {
			na++
			if l.A != na {
				t.Fatalf("A numbering broken at %+v", l)
			}
		}
		if l.Op != "-" {
			nb++
			if l.B != nb {
				t.Fatalf("B numbering broken at %+v", l)
			}
		}
	}
	if same := Diff(exportA, exportA); len(same) == 0 || same[0].Op != " " {
		t.Fatal("identical exports")
	}
	if d := Diff("", "x\n"); len(d) != 2 || d[1].Op != "+" { // "" normalizes to a single empty line
		t.Fatalf("from empty: %+v", d)
	}
}

// Audit D8: a comparison is correct, shortest where that is affordable, and
// its memory does not grow with the square of the difference.
func TestDiffIsCorrectAndShortest(t *testing.T) {
	rnd := rand.New(rand.NewPCG(1, 2))
	for range 3000 {
		a, b := make([]string, rnd.IntN(14)+1), make([]string, rnd.IntN(14)+1)
		for i := range a {
			a[i] = string(rune('a' + rnd.IntN(4)))
		}
		for i := range b {
			b[i] = string(rune('b' + rnd.IntN(4)))
		}
		lines := Diff(strings.Join(a, "\n"), strings.Join(b, "\n"))
		if same := checkDiff(t, a, b, lines); same != lcs(a, b) {
			t.Fatalf("%v -> %v: %d lines kept, the most is %d", a, b, same, lcs(a, b))
		}
	}
}

// checkDiff: the lines give both texts back, with their numbers; it returns
// how many are kept.
func checkDiff(t *testing.T, a, b []string, lines []Line) (same int) {
	t.Helper()
	i, j := 0, 0
	for _, l := range lines {
		okA, okB := l.Op != "+", l.Op != "-"
		if okA {
			if i >= len(a) || a[i] != l.Text || l.A != i+1 {
				t.Fatalf("old line %d: %+v", i+1, l)
			}
			i++
		}
		if okB {
			if j >= len(b) || b[j] != l.Text || l.B != j+1 {
				t.Fatalf("new line %d: %+v", j+1, l)
			}
			j++
		}
		if okA && okB {
			same++
		}
	}
	if i != len(a) || j != len(b) {
		t.Fatalf("%d of %d old and %d of %d new lines shown", i, len(a), j, len(b))
	}
	return same
}

func lcs(a, b []string) int {
	row := make([]int, len(b)+1)
	for _, x := range a {
		prev := 0
		for j, y := range b {
			keep := row[j+1]
			if x == y {
				row[j+1] = prev + 1
			} else {
				row[j+1] = max(row[j+1], row[j])
			}
			prev = keep
		}
	}
	return row[len(b)]
}

func TestDiffOfLargeExportsStaysSmall(t *testing.T) {
	measure := func(name string, a, b []string) {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		start := time.Now()
		lines := Diff(strings.Join(a, "\n"), strings.Join(b, "\n"))
		took := time.Since(start)
		runtime.ReadMemStats(&after)
		checkDiff(t, a, b, lines)
		mb := (after.TotalAlloc - before.TotalAlloc) >> 20
		t.Logf("%s: %d MB, %v", name, mb, took)
		if mb > 150 || took > 20*time.Second {
			t.Errorf("%s took %d MB and %v", name, mb, took)
		}
	}
	const n = 30000
	a, b, c := make([]string, n), make([]string, n), make([]string, n)
	for i := range a {
		a[i] = fmt.Sprintf("add address=198.51.%d.%d list=x", i/256, i%256)
		b[i] = fmt.Sprintf("add address=203.0.%d.%d list=x", i/256, i%256)
		c[n-1-i] = a[i]
	}
	measure("nothing in common", a, b)
	measure("the same lines, the other way round", a, c)
	shuffled := slices.Clone(a)
	rand.New(rand.NewPCG(3, 4)).Shuffle(n, func(i, j int) { shuffled[i], shuffled[j] = shuffled[j], shuffled[i] })
	measure("the same lines, shuffled", a, shuffled)
}
