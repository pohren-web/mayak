package ops

import (
	"reflect"
	"strings"
	"testing"
)

func TestPoEOrder(t *testing.T) {
	// 1 powers 2, 2 powers 3; 5 powers 6; 4 is on its own
	by := map[int64]int64{2: 1, 3: 2, 6: 5}
	for _, c := range []struct {
		name string
		in   []int64
		want []int64
	}{
		{"no PoE: as given", []int64{4, 9, 7}, []int64{4, 9, 7}},
		{"a PSE after the device it powers", []int64{1, 2}, []int64{2, 1}},
		{"a chain, from the far end", []int64{1, 2, 3}, []int64{3, 2, 1}},
		{"the others keep their place", []int64{4, 1, 7, 2}, []int64{4, 7, 2, 1}},
		{"through a device not in the run", []int64{1, 3}, []int64{3, 1}},
		{"already right: unchanged", []int64{3, 6, 2, 5, 1}, []int64{3, 6, 2, 5, 1}},
		{"two trees", []int64{5, 1, 6, 2}, []int64{6, 5, 2, 1}},
	} {
		if got := PoEOrder(c.in, by); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
	// a loop is never stored; if one were, nothing is lost or repeated
	if got := PoEOrder([]int64{1, 2, 3}, map[int64]int64{1: 2, 2: 1}); len(got) != 3 {
		t.Fatalf("a loop lost or repeated a router: %v", got)
	}
}

func TestPoENotes(t *testing.T) {
	by := map[int64]int64{2: 1, 3: 2, 6: 1, 7: 1}
	name := map[int64]string{1: "sw", 2: "ap-a", 3: "ap-b", 6: "cam"} // 7: not visible
	notes := PoENotes([]int64{3, 2, 1}, by, name)
	want := []string{
		"ap-a goes after ap-b: it gets power over PoE from it",
		"sw goes after ap-a, ap-b: they get power over PoE from it",
		"sw restarting cuts the power of cam, 1 you do not see (not in this run)",
	}
	if !reflect.DeepEqual(notes, want) {
		t.Fatalf("notes:\n%s\nwant:\n%s", strings.Join(notes, "\n"), strings.Join(want, "\n"))
	}
	if n := PoENotes([]int64{4}, by, name); len(n) != 0 {
		t.Fatalf("notes for a router without PoE: %v", n)
	}
}
