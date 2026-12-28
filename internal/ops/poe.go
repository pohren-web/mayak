package ops

import (
	"fmt"
	"slices"
	"strings"
)

// PoEOrder: the routers of an upgrade in the order they run (SPEC M6.8): as
// given, except that a router comes before every router in the run that
// powers it over PoE, directly or down a chain — also through a device that
// is not in the run: a PSE's reboot cuts the power of all behind it.
// poweredBy: device -> its PSE. A loop (never stored) keeps the given order.
func PoEOrder(ids []int64, poweredBy map[int64]int64) []int64 {
	in := map[int64]bool{}
	for _, id := range ids {
		in[id] = true
	}
	// waits[p]: the routers of the run that p powers — p runs after them
	waits := map[int64]map[int64]bool{}
	for _, d := range ids {
		for _, p := range powerChain(d, poweredBy) {
			if in[p] && p != d {
				if waits[p] == nil {
					waits[p] = map[int64]bool{}
				}
				waits[p][d] = true
			}
		}
	}
	placed := map[int64]bool{}
	out := make([]int64, 0, len(ids))
	for len(out) < len(ids) {
		next := int64(0)
		for _, id := range ids {
			if placed[id] {
				continue
			}
			ready := true
			for d := range waits[id] {
				ready = ready && placed[d]
			}
			if ready {
				next = id
				break
			}
		}
		if next == 0 { // a loop: the rest as given
			for _, id := range ids {
				if !placed[id] {
					placed[id] = true
					out = append(out, id)
				}
			}
			break
		}
		placed[next] = true
		out = append(out, next)
	}
	return out
}

// powerChain: the PSE of d, the PSE of that, and so on.
func powerChain(d int64, poweredBy map[int64]int64) []int64 {
	var out []int64
	seen := map[int64]bool{d: true}
	for p, ok := poweredBy[d]; ok && !seen[p]; p, ok = poweredBy[p] {
		seen[p] = true
		out = append(out, p)
	}
	return out
}

// PoENotes explain the order to the person confirming it: which router goes
// after which because it powers them, and which routers of the run cut the
// power of others when they restart. name: the devices the person sees.
func PoENotes(ids []int64, poweredBy map[int64]int64, name map[int64]string) []string {
	in := map[int64]bool{}
	for _, id := range ids {
		in[id] = true
	}
	var notes []string
	for _, p := range ids {
		var after, cut []string
		hidden := 0
		for d := range poweredBy {
			if d == p || !slices.Contains(powerChain(d, poweredBy), p) {
				continue
			}
			n, seen := name[d]
			switch {
			case in[d]:
				after = append(after, n)
			case seen:
				cut = append(cut, n)
			default:
				hidden++
			}
		}
		if len(after) > 0 {
			slices.Sort(after)
			notes = append(notes, fmt.Sprintf("%s goes after %s: %s power over PoE from it", name[p], strings.Join(after, ", "), theyGet(len(after))))
		}
		if len(cut) > 0 || hidden > 0 {
			slices.Sort(cut)
			if hidden > 0 {
				cut = append(cut, fmt.Sprintf("%d you do not see", hidden))
			}
			notes = append(notes, fmt.Sprintf("%s restarting cuts the power of %s (not in this run)", name[p], strings.Join(cut, ", ")))
		}
	}
	return notes
}

func theyGet(n int) string {
	if n == 1 {
		return "it gets"
	}
	return "they get"
}
