package routeros

// RouterOS version numbers (SPEC M6.1, M6.6): compared by their parts, so
// 7.9 < 7.10 < 7.24.4, and a pre-release before its release.

import (
	"regexp"
	"strconv"
	"strings"
)

var verPart = regexp.MustCompile(`^(\d+)(?:(alpha|beta|rc)(\d*))?`)

// CompareVersions compares RouterOS versions numerically: 7.9 < 7.10 <
// 7.24.4; a missing part counts as 0 (7.24 == 7.24.0). Suffixes such as
// "beta2" or "rc1" count before the release.
func CompareVersions(a, b string) int {
	pa, pb := versionParts(a), versionParts(b)
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y [2]int
		if i < len(pa) {
			x = pa[i]
		}
		if i < len(pb) {
			y = pb[i]
		}
		for j := 0; j < 2; j++ {
			if x[j] != y[j] {
				if x[j] < y[j] {
					return -1
				}
				return 1
			}
		}
	}
	return 0
}

// versionParts: "7.25beta2" -> [[7 0] [25 -998]] (a pre-release sorts first).
func versionParts(v string) [][2]int {
	var out [][2]int
	words := strings.Fields(v)
	if len(words) == 0 { // a router that gave no version: every part 0
		return nil
	}
	for _, p := range strings.Split(words[0], ".") {
		m := verPart.FindStringSubmatch(p)
		if m == nil {
			out = append(out, [2]int{0, 0})
			continue
		}
		n, _ := strconv.Atoi(m[1])
		pre := 0
		if m[2] != "" {
			k, _ := strconv.Atoi(m[3])
			pre = map[string]int{"alpha": -3000, "beta": -2000, "rc": -1000}[m[2]] + k
		}
		out = append(out, [2]int{n, pre})
	}
	return out
}

// Allowed says whether device-mode lets the router install version:
// allowed-versions is a list such as "7.13+,6.49.8+" — for each major line a
// lowest version ("+") or one exact version — or, since RouterOS 7.25.3 (read
// on a CHR 2026-12-22), of ranges: "7.24.4..7.*,7.23.7..7.23.*", where "*"
// is any version of that line. An empty list allows everything (a RouterOS
// without the setting). A version no entry names is refused, and so is an
// entry written in a way not known here.
func Allowed(list, version string) bool {
	list = strings.TrimSpace(list)
	if list == "" {
		return true
	}
	major := func(v string) string { m, _, _ := strings.Cut(v, "."); return m }
	for _, e := range strings.Split(list, ",") {
		e = strings.TrimSpace(e)
		if from, to, ok := strings.Cut(e, ".."); ok {
			if from != "" && to != "" && CompareVersions(version, from) >= 0 && upTo(version, to) {
				return true
			}
			continue
		}
		min, atLeast := strings.CutSuffix(e, "+")
		if min == "" || major(min) != major(version) {
			continue
		}
		c := CompareVersions(version, min)
		if (atLeast && c >= 0) || (!atLeast && c == 0) {
			return true
		}
	}
	return false
}

// upTo: version is not above last; "7.23.*" is the end of the 7.23 line.
func upTo(version, last string) bool {
	line, any := strings.CutSuffix(last, ".*")
	if any {
		parts := strings.Split(version, ".")
		version = strings.Join(parts[:min(len(parts), strings.Count(line, ".")+1)], ".")
	}
	return CompareVersions(version, line) <= 0
}
