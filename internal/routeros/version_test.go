package routeros

import "testing"

func TestCompareVersions(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"7.9", "7.10", -1}, {"7.24", "7.24.0", 0}, {"7.24.4", "7.24", 1}, {"7.25beta2", "7.25", -1},
		{"7.25rc1", "7.25beta9", 1}, {"7.24.4 (stable)", "7.24.4", 0}, {"6.49.18", "7.1", -1},
		{"", "7.1", -1}, {" ", "", 0},
	} {
		if got := CompareVersions(c.a, c.b); got != c.want {
			t.Errorf("%s vs %s: %d, want %d", c.a, c.b, got, c.want)
		}
	}
}

// device-mode allowed-versions as RouterOS 7.24.4 shows it: "7.13+,6.49.8+"
func TestAllowed(t *testing.T) {
	const ranges = "7.24.4..7.*,7.23.7..7.23.*,6.49.22..6.49.*"
	for _, c := range []struct {
		list, v string
		want    bool
	}{
		{"7.13+,6.49.8+", "7.24.4", true},
		{"7.13+,6.49.8+", "7.13", true},
		{"7.13+,6.49.8+", "7.12.1", false},
		{"7.13+,6.49.8+", "6.49.18", true},
		{"7.13+,6.49.8+", "6.48.6", false},
		{"7.25+", "7.24.4", false},
		{"7.24.4", "7.24.4", true},
		{"7.24.4", "7.24.5", false},
		{"", "7.24.4", true},
		{"6.49.8+", "7.24.4", false}, // major 7 not listed
		// as RouterOS 7.25.3 writes it (CHR, 2026-12-22)
		{ranges, "7.25.3", true}, {ranges, "7.24.4", true}, {ranges, "7.31", true}, {ranges, "7.24.3", false}, {ranges, "7.24", false},
		{ranges, "7.23.7", true}, {ranges, "7.23.12", true}, {ranges, "7.23.6", false}, {ranges, "7.22.9", false},
		{ranges, "6.49.22", true}, {ranges, "6.49.18", false}, {ranges, "8.0", false}, {ranges, "7.26beta1", true},
		{"7.24.4..7.25.1", "7.25.1", true}, {"7.24.4..7.25.1", "7.25.2", false}, {"..7.*", "7.25.3", false}, {"7.24.4..", "7.25.3", false},
	} {
		if got := Allowed(c.list, c.v); got != c.want {
			t.Errorf("%q allows %s: %v, want %v", c.list, c.v, got, c.want)
		}
	}
}
