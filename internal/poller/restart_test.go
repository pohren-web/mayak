package poller

import "testing"

func TestRestarted(t *testing.T) {
	s := func(v string) *string { return &v }
	for _, c := range []struct {
		before string
		now    *string
		want   bool
	}{
		{"1w2d03:04:05", s("4m12s"), true},     // RouterOS, then after a restart
		{"4m12s", s("5m12s"), false},           // it went on
		{"12d 5h 30m", s("0m7s"), true},        // the simulator's
		{"12d 5h 30m", s("12d 5h 30m"), false}, // unchanged
		{"", s("1m"), false},                   // never read before
		{"1d", nil, false},                     // not read now
		{"not a time", s("1s"), false},         // what does not parse is no restart
		{"1w09:15:28", s("1w9h15m29s"), false}, // two ways of printing the same
		{"1w09:15:28", s("1w9h15m27s"), true},
	} {
		if got := restarted(c.before, c.now); got != c.want {
			t.Errorf("%q → %v: %v", c.before, c.now, got)
		}
	}
}
