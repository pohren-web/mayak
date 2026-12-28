package logrules

import (
	"context"
	"testing"
	"time"
)

func i64(v int64) *int64 { return &v }

// SPEC M17.4: N matching lines within M minutes on one device fire once;
// quiet afterwards for that device; scope, topic and severity hold.
func TestEngine(t *testing.T) {
	r := Rule{ID: 1, Name: "flapping", Pattern: `ether\d+ link (down|up)`, Regex: true, Topic: "interface", Severity: 6, Count: 3, Minutes: 5, Quiet: 30}
	if err := Check(&r); err != nil {
		t.Fatal(err)
	}
	tags := func(id int64) []string { return map[int64][]string{1: {"core"}, 2: {"edge"}}[id] }
	base := time.Date(2026, 11, 21, 10, 0, 0, 0, time.UTC).UnixMilli()
	min := int64(60000)
	l := func(dev int64, at int64, msg string) Line {
		return Line{TS: base + at, DeviceID: dev, Severity: 6, Topics: "interface,info", Message: msg}
	}
	lines := []Line{
		l(1, 0, "ether2 link down"), l(1, 1*min, "ether2 link up"), l(2, 1*min, "ether5 link down"),
		l(1, 2*min, "ether2 link down"),                                  // third within 5 min on device 1: fires
		l(1, 3*min, "ether2 link up"),                                    // quiet
		l(2, 10*min, "ether5 link up"), l(2, 11*min, "ether5 link down"), // device 2: its first is out of the window by now
		l(1, 40*min, "ether2 link down"), l(1, 41*min, "ether2 link up"), // past the quiet period, 3 within 5 min again with...
		l(1, 42*min, "ether2 link down"),
		{TS: base + 43*min, DeviceID: 1, Severity: 6, Topics: "system,info", Message: "ether2 link down"},     // other topic
		{TS: base + 43*min, DeviceID: 1, Severity: 7, Topics: "interface,debug", Message: "ether2 link down"}, // less urgent
	}
	got := Try(r, lines, tags)
	if len(got) != 2 || got[0].DeviceID != 1 || got[0].At.UnixMilli() != base+2*min || got[0].Lines != 3 || got[1].At.UnixMilli() != base+42*min {
		t.Fatalf("fires: %+v", got)
	}
	if len(got[0].Sample) != 3 || got[0].Sample[2] != "ether2 link down" {
		t.Fatalf("sample: %v", got[0].Sample)
	}
	r.Tag = "edge"
	if got := Try(r, lines, tags); len(got) != 0 {
		t.Fatalf("a tag outside the scope fired: %+v", got)
	}
	r.Tag, r.DeviceID, r.Count = "", i64(2), 2
	if got := Try(r, lines, tags); len(got) != 1 || got[0].DeviceID != 2 {
		t.Fatalf("one device: %+v", got)
	}
	// plain text, any case; quiet 0: again after N new lines
	p := Rule{ID: 2, Name: "x", Pattern: "LOGIN FAILURE", Severity: 7, Count: 2, Minutes: 60}
	var ls []Line
	for i := int64(0); i < 5; i++ {
		ls = append(ls, Line{TS: base + i*min, DeviceID: 3, Severity: 4, Message: "login failure for user admin from 203.0.113.5 via ssh"})
	}
	if got := Try(p, ls, tags); len(got) != 2 {
		t.Fatalf("quiet 0: %d fires, want 2", len(got))
	}
}

func TestCheck(t *testing.T) {
	ok := Rule{Name: "n", Pattern: "p", Severity: 7, Count: 1, Minutes: 1}
	if err := Check(&ok); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []Rule{
		{Name: "", Pattern: "p", Severity: 7, Count: 1, Minutes: 1},
		{Name: "n", Pattern: "", Severity: 7, Count: 1, Minutes: 1},
		{Name: "n", Pattern: "(", Regex: true, Severity: 7, Count: 1, Minutes: 1},
		{Name: "n", Pattern: "p", Severity: 8, Count: 1, Minutes: 1},
		{Name: "n", Pattern: "p", Severity: 7, Count: 0, Minutes: 1},
		{Name: "n", Pattern: "p", Severity: 7, Count: 1, Minutes: 1441},
		{Name: "n", Pattern: "p", Severity: 7, Count: 1, Minutes: 1, Quiet: -1},
		{Name: "n", Pattern: "p", Topic: "a,b", Severity: 7, Count: 1, Minutes: 1},
	} {
		if err := Check(&bad); err == nil {
			t.Errorf("accepted: %+v", bad)
		}
	}
}

type fakeStore struct {
	rules []Rule
	fired int
}

func (f *fakeStore) LogRules(context.Context) ([]Rule, error)               { return f.rules, nil }
func (f *fakeStore) DeviceTags(context.Context) (map[int64][]string, error) { return nil, nil }
func (f *fakeStore) RuleFired(context.Context, int64, int64, time.Time, int, string) error {
	f.fired++
	return nil
}

// At most CapPerMinute firings a minute are told, across all rules.
func TestServiceCap(t *testing.T) {
	st := &fakeStore{rules: []Rule{{ID: 1, Name: "any", Pattern: "x", Severity: 7, Count: 1, Minutes: 1, Enabled: true}}}
	told := 0
	s := &Service{Store: st, OnFire: func(Fire) { told++ }}
	at := time.Now().Truncate(time.Minute).UnixMilli()
	var lines []Line
	for d := int64(1); d <= 50; d++ {
		lines = append(lines, Line{TS: at + d, DeviceID: d, Severity: 6, Message: "x"})
	}
	s.Observe(context.Background(), lines)
	if told != CapPerMinute || st.fired != CapPerMinute {
		t.Fatalf("told %d, stored %d; want %d", told, st.fired, CapPerMinute)
	}
	s.Observe(context.Background(), []Line{{TS: at + 61000, DeviceID: 99, Severity: 6, Message: "x"}})
	if told != CapPerMinute+1 {
		t.Fatal("the next minute starts a new count")
	}
}
