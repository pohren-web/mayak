package ids

import (
	"path/filepath"
	"testing"
	"time"

	"mayak/internal/fleet"
	"mayak/internal/store"
)

// Queue 87: only watched hours count; an hour Mayak was stopped and a long
// silence of every router are holes, a quiet hour or two are not.
func TestMeasured(t *testing.T) {
	const hour = int64(3600000)
	start := int64(500000) * hour
	now := time.UnixMilli(start + 200*hour + 5*60000)
	var watched []fleet.WatchedHour
	for i := int64(0); i < 200; i++ {
		h := fleet.WatchedHour{At: start + i*hour, Minutes: 60, Messages: 10}
		switch {
		case i >= 10 && i < 14: // stopped: no row
			continue
		case i == 20:
			h.Minutes = 25 // most of it stopped
		case i >= 30 && i < 32: // a quiet night
			h.Messages = 0
		case i >= 40 && i < 50: // nobody's log came
			h.Messages = 0
		}
		watched = append(watched, h)
	}
	found := []fleet.OffenderHour{
		{At: start - 2*hour, InLogs: 99, Asked: true}, // before it began
		{At: start + 5*hour, Reported: 9, InLogs: 3, Asked: true},
		{At: start + 70*hour, Reported: 12, InLogs: 12, Asked: true},
	}
	m := measured(start, watched, found, 20, now)
	if m.Hours != 200-4-1-10 || !m.Done || m.ReadyAt != nil {
		t.Errorf("hours: %+v", m)
	}
	want := []Hole{{start + 10*hour, start + 14*hour, "stopped"}, {start + 20*hour, start + 21*hour, "stopped"}, {start + 40*hour, start + 50*hour, "silent"}}
	if len(m.Holes) != 3 || m.Holes[0] != want[0] || m.Holes[1] != want[1] || m.Holes[2] != want[2] {
		t.Errorf("holes: %+v", m.Holes)
	}
	if m.Total != 15 || m.Peak != 12 || *m.PeakAt != start+70*hour || m.Suggest != 30 {
		t.Errorf("numbers: %+v", m)
	}
	if m := measured(start, watched, found, 24, now); m.Suggest != 0 {
		t.Errorf("twice the busiest hour fits: %+v", m)
	}
	// begun within an hour: that hour is not whole
	m = measured(start+30*60000, watched, nil, 20, time.UnixMilli(start+9*hour))
	if m.Hours != 8 || m.Done || *m.ReadyAt != start+9*hour+160*hour || m.PeakAt != nil {
		t.Errorf("begun: %+v", m)
	}
}

// N3 (queue 124): hours older than measureKept are deleted; a measurement
// that goes on for longer does not call them missed.
func TestMeasuredForLongerThanKept(t *testing.T) {
	const hour = int64(3600000)
	start := int64(500000) * hour
	now := time.UnixMilli(start + 1000*hour + 5*60000)
	kept := now.Add(-measureKept).UnixMilli()
	var watched []fleet.WatchedHour
	for at := start; at < start+1000*hour; at += hour {
		if at >= kept/hour*hour { // what PruneWatched leaves
			watched = append(watched, fleet.WatchedHour{At: at, Minutes: 60, Messages: 1})
		}
	}
	m := measured(start, watched, []fleet.OffenderHour{{At: start + 990*hour, InLogs: 2, Asked: true}}, 20, now)
	if len(m.Holes) != 0 || !m.Done || m.Hours != 719 || m.Since != kept || m.Total != 2 {
		t.Errorf("%+v", m)
	}
	// a hole within what is kept is still one
	m = measured(start, watched[:len(watched)-10], nil, 20, now)
	if len(m.Holes) != 1 || m.Holes[0] != (Hole{start + 990*hour, start + 1000*hour, "stopped"}) {
		t.Errorf("holes: %+v", m.Holes)
	}
}

// Queue 160: an hour counts when any router sent its log; of one router it
// says something only since its own log comes, and only if a block could
// follow from it.
func TestMeasuredHours(t *testing.T) {
	const hour = int64(3600000)
	start := int64(500000) * hour
	var watched []fleet.WatchedHour
	for i := int64(0); i < 200; i++ {
		if i < 150 || i >= 160 { // ten hours Mayak was stopped
			watched = append(watched, fleet.WatchedHour{At: start + i*hour, Minutes: 60, Messages: 1})
		}
	}
	m := measured(start, watched, nil, 20, time.UnixMilli(start+200*hour))
	for name, c := range map[string]struct {
		lacks []string
		since int64
		want  int
	}{
		"from the beginning":     {nil, start - 5*hour, 190},
		"joined later":           {nil, start + 100*hour, 90},
		"joined within an hour":  {nil, start + 100*hour + 1, 89},
		"joined just now":        {nil, start + 200*hour, 0},
		"offline now":            {[]string{LackOffline}, start + 100*hour, 90},
		"its log does not come":  {[]string{LackSyslog, LackLogAsked}, start, 0},
		"its log cannot be read": {[]string{LackLogUnread}, start, 0},
		"never heard of":         {nil, 0, 0},
	} {
		if got := MeasuredHours(&m, c.lacks, fleet.Heard{TrustedSince: c.since}); got != c.want {
			t.Errorf("%s: %d hours, want %d", name, got, c.want)
		}
	}
	if got := MeasuredHours(nil, nil, fleet.Heard{TrustedSince: start}); got != 0 {
		t.Errorf("nothing measured: %d", got)
	}
}

// Since when a router's log comes the trusted way: a week without it, and it
// begins anew; what came another way changes nothing.
func TestTrustedSince(t *testing.T) {
	ctx := t.Context()
	db, err := store.Open(filepath.Join(t.TempDir(), "mayak.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	st := &fleet.Store{DB: db}
	r, err := db.Exec("INSERT INTO devices (name, host) VALUES ('r', '192.0.2.1')")
	if err != nil {
		t.Fatal(err)
	}
	id, _ := r.LastInsertId()
	const day = int64(24 * 3600000)
	base := int64(20000) * day
	for i, c := range []struct{ trusted, other, want int64 }{
		{0, base, 0},
		{base + day, 0, base + day},
		{base + 2*day, 0, base + day},
		{0, base + 3*day, base + day},
		{base + 9*day, 0, base + day},         // exactly a week
		{base + 17*day, 0, base + 17*day},     // more than one
		{base + 17*day + 1, 0, base + 17*day}, // and on
	} {
		if err := st.SaveHeard(ctx, id, c.trusted, c.other, 0); err != nil {
			t.Fatal(err)
		}
		h, err := st.HeardAll(ctx)
		if err != nil || h[id].TrustedSince != c.want {
			t.Fatalf("step %d: since %d, want %d (%v)", i, h[id].TrustedSince, c.want, err)
		}
	}
}

// The measurement begins anew when the rules change, and goes on when only
// the mode or the safety stop does.
func TestMeasureBegins(t *testing.T) {
	ctx := t.Context()
	db, err := store.Open(filepath.Join(t.TempDir(), "mayak.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	cfg := Config{Mode: "audit", Threshold: 5, Window: 10 * time.Minute, MaxPerHour: 20}
	s := &Service{Store: &fleet.Store{DB: db}, Config: func() Config { return cfg }}
	base := rulesSince.Add(100 * time.Hour)
	since := func(at time.Duration) time.Time {
		t.Helper()
		if err := s.noteWatched(ctx, base.Add(at-5*time.Minute), base.Add(at)); err != nil {
			t.Fatal(err)
		}
		ms, _, err := s.Store.Measure(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return time.UnixMilli(ms).UTC()
	}
	if got := since(0); !got.Equal(base) {
		t.Errorf("begins now: %v", got)
	}
	cfg.Mode, cfg.MaxPerHour = "auto", 40
	if got := since(time.Hour); !got.Equal(base) {
		t.Errorf("the mode and the stop change no count: %v", got)
	}
	cfg.Threshold = 3
	if got := since(2 * time.Hour); !got.Equal(base.Add(2 * time.Hour)) {
		t.Errorf("another threshold counts anew: %v", got)
	}
	cfg.Mode = "off"
	if err := s.noteWatched(ctx, base, base.Add(3*time.Hour)); err != nil {
		t.Fatal(err)
	}
	hours, err := s.Store.WatchedHours(ctx, base.Add(2*time.Hour+30*time.Minute).UnixMilli())
	if err != nil || len(hours) != 1 || hours[0].Minutes != 5 { // the hour of the last note, not the one switched off
		t.Errorf("off: %+v %v", hours, err)
	}
}
