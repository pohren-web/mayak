package ids

// How far the measurement before auto mode has come (queue 87, ADR-0008
// "Scale"): seven days in audit mode show how many addresses an hour would be
// blocked. Only hours that were watched count, so an update or a night with
// the computer off makes it longer, not worse. It only reads and counts:
// nothing here switches the mode.

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"mayak/internal/fleet"
)

const (
	// MeasureHours of watching are asked for.
	MeasureHours = 7 * 24
	// countingRules: raised when the code counts differently (match.go,
	// window.go, confirm.go): what was counted before says nothing then.
	countingRules = 1
	noteEvery     = 5 * time.Minute
	// silentRun: so many hours without one line from any router are taken for
	// logs that did not come; fewer for a quiet night.
	silentRun = 6
	// measureKept: hours older than this are forgotten (here and in
	// PruneOffenderHours), so they are not judged either (N3).
	measureKept = 30 * 24 * time.Hour
)

// rulesSince: when the rules of today came into use (version 0.7.54); a
// measurement kept from before 0090 did not begin earlier.
var rulesSince = time.Date(2026, 12, 23, 9, 0, 0, 0, time.UTC)

func rulesOf(c Config) string {
	return fmt.Sprintf("%d/%d/%s/%t", countingRules, c.Threshold, c.Window, c.Denied)
}

// Hole: a time that was not measured.
type Hole struct {
	From int64  `json:"from"` // epoch ms
	To   int64  `json:"to"`
	Why  string `json:"why"` // stopped: the watch did not run; silent: no router sent a line
}

// Measured: how far it is, and what it says so far.
type Measured struct {
	Since   int64  `json:"since"` // epoch ms
	Hours   int    `json:"hours"` // watched, of Need
	Need    int    `json:"need"`
	Done    bool   `json:"done"`
	ReadyAt *int64 `json:"readyAt"` // when it is enough, if nothing stops it; nil: done
	Holes   []Hole `json:"holes"`
	Peak    int    `json:"peak"`   // the most confirmed offenders in one clock hour
	PeakAt  *int64 `json:"peakAt"` // nil: none
	Total   int    `json:"total"`  // confirmed offenders in all
	Limit   int    `json:"limit"`  // the safety stop as it is
	// Suggest: a safety stop of twice the busiest hour, when Limit is less;
	// 0: Limit will do.
	Suggest int `json:"suggest"`

	good []int64 // the hours that count (their starts, epoch ms), oldest first
}

// HoursSince: how many of the hours that count began at from (epoch ms) or
// later: a router whose log came only then was not watched before.
func (m *Measured) HoursSince(from int64) int {
	i, _ := slices.BinarySearch(m.good, from)
	return len(m.good) - i
}

// measured: what is older than measureKept is no longer known, so a longer
// measurement is judged by its last 30 days; Since says so.
func measured(since int64, watched []fleet.WatchedHour, found []fleet.OffenderHour, limit int, now time.Time) Measured {
	const hour = int64(3600000)
	since = max(since, now.Add(-measureKept).UnixMilli())
	m := Measured{Since: since, Need: MeasureHours, Holes: []Hole{}, Limit: limit}
	byHour := map[int64]fleet.WatchedHour{}
	for _, h := range watched {
		byHour[h.At] = h
	}
	first, last := (since+hour-1)/hour*hour, now.UnixMilli()/hour*hour // whole hours only; the current one is not judged yet
	whyOf := func(at int64) string {
		switch h := byHour[at]; {
		case h.Minutes < 30:
			return "stopped"
		case h.Messages == 0:
			return "silent"
		}
		return ""
	}
	for at := first; at < last; {
		why, end := whyOf(at), at+hour
		for end < last && whyOf(end) == why {
			end += hour
		}
		if n := int((end - at) / hour); why == "" || why == "silent" && n < silentRun {
			m.Hours += n
			for h := at; h < end; h += hour {
				m.good = append(m.good, h)
			}
		} else {
			m.Holes = append(m.Holes, Hole{From: at, To: end, Why: why})
		}
		at = end
	}
	if m.Done = m.Hours >= m.Need; !m.Done {
		at := now.UnixMilli() + int64(m.Need-m.Hours)*hour
		m.ReadyAt = &at
	}
	for _, h := range found {
		if h.At+hour <= since {
			continue
		}
		n := h.InLogs
		if !h.Asked {
			n = h.Reported
		}
		m.Total += n
		if n > m.Peak {
			at := h.At
			m.Peak, m.PeakAt = n, &at
		}
	}
	if m.Peak*2 > limit {
		m.Suggest = (m.Peak*2 + 9) / 10 * 10
	}
	return m
}

// Measured: nil while nothing is measured.
func (s *Service) Measured(ctx context.Context) (*Measured, error) {
	since, _, err := s.Store.Measure(ctx)
	if err != nil || since == 0 || s.Config().Mode == "off" {
		return nil, err
	}
	watched, err := s.Store.WatchedHours(ctx, since)
	if err != nil {
		return nil, err
	}
	found, err := s.Store.OffenderHours(ctx, since)
	if err != nil {
		return nil, err
	}
	limit, _ := s.Limit()
	m := measured(since, watched, found, limit, time.Now())
	return &m, nil
}

// MeasureLoop keeps which hours were watched, until ctx ends.
func (s *Service) MeasureLoop(ctx context.Context) {
	note := func(from, to time.Time) {
		if err := s.noteWatched(ctx, from, to); err != nil && ctx.Err() == nil {
			slog.Warn("ids: the hours watched were not stored", "err", err)
		}
	}
	last := time.Now()
	note(last, last) // the beginning
	tick := time.NewTicker(noteEvery)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		at := time.Now()
		if at.Round(0).Sub(last.Round(0)) > 3*noteEvery { // the computer slept: that was no watching
			last = at.Add(-noteEvery)
		}
		note(last, at)
		last = at
	}
}

func (s *Service) noteWatched(ctx context.Context, from, to time.Time) error {
	c := s.Config()
	if c.Mode == "off" {
		return nil
	}
	since, rules, err := s.Store.Measure(ctx)
	if err != nil {
		return err
	}
	switch now := rulesOf(c); {
	case since == 0: // measured before this was kept: from the last change of the rules
		changed, err := s.Store.WatchSettingsChanged(ctx)
		if err != nil {
			return err
		}
		begin := max(changed, rulesSince.UnixMilli())
		hours, err := s.Store.WatchedHours(ctx, begin)
		if err != nil {
			return err
		}
		if len(hours) == 0 {
			begin = to.UnixMilli()
		} else {
			begin = max(begin, hours[0].At)
		}
		if err := s.Store.BeginMeasure(ctx, begin, now); err != nil {
			return err
		}
	case rules != now:
		if err := s.Store.BeginMeasure(ctx, to.UnixMilli(), now); err != nil {
			return err
		}
	}
	if err := s.Store.PruneWatched(ctx, to.Add(-measureKept).UnixMilli()); err != nil {
		return err
	}
	return s.Store.NoteWatched(ctx, from, to)
}
