package cves

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strconv"
	"sync"
	"time"

	"mayak/internal/fleet"
	"mayak/internal/guard"
)

// ErrOff: the NVD feed is switched off (Settings: security.nvd).
var ErrOff = errors.New("the NVD feed is off (Settings → Security)")

// ErrTooSoon: a refresh was asked for right after the last one.
var ErrTooSoon = errors.New("checked less than a minute ago")

// syncedKey: when the last pull ended (epoch ms) — kept over restarts, so a
// restart does not ask NVD again within the day.
const syncedKey = "cves.synced"

// Service keeps the RouterOS CVEs: a full pull once a day (they are few),
// replacing what was kept.
type Service struct {
	Store   *fleet.Store
	Feed    *Feed
	Enabled func() bool
	Every   time.Duration // default 24 h
	// OnNew hears of a CVE first seen that affects routers of the fleet
	// (webhooks, SPEC M10); not on the first pull, when everything is new
	OnNew func(id, severity string, score float64, routers int, versions []string)

	mu      sync.Mutex
	lastTry time.Time
	lastErr string
	cache   []CVE // RouterOS 7 CVEs, most severe first; nil: not read yet
	pulling sync.Mutex
	fewer   time.Time // since when NVD lists less than half of what is kept (pulling held); zero: it does not
}

// fewerFor: how long NVD must go on listing less than half of the CVEs kept
// before that is believed.
const fewerFor = 24 * time.Hour

// Status of the feed for the Security page.
type Status struct {
	Enabled  bool       `json:"enabled"`
	LastSync *time.Time `json:"lastSync"` // null: never
	LastTry  time.Time  `json:"lastTry"`
	Error    string     `json:"error"`
	Count    int        `json:"count"` // RouterOS 7 CVEs kept
}

func (s *Service) Status(ctx context.Context) Status {
	st := Status{Enabled: s.Enabled(), LastSync: s.synced(ctx)}
	list, _ := s.List(ctx)
	st.Count = len(list)
	s.mu.Lock()
	defer s.mu.Unlock()
	st.LastTry, st.Error = s.lastTry, s.lastErr
	return st
}

func (s *Service) synced(ctx context.Context) *time.Time {
	ms, err := strconv.ParseInt(s.Store.Setting(ctx, syncedKey), 10, 64)
	if err != nil {
		return nil
	}
	t := time.UnixMilli(ms).UTC()
	return &t
}

// Run pulls two minutes after the start unless the last pull is younger than
// a day, then every day; after a failure, again in an hour.
func (s *Service) Run(ctx context.Context) {
	every := s.Every
	if every == 0 {
		every = 24 * time.Hour
	}
	wait := 2 * time.Minute
	for {
		if last := s.synced(ctx); last != nil {
			wait = max(wait, time.Until(last.Add(every)))
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		wait = 2 * time.Minute
		if !s.Enabled() {
			continue
		}
		if err := guard.Err("NVD feed", func() error { return s.Sync(ctx, false) }); err != nil && !errors.Is(err, ErrOff) && !errors.Is(err, ErrTooSoon) {
			slog.Warn("NVD feed", "err", err)
			wait = time.Hour
		}
	}
}

// Sync pulls every RouterOS CVE now. A user's refresh (byUser) is refused
// within a minute of the last try; the schedule's is not.
func (s *Service) Sync(ctx context.Context, byUser bool) error {
	if !s.Enabled() {
		return ErrOff
	}
	s.mu.Lock()
	if byUser && time.Since(s.lastTry) < time.Minute {
		s.mu.Unlock()
		return ErrTooSoon
	}
	s.lastTry = time.Now()
	s.mu.Unlock()
	if !s.pulling.TryLock() {
		return ErrTooSoon // a pull runs already
	}
	defer s.pulling.Unlock()

	first := s.synced(ctx) == nil
	cctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	list, err := s.Feed.All(cctx)
	cancel()
	if err == nil {
		err = s.keep(ctx, list, first)
	}
	s.mu.Lock()
	s.lastErr = ""
	if err != nil {
		s.lastErr = err.Error()
	}
	s.mu.Unlock()
	return err
}

func (s *Service) keep(ctx context.Context, list []CVE, first bool) error {
	// CVEs are added and now and then rejected, not halved: a list much
	// shorter than the one kept is a fault of the feed until it stays so
	// (audit D7) - the page would call vulnerable routers clean
	had, err := s.Store.CountCVEs(ctx)
	if err != nil {
		return err
	}
	if len(list) < (had+1)/2 {
		if s.fewer.IsZero() {
			s.fewer = time.Now()
		}
		if time.Since(s.fewer) < fewerFor {
			return fmt.Errorf("NVD lists %d CVEs of RouterOS where %d are kept: not believed yet, the kept ones stay", len(list), had)
		}
	}
	s.fewer = time.Time{}
	rows := make([]fleet.CVERow, 0, len(list))
	byID := map[string]CVE{}
	for _, c := range list {
		data, err := json.Marshal(c)
		if err != nil {
			return err
		}
		rows = append(rows, fleet.CVERow{ID: c.ID, Published: c.Published, Modified: c.Modified, Data: string(data)})
		byID[c.ID] = c
	}
	added, err := s.Store.ReplaceCVEs(ctx, rows)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.cache = nil
	s.mu.Unlock()
	if err := s.Store.SetSetting(ctx, syncedKey, strconv.FormatInt(time.Now().UnixMilli(), 10)); err != nil {
		return err
	}
	if first || s.OnNew == nil {
		return nil
	}
	installed, err := s.Store.InstalledVersions(ctx)
	if err != nil {
		return err
	}
	for _, id := range added {
		c := byID[id]
		routers, versions := 0, []string{}
		for v, n := range installed {
			if c.Affects(v) {
				routers += n
				versions = append(versions, v)
			}
		}
		if routers > 0 {
			sort.Strings(versions)
			s.OnNew(c.ID, c.Severity, c.Score, routers, versions)
		}
	}
	return nil
}

// List: the RouterOS 7 CVEs kept, most severe first (read once per pull).
func (s *Service) List(ctx context.Context) ([]CVE, error) {
	s.mu.Lock()
	cached := s.cache
	s.mu.Unlock()
	if cached != nil {
		return cached, nil
	}
	rows, err := s.Store.CVERows(ctx)
	if err != nil {
		return nil, err
	}
	list := []CVE{}
	for _, r := range rows {
		var c CVE
		if err := json.Unmarshal([]byte(r.Data), &c); err != nil {
			return nil, err
		}
		if c.RouterOS7() {
			list = append(list, c)
		}
	}
	Sort(list)
	s.mu.Lock()
	s.cache = list
	s.mu.Unlock()
	return list, nil
}

// Matching: the CVEs a router running version has, most severe first.
func (s *Service) Matching(ctx context.Context, version string) ([]CVE, error) {
	list, err := s.List(ctx)
	if err != nil {
		return nil, err
	}
	out := []CVE{}
	for _, c := range list {
		if c.Affects(version) {
			out = append(out, c)
		}
	}
	return out, nil
}
