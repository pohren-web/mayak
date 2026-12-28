package updates

import (
	"context"
	"errors"
	"log/slog"
	"strconv"
	"sync"
	"time"

	"mayak/internal/fleet"
	"mayak/internal/guard"
	"mayak/internal/routeros"
)

// ErrOff: the feed is switched off (Settings: updates.feed).
var ErrOff = errors.New("the MikroTik version feed is off (Settings → Updates)")

// ErrTooSoon: a check was asked for right after the last one.
var ErrTooSoon = errors.New("checked less than a minute ago")

// Service keeps the latest versions fresh and serves release notes, fetched
// once per version and kept.
type Service struct {
	Store   *fleet.Store
	Feed    *Feed
	Enabled func() bool
	Every   time.Duration // default 6 h
	// OnNew hears of a channel's latest version changing (webhooks, SPEC
	// M10); not on the first check, when there was nothing to compare with
	OnNew func(channel, version, previous string)
	// OnPatch hears of a version with security fixes newer than versions the
	// fleet runs in its branch (SPEC M9.2; webhooks): routers = how many run
	// an older version of that branch
	OnPatch func(version, branch string, lines, routers int)

	mu      sync.Mutex
	lastTry time.Time
	lastErr string
}

// Status of the feed for the Upgrades page.
type Status struct {
	Enabled  bool       `json:"enabled"`
	LastTry  time.Time  `json:"lastTry"`
	Error    string     `json:"error"`
	LastScan *time.Time `json:"lastScan"` // the patch gap's last walk (SPEC M9.2); null: never
}

func (s *Service) Status() Status {
	var scan *time.Time
	if ms, err := strconv.ParseInt(s.Store.Setting(context.Background(), scannedKey), 10, 64); err == nil {
		t := time.UnixMilli(ms).UTC()
		scan = &t
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return Status{Enabled: s.Enabled(), LastTry: s.lastTry, Error: s.lastErr, LastScan: scan}
}

// Run checks a minute after the start, then every s.Every, while enabled.
func (s *Service) Run(ctx context.Context) {
	every := s.Every
	if every == 0 {
		every = 6 * time.Hour
	}
	wait := time.Minute
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		wait = every
		if !s.Enabled() {
			continue
		}
		if err := guard.Err("RouterOS version feed", func() error { return s.Check(ctx, false) }); err != nil && !errors.Is(err, ErrOff) {
			slog.Warn("RouterOS version feed", "err", err)
		}
	}
}

// Check reads the latest version of every channel now. A user's check
// (byUser) is refused within a minute of the last one; the schedule's is not.
func (s *Service) Check(ctx context.Context, byUser bool) error {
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

	cctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	list, err := s.Feed.Latest(cctx)
	now := time.Now().UnixMilli()
	var rows []fleet.ReleaseRow
	for _, r := range list {
		rows = append(rows, fleet.ReleaseRow{Channel: r.Channel, Version: r.Version, Released: r.Released.UnixMilli(), CheckedAt: now})
	}
	before, berr := s.Store.Releases(ctx)
	if serr := s.Store.SetReleases(ctx, rows); serr != nil {
		return serr
	}
	if s.OnNew != nil && berr == nil {
		was := map[string]string{}
		for _, x := range before {
			was[x.Channel] = x.Version
		}
		for _, r := range rows {
			if prev := was[r.Channel]; prev != "" && prev != r.Version {
				s.OnNew(r.Channel, r.Version, prev)
			}
		}
	}
	s.mu.Lock()
	s.lastErr = ""
	if err != nil {
		s.lastErr = err.Error()
	}
	s.mu.Unlock()
	guard.Go("patch gap", func() { s.Scan(context.WithoutCancel(ctx)) }) // of the branches in use (SPEC M9.2)
	return err
}

// Notes of one version: kept once fetched; fetched only while the feed is on.
func (s *Service) Notes(ctx context.Context, version string) (Notes, error) {
	text, ok, err := s.Store.Notes(ctx, version)
	if err != nil {
		return Notes{}, err
	}
	if !ok {
		if !s.Enabled() {
			return Notes{}, ErrOff
		}
		cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		text, err = s.Feed.Changelog(cctx, version)
		cancel()
		if err != nil {
			return Notes{}, err
		}
		if err := s.Store.SaveNotes(ctx, version, text); err != nil {
			return Notes{}, err
		}
	}
	n := ParseNotes(text)
	if n.Version == "" {
		n.Version = version
	}
	return n, nil
}

// Between: the notes of every version after installed up to target, newest
// first (what an upgrade from installed to target brings). At most 40.
func (s *Service) Between(ctx context.Context, installed, target string) ([]Notes, error) {
	var firstErr error
	exists := func(v string) bool {
		_, err := s.Notes(ctx, v)
		if err != nil && !errors.Is(err, ErrNotFound) && firstErr == nil {
			firstErr = err
		}
		return err == nil
	}
	steps := Steps(installed, target, exists, 40)
	if firstErr != nil {
		return nil, firstErr
	}
	out := []Notes{}
	for i := len(steps) - 1; i >= 0; i-- {
		n, err := s.Notes(ctx, steps[i])
		if errors.Is(err, ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, nil
}

// ---- state of a device ------------------------------------------------------------

// DeviceState compares a device with the latest version of its channel:
// current, behind, newer (a build newer than its channel has), or unknown.
func DeviceState(installed, channel string, latest map[string]string) (string, string) {
	l := latest[channel]
	switch {
	case installed == "" || channel == "" || l == "":
		return l, "unknown"
	case routeros.CompareVersions(installed, l) < 0:
		return l, "behind"
	case routeros.CompareVersions(installed, l) > 0:
		return l, "newer"
	default:
		return l, "current"
	}
}

// FirmwareBehind: the RouterBOARD firmware is older than the one the
// installed RouterOS brings (an upgrade with /system routerboard upgrade).
func FirmwareBehind(current, upgrade *string) bool {
	return current != nil && upgrade != nil && *current != "" && *upgrade != "" && routeros.CompareVersions(*current, *upgrade) < 0
}
