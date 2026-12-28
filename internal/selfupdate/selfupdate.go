// Package selfupdate tells the administrators when a newer Mayak is out
// (SPEC M0.8). It reads one public document a day — the "latest release" of
// Mayak in the GitHub API's form — and sends nothing about the installation,
// not even its version. Mayak never updates itself: installing stays a
// person's step (the installer, a backup first).
package selfupdate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"mayak/internal/fleet"
	"mayak/internal/guard"
)

// ErrOff: the check is switched off (Settings: updates.mayak).
var ErrOff = errors.New("the check for new versions of Mayak is off (Settings → Updates)")

// ErrTooSoon: a check was asked for right after the last one.
var ErrTooSoon = errors.New("checked less than a minute ago")

// kept over restarts: when the last check succeeded (epoch ms) and what it read
const (
	checkedKey = "selfupdate.checked"
	latestKey  = "selfupdate.latest"
)

// maxBody: a release document is a few KB (its notes included).
const maxBody = 1 << 20

// Release: what the feed says of the latest version.
type Release struct {
	Version   string    `json:"version"`   // "0.7.5", without the leading v
	URL       string    `json:"url"`       // its page (http/https only)
	Published time.Time `json:"published"` // zero: not given
}

// Status for the UI.
type Status struct {
	Enabled bool       `json:"enabled"`
	Current string     `json:"current"`
	Latest  *Release   `json:"latest"`  // null: not read yet
	Newer   bool       `json:"newer"`   // latest is newer than the running version
	Checked *time.Time `json:"checked"` // the last successful check; null: never
	LastTry *time.Time `json:"lastTry"`
	Error   string     `json:"error"`
}

// Service checks the feed once a day.
type Service struct {
	Store   *fleet.Store
	URL     string
	Current string // the running version (config.Version)
	Enabled func() bool
	HTTP    *http.Client
	Every   time.Duration // default 24 h
	First   time.Duration // the first check after the start; default 2 min

	mu      sync.Mutex
	lastTry time.Time
	lastErr string
	busy    sync.Mutex
}

func (s *Service) Status(ctx context.Context) Status {
	st := Status{Enabled: s.Enabled(), Current: s.Current}
	if ms, err := strconv.ParseInt(s.Store.Setting(ctx, checkedKey), 10, 64); err == nil {
		t := time.UnixMilli(ms).UTC()
		st.Checked = &t
	}
	var r Release
	if raw := s.Store.Setting(ctx, latestKey); raw != "" && json.Unmarshal([]byte(raw), &r) == nil && r.Version != "" {
		st.Latest = &r
		st.Newer = Newer(r.Version, s.Current)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.lastTry.IsZero() {
		t := s.lastTry.UTC()
		st.LastTry = &t
	}
	st.Error = s.lastErr
	return st
}

// Run checks First after the start unless the last check is younger than a
// day, then every day; after a failure, again in an hour.
func (s *Service) Run(ctx context.Context) {
	every := s.Every
	if every == 0 {
		every = 24 * time.Hour
	}
	first := s.First
	if first == 0 {
		first = 2 * time.Minute
	}
	wait := first
	for {
		if ms, err := strconv.ParseInt(s.Store.Setting(ctx, checkedKey), 10, 64); err == nil {
			wait = max(wait, time.Until(time.UnixMilli(ms).Add(every)))
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		wait = first
		if !s.Enabled() {
			continue
		}
		if err := guard.Err("Mayak release feed", func() error { return s.Check(ctx, false) }); err != nil && !errors.Is(err, ErrOff) && !errors.Is(err, ErrTooSoon) {
			slog.Warn("Mayak release feed", "err", err)
			wait = max(first, time.Hour)
		}
	}
}

// Check reads the feed now. A user's check (byUser) is refused within a
// minute of the last try; the schedule's is not.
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
	if !s.busy.TryLock() {
		return ErrTooSoon
	}
	defer s.busy.Unlock()

	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	r, err := s.fetch(cctx)
	cancel()
	if err == nil {
		var raw []byte
		if raw, err = json.Marshal(r); err == nil {
			err = s.Store.SetSetting(ctx, latestKey, string(raw))
		}
		if err == nil {
			err = s.Store.SetSetting(ctx, checkedKey, strconv.FormatInt(time.Now().UnixMilli(), 10))
		}
	}
	s.mu.Lock()
	s.lastErr = ""
	if err != nil {
		s.lastErr = err.Error()
	}
	s.mu.Unlock()
	return err
}

func (s *Service) fetch(ctx context.Context) (Release, error) {
	c := s.HTTP
	if c == nil {
		c = &http.Client{Timeout: 30 * time.Second}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.URL, nil)
	if err != nil {
		return Release{}, err
	}
	req.Header.Set("User-Agent", "Mayak") // no version: nothing about this installation
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := c.Do(req)
	if err != nil {
		return Release{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		io.Copy(io.Discard, io.LimitReader(resp.Body, maxBody))
		if resp.StatusCode == http.StatusNotFound {
			return Release{}, errors.New("the release feed answered 404: no public release there (a private repository answers so too)")
		}
		return Release{}, fmt.Errorf("the release feed answered %s", resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return Release{}, err
	}
	if len(body) > maxBody {
		return Release{}, errors.New("the release feed answered more than 1 MB")
	}
	return Parse(body)
}

// Parse reads a release in the GitHub API's form: tag_name, html_url,
// published_at; a draft or a pre-release is refused.
func Parse(body []byte) (Release, error) {
	var in struct {
		Tag        string `json:"tag_name"`
		URL        string `json:"html_url"`
		Published  string `json:"published_at"`
		Draft      bool   `json:"draft"`
		Prerelease bool   `json:"prerelease"`
	}
	if err := json.Unmarshal(body, &in); err != nil {
		return Release{}, fmt.Errorf("the release feed: not a release document: %w", err)
	}
	if in.Draft || in.Prerelease {
		return Release{}, errors.New("the release feed: the latest release is a draft or a pre-release")
	}
	v := strings.TrimPrefix(strings.TrimSpace(in.Tag), "v")
	if _, ok := parse(v); !ok {
		return Release{}, fmt.Errorf("the release feed: %q is not a version", in.Tag)
	}
	r := Release{Version: v}
	// a link the UI shows: http(s) only, never javascript: or the like
	if u, err := url.Parse(in.URL); err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != "" {
		r.URL = u.String()
	}
	if t, err := time.Parse(time.RFC3339, in.Published); err == nil {
		r.Published = t.UTC()
	}
	return r, nil
}

// Newer: version a is newer than b ("0.7.5" > "0.7.4-dev"); a version that
// does not read as X.Y.Z is never newer.
func Newer(a, b string) bool {
	x, ok1 := parse(a)
	y, ok2 := parse(b)
	if !ok1 || !ok2 {
		return false
	}
	for i := range x {
		if x[i] != y[i] {
			return x[i] > y[i]
		}
	}
	return false
}

// parse reads X.Y.Z; a suffix after a dash ("-dev") is ignored.
func parse(v string) ([3]int, bool) {
	var out [3]int
	v, _, _ = strings.Cut(v, "-")
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return out, false
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || p == "" || (len(p) > 1 && p[0] == '0') {
			return out, false
		}
		out[i] = n
	}
	return out, true
}
