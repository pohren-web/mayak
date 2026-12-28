package geoip

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"mayak/internal/guard"
)

// Source: what the table is and whose (CC BY 4.0 asks for the name and a link).
const Source = "IP Geolocation by DB-IP"
const SourceURL = "https://db-ip.com"

// DefaultURL: DB-IP's monthly file; {month} is YYYY-MM.
const DefaultURL = "https://download.db-ip.com/free/dbip-country-lite-{month}.csv.gz"

// Service keeps the table: read from the data directory at the start,
// fetched when it is missing or of an earlier month.
type Service struct {
	Dir     string // DATA_DIR/geoip
	URL     string // DefaultURL or a mirror of the same form
	Enabled func() bool
	HTTP    *http.Client
	Now     func() time.Time

	db      atomic.Pointer[DB]
	mu      sync.Mutex
	month   string // of the table in use
	lastTry time.Time
	lastErr string
	pulling sync.Mutex
}

// Status for the Security page.
type Status struct {
	Enabled   bool      `json:"enabled"`
	Month     string    `json:"month"` // "" = no table
	Ranges    int       `json:"ranges"`
	LastTry   time.Time `json:"lastTry"`
	Error     string    `json:"error"`
	Source    string    `json:"source"`
	SourceURL string    `json:"sourceUrl"`
}

func (s *Service) Status() Status {
	st := Status{Enabled: s.Enabled(), Source: Source, SourceURL: SourceURL}
	if db := s.db.Load(); db != nil {
		st.Ranges = db.Ranges
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st.Month, st.LastTry, st.Error = s.month, s.lastTry, s.lastErr
	return st
}

// Country of an address ("" when unknown or no table). A nil service knows none.
func (s *Service) Country(a netip.Addr) string {
	if s == nil {
		return ""
	}
	return s.db.Load().Country(a)
}

// Codes: the countries of the loaded table (none without one).
func (s *Service) Codes() []string {
	if s == nil {
		return nil
	}
	return s.db.Load().Codes()
}

// Prefixes of a country from the loaded table (queue 34).
func (s *Service) Prefixes(cc string, v4, v6 bool) []netip.Prefix {
	if s == nil {
		return nil
	}
	return s.db.Load().Prefixes(cc, v4, v6)
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Service) file() string { return filepath.Join(s.Dir, "country.csv.gz") }

// Load reads the table kept in the data directory, if there is one.
func (s *Service) Load() error {
	f, err := os.Open(s.file())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	db, err := Parse(f)
	if err != nil {
		return err
	}
	month, _ := os.ReadFile(filepath.Join(s.Dir, "month"))
	s.db.Store(db)
	s.mu.Lock()
	s.month = strings.TrimSpace(string(month))
	s.mu.Unlock()
	return nil
}

// Run loads the kept table, then fetches a newer one when its month is over:
// at once when there is none, then checked every 6 hours (a failure is tried
// again in the next check).
func (s *Service) Run(ctx context.Context) {
	if err := s.Load(); err != nil {
		slog.Warn("GeoIP table not read", "err", err)
	}
	wait := 10 * time.Second
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		wait = 6 * time.Hour
		if !s.Enabled() {
			continue
		}
		s.mu.Lock()
		current := s.month == s.now().UTC().Format("2006-01")
		s.mu.Unlock()
		if current {
			continue
		}
		if err := guard.Err("GeoIP feed", func() error { return s.Sync(ctx) }); err != nil {
			slog.Warn("GeoIP feed", "err", err)
		}
	}
}

// Sync fetches this month's table (or last month's, early in a month before
// the new one is out) and puts it in use.
func (s *Service) Sync(ctx context.Context) error {
	if !s.pulling.TryLock() {
		return nil
	}
	defer s.pulling.Unlock()
	s.mu.Lock()
	s.lastTry = s.now()
	s.mu.Unlock()
	err := s.sync(ctx)
	s.mu.Lock()
	s.lastErr = ""
	if err != nil {
		s.lastErr = err.Error()
	}
	s.mu.Unlock()
	return err
}

func (s *Service) sync(ctx context.Context) error {
	now := s.now().UTC()
	var errs []error
	for _, month := range []string{now.Format("2006-01"), now.AddDate(0, -1, 0).Format("2006-01")} {
		s.mu.Lock()
		have := s.month
		s.mu.Unlock()
		if month == have {
			return nil // last month's is what we have; this month's is not out yet
		}
		body, err := s.get(ctx, strings.ReplaceAll(s.URL, "{month}", month))
		if err != nil {
			errs = append(errs, err)
			continue
		}
		db, err := Parse(bytes.NewReader(body))
		if err != nil {
			return err
		}
		if err := os.MkdirAll(s.Dir, 0o700); err != nil {
			return err
		}
		if err := writeFile(s.file(), body); err != nil {
			return err
		}
		if err := writeFile(filepath.Join(s.Dir, "month"), []byte(month+"\n")); err != nil {
			return err
		}
		s.db.Store(db)
		s.mu.Lock()
		s.month = month
		s.mu.Unlock()
		slog.Info("GeoIP table updated", "month", month, "ranges", db.Ranges)
		return nil
	}
	return errors.Join(errs...)
}

func (s *Service) get(ctx context.Context, url string) ([]byte, error) {
	c := s.HTTP
	if c == nil {
		c = &http.Client{Timeout: 5 * time.Minute}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Mayak")
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GeoIP: HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 64<<20))
}

// writeFile: whole or not at all (a crash leaves the old file).
func writeFile(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
