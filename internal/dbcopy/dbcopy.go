// Package dbcopy keeps copies of Mayak's own database (SPEC M7.10, queue
// 56): once a day at the hour set, the newest few, in DATA_DIR/copies or the
// folder of DB_COPIES_DIR. Each copy is checked before it counts (store.
// BackupTo). The secrets file is not in them: without it a copy opens, but
// the stored passwords do not, so it has to be kept, and kept apart. With a
// password set, a full copy (internal/fullcopy, queue 93) is made beside each:
// the same database with its key, sealed.
package dbcopy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"mayak/internal/fleet"
	"mayak/internal/fullcopy"
	"mayak/internal/guard"
	"mayak/internal/store"
)

type Config struct {
	On   bool
	Hour int // 0 to 23, the server's clock
	Keep int
}

type Service struct {
	Store  *fleet.Store
	DB     string // the database file
	Dir    string
	Config func() Config
	Delay  time.Duration        // after the start (default 5 minutes): not while everything starts
	OnFail func(problem string) // webhooks; once a night, not for each try
	// About: what a full copy says of this installation, its key with it
	About func() fullcopy.Manifest

	mu sync.Mutex // one copy at a time
	// for tests
	copyTo func(path, dst string) (store.CopyInfo, error)
	free   func(dir string) (uint64, error)
}

// ErrBusy: a copy is being made.
var ErrBusy = errors.New("a copy is being made now")

const (
	stateKey   = "dbcopy.state"
	fullKey    = "dbcopy.full" // fullcopy.Key of the nightly full copies, encrypted; "" = none are made
	retryEvery = time.Hour
	// OldAfter: the newest copy is told as old when it is older.
	OldAfter = 50 * time.Hour
	// reserve stays free on the disk beside the copy: the database in use is
	// often on the same one.
	reserve = 200 << 20
)

type state struct {
	OK      int64  `json:"ok"`      // when the last good copy was started, epoch ms
	Attempt int64  `json:"attempt"` // the last try
	Error   string `json:"error"`   // of the last try, "" = it went well
	First   int64  `json:"first"`   // when this service first looked: nothing is overdue before
}

func (s *Service) load(ctx context.Context) (st state) {
	json.Unmarshal([]byte(s.Store.Setting(ctx, stateKey)), &st)
	return st
}

func (s *Service) save(ctx context.Context, st state) error {
	b, _ := json.Marshal(st)
	return s.Store.SetSetting(ctx, stateKey, string(b))
}

// Run until ctx ends.
func (s *Service) Run(ctx context.Context) {
	delay := s.Delay
	if delay == 0 {
		delay = 5 * time.Minute
	}
	select {
	case <-ctx.Done():
		return
	case <-time.After(delay):
	}
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		guard.Do("copy of the database", func() { s.look(ctx, time.Now()) })
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// look makes the copy of the night when it is due: the hour has passed since
// the last good one; after a failure again every hour.
func (s *Service) look(ctx context.Context, now time.Time) {
	c := s.Config()
	st := s.load(ctx)
	if st.First == 0 {
		st.First = now.UnixMilli()
		s.save(ctx, st)
	}
	if !c.On {
		return
	}
	slot := time.Date(now.Year(), now.Month(), now.Day(), c.Hour, 0, 0, 0, now.Location())
	if now.Before(slot) {
		slot = slot.AddDate(0, 0, -1)
	}
	if st.OK >= slot.UnixMilli() || now.Sub(time.UnixMilli(st.Attempt)) < retryEvery {
		return
	}
	first := st.Attempt < slot.UnixMilli()
	if _, err := s.make(ctx, now); err != nil && !errors.Is(err, ErrBusy) && ctx.Err() == nil {
		slog.Warn("the copy of the database failed", "err", err)
		if first && s.OnFail != nil {
			s.OnFail(s.withoutPaths(err.Error()))
		}
	}
}

// withoutPaths: a webhook may belong to an admin of a few sites, whom the
// folders of the server do not concern; the Backups page has them.
func (s *Service) withoutPaths(text string) string {
	for _, dir := range []string{s.Dir, filepath.Dir(s.DB)} {
		text = strings.ReplaceAll(text, dir, "…")
		text = strings.ReplaceAll(text, filepath.ToSlash(dir), "…")
	}
	return text
}

// Now makes a copy at once (Backups page).
func (s *Service) Now(ctx context.Context) (File, error) { return s.make(ctx, time.Now()) }

func (s *Service) make(ctx context.Context, now time.Time) (File, error) {
	if !s.mu.TryLock() {
		return File{}, ErrBusy
	}
	defer s.mu.Unlock()
	st := s.load(ctx)
	st.Attempt = now.UnixMilli()
	key, keyErr := s.key(ctx)
	f, err := s.write(now, key != nil)
	if err != nil {
		st.Error = err.Error()
	} else {
		// a full copy that fails is told, but not tried again before the next
		// night: each try makes a plain copy too, and they would push out the
		// older ones
		st.OK, st.Error = st.Attempt, ""
		if err = keyErr; err == nil && key != nil {
			err = s.seal(*key, f)
		}
		if err != nil {
			err = fmt.Errorf("the full copy: %w", err)
			st.Error = err.Error()
		}
		if err := s.prune(s.Config().Keep); err != nil { // the copy is good all the same
			slog.Warn("old copies of the database not removed", "err", err)
		}
	}
	return f, errors.Join(err, s.save(context.WithoutCancel(ctx), st))
}

func (s *Service) write(now time.Time, full bool) (File, error) {
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return File{}, err
	}
	var need uint64
	for _, p := range []string{s.DB, s.DB + "-wal"} {
		if st, err := os.Stat(p); err == nil {
			need += uint64(st.Size())
		}
	}
	if full {
		need *= 2
	}
	free := s.free
	if free == nil {
		free = store.FreeSpace
	}
	if n, err := free(s.Dir); err == nil && n < need+reserve { // unknown: tried
		return File{}, fmt.Errorf("not enough room on the disk: %d MB free, the copy needs up to %d MB and %d MB stay free", n>>20, need>>20, reserve>>20)
	}
	copyTo := s.copyTo
	if copyTo == nil {
		copyTo = store.BackupTo
	}
	// under another name until it is checked: what is named *.db is good
	name := "mayak-" + now.Format("2006-01-02-150405") + ".db"
	part := filepath.Join(s.Dir, name+".part")
	os.Remove(part) // of a stop in the middle
	info, err := copyTo(s.DB, part)
	if err != nil {
		return File{}, err
	}
	if err := os.Rename(part, filepath.Join(s.Dir, name)); err != nil {
		os.Remove(part)
		return File{}, err
	}
	return File{Name: name, Bytes: info.Bytes, At: now.UnixMilli()}, nil
}

// seal makes the full copy beside the plain one f.
func (s *Service) seal(key fullcopy.Key, f File) error {
	m := s.About()
	m.Made = time.UnixMilli(f.At).UTC()
	dst := filepath.Join(s.Dir, strings.TrimSuffix(f.Name, ".db")+fullcopy.Ext)
	os.Remove(dst + ".part")
	if _, err := fullcopy.Create(dst+".part", key, m, filepath.Join(s.Dir, f.Name)); err != nil {
		return err
	}
	return os.Rename(dst+".part", dst)
}

// key of the nightly full copies; nil: none are made.
func (s *Service) key(ctx context.Context) (*fullcopy.Key, error) {
	v := s.Store.Setting(ctx, fullKey)
	if v == "" {
		return nil, nil
	}
	var k fullcopy.Key
	raw, err := s.Store.Box.Decrypt(v)
	if err == nil {
		err = json.Unmarshal([]byte(raw), &k)
	}
	if err != nil {
		return nil, errors.New("its stored key cannot be read: set the password again")
	}
	return &k, nil
}

// SetFull: from now on every copy has a full one beside it, sealed with this
// password; "" ends that. Only what the password was made into is kept,
// encrypted: enough to seal, and to open the copies made with it.
func (s *Service) SetFull(ctx context.Context, password string) error {
	if password == "" {
		return s.Store.SetSetting(ctx, fullKey, "")
	}
	k, err := fullcopy.NewKey(password)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(k)
	if err != nil {
		return err
	}
	v, err := s.Store.Box.Encrypt(string(raw))
	if err != nil {
		return err
	}
	return s.Store.SetSetting(ctx, fullKey, v)
}

// Full makes one full copy at once, in the folder dir (fullcopy.Temp).
func (s *Service) Full(dir, password string) (path string, err error) {
	if !s.mu.TryLock() {
		return "", ErrBusy
	}
	defer s.mu.Unlock()
	k, err := fullcopy.NewKey(password)
	if err != nil {
		return "", err
	}
	path = filepath.Join(dir, "mayak"+fullcopy.Ext)
	_, err = fullcopy.Make(path, dir, s.DB, k, s.About())
	return path, err
}

// File: one copy in the folder.
type File struct {
	Name  string `json:"name"`
	Bytes int64  `json:"bytes"`
	At    int64  `json:"at"`             // epoch ms
	Full  bool   `json:"full,omitempty"` // with the key, sealed
}

var nameRe = regexp.MustCompile(`^mayak-(\d{4}-\d\d-\d\d-\d{6})\.(db|mayak)$`)
var partRe = regexp.MustCompile(`^mayak-\d{4}-\d\d-\d\d-\d{6}\.(db|mayak)\.part$`)

// Path of a copy in the folder by its name; "": there is none.
func (s *Service) Path(name string) string {
	path := filepath.Join(s.Dir, name)
	if st, err := os.Lstat(path); !nameRe.MatchString(name) || err != nil || !st.Mode().IsRegular() {
		return ""
	}
	return path
}

// Files: the copies, the newest first. Other files of the folder are not ours.
func (s *Service) Files() ([]File, error) {
	out := []File{}
	list, err := os.ReadDir(s.Dir)
	if errors.Is(err, os.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	for _, e := range list {
		m := nameRe.FindStringSubmatch(e.Name())
		if m == nil || !e.Type().IsRegular() {
			continue
		}
		at, err := time.ParseInLocation("2006-01-02-150405", m[1], time.Local)
		info, err2 := e.Info()
		if err != nil || err2 != nil {
			continue
		}
		out = append(out, File{Name: e.Name(), Bytes: info.Size(), At: at.UnixMilli(), Full: m[2] != "db"})
	}
	slices.SortStableFunc(out, func(a, b File) int { return int(b.At/1000 - a.At/1000) }) // of one time: .db before .mayak
	return out, nil
}

// prune keeps the newest copies of each kind, and removes what a stop left half written.
func (s *Service) prune(keep int) error {
	list, err := s.Files()
	if err != nil {
		return err
	}
	kept := map[bool]int{}
	for _, f := range list {
		if kept[f.Full]++; kept[f.Full] > max(keep, 1) {
			err = errors.Join(err, os.Remove(filepath.Join(s.Dir, f.Name)))
		}
	}
	entries, _ := os.ReadDir(s.Dir)
	for _, e := range entries {
		if partRe.MatchString(e.Name()) && e.Type().IsRegular() {
			err = errors.Join(err, os.Remove(filepath.Join(s.Dir, e.Name())))
		}
	}
	return err
}

// Status: what the Backups page, the dashboard and the morning summary show.
type Status struct {
	On     bool   `json:"on"`
	Hour   int    `json:"hour"`
	Keep   int    `json:"keep"`
	Dir    string `json:"dir"`
	Files  []File `json:"files"`
	Full   bool   `json:"full"` // a full copy is made with each
	LastOK *int64 `json:"lastOk"`
	// Problem: "failed" (the last try, see Error), "old" (no good copy for
	// OldAfter), "" = fine or switched off
	Problem string `json:"problem"`
	Error   string `json:"error"`
}

func (s *Service) Status(ctx context.Context, now time.Time) Status {
	c, st := s.Config(), s.load(ctx)
	out := Status{On: c.On, Hour: c.Hour, Keep: c.Keep, Dir: s.Dir, Files: []File{}, Full: s.Store.Setting(ctx, fullKey) != "", Error: st.Error}
	if list, err := s.Files(); err != nil {
		out.Error = err.Error()
	} else {
		out.Files = list
	}
	if st.OK > 0 {
		out.LastOK = &st.OK
	}
	switch {
	case !c.On:
	case out.Error != "":
		out.Problem = "failed"
	case st.First > 0 && now.Sub(time.UnixMilli(max(st.OK, st.First))) > OldAfter, st.OK > 0 && len(out.Files) == 0:
		out.Problem = "old"
	}
	return out
}
