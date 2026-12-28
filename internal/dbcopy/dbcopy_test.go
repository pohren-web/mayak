package dbcopy

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mayak/internal/fleet"
	"mayak/internal/fullcopy"
	"mayak/internal/secret"
	"mayak/internal/store"
)

func service(t *testing.T) (*Service, *[]string) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "mayak.db")
	db, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	var told []string
	return &Service{Store: &fleet.Store{DB: db}, DB: path, Dir: filepath.Join(dir, "copies"), OnFail: func(p string) { told = append(told, p) },
		Config: func() Config { return Config{On: true, Hour: 3, Keep: 2} }}, &told
}

func names(t *testing.T, s *Service) string {
	t.Helper()
	list, err := s.Files()
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, f := range list {
		out = append(out, f.Name)
	}
	return strings.Join(out, " ")
}

// Queue 56: one checked copy a night, the newest few kept, other files left
// alone; a night missed is made up for.
func TestNightlyCopies(t *testing.T) {
	s, told := service(t)
	ctx := context.Background()
	at := func(day, hour, minute int) time.Time { return time.Date(2026, 12, day, hour, minute, 0, 0, time.Local) }
	os.MkdirAll(s.Dir, 0o700)
	for _, other := range []string{"mine.db", "mayak-old.db", "mayak-2026-12-01-030000.db.txt"} {
		os.WriteFile(filepath.Join(s.Dir, other), []byte("x"), 0o600)
	}
	os.WriteFile(filepath.Join(s.Dir, "mayak-2026-12-01-030000.db.part"), []byte("half"), 0o600)

	s.look(ctx, at(10, 14, 0)) // installed in the afternoon: the first copy at once
	if got := names(t, s); got != "mayak-2026-12-10-140000.db" {
		t.Fatalf("first: %q", got)
	}
	s.look(ctx, at(10, 23, 0))
	s.look(ctx, at(11, 2, 59))
	if got := names(t, s); strings.Contains(got, " ") {
		t.Fatalf("before the hour: %q", got)
	}
	s.look(ctx, at(11, 3, 0))
	s.look(ctx, at(11, 3, 1))
	s.look(ctx, at(13, 9, 0)) // the computer was off on the 12th
	if got := names(t, s); got != "mayak-2026-12-13-090000.db mayak-2026-12-11-030000.db" {
		t.Fatalf("kept: %q", got)
	}
	left, _ := os.ReadDir(s.Dir)
	if len(left) != 5 { // two copies and the three files that are not ours
		t.Errorf("left: %v", left)
	}
	db, err := store.Open(filepath.Join(s.Dir, "mayak-2026-12-13-090000.db"))
	if err != nil {
		t.Fatalf("the copy does not open: %v", err)
	}
	db.Close()
	if st := s.Status(ctx, at(13, 10, 0)); st.Problem != "" || len(st.Files) != 2 || st.LastOK == nil || *st.LastOK != at(13, 9, 0).UnixMilli() {
		t.Errorf("status: %+v", st)
	}
	if len(*told) != 0 {
		t.Errorf("told: %v", *told)
	}
}

// A copy that fails is told once a night, tried again every hour, leaves
// nothing behind and costs none of the good ones.
func TestFailedCopy(t *testing.T) {
	s, told := service(t)
	ctx := context.Background()
	at := func(day, hour, minute int) time.Time { return time.Date(2026, 12, day, hour, minute, 0, 0, time.Local) }
	s.look(ctx, at(10, 3, 0))
	good := names(t, s)

	s.free = func(string) (uint64, error) { return 100 << 20, nil }
	s.look(ctx, at(11, 3, 0))
	s.look(ctx, at(11, 3, 30)) // not yet again
	if len(*told) != 1 || !strings.Contains((*told)[0], "not enough room on the disk: 100 MB free") {
		t.Fatalf("told: %v", *told)
	}
	if st := s.Status(ctx, at(11, 3, 30)); st.Problem != "failed" || st.Error == "" {
		t.Errorf("status: %+v", st)
	}
	s.free = nil
	s.copyTo = func(_, dst string) (store.CopyInfo, error) { return store.CopyInfo{}, errors.New("disk error") }
	s.look(ctx, at(11, 4, 1))
	if len(*told) != 1 || names(t, s) != good {
		t.Errorf("the second try: told %v, files %q", *told, names(t, s))
	}
	s.copyTo = nil
	s.look(ctx, at(11, 5, 2))
	if st := s.Status(ctx, at(11, 6, 0)); st.Problem != "" || len(st.Files) != 2 {
		t.Errorf("after it worked: %+v", st)
	}
	if st := s.Status(ctx, at(14, 6, 0)); st.Problem != "old" { // the service did not look since
		t.Errorf("old: %+v", st)
	}

	s.copyTo = func(_, dst string) (store.CopyInfo, error) {
		return store.CopyInfo{}, &os.PathError{Op: "open", Path: dst, Err: os.ErrPermission}
	}
	s.look(ctx, at(14, 6, 0))
	if last := (*told)[len(*told)-1]; len(*told) != 2 || strings.Contains(last, s.Dir) || !strings.Contains(last, "permission denied") {
		t.Errorf("told with the folder: %v", *told)
	}
	if st := s.Status(ctx, at(14, 6, 1)); !strings.Contains(st.Error, s.Dir) {
		t.Errorf("the page has no folder: %+v", st)
	}
	s.copyTo = nil

	s.Config = func() Config { return Config{Hour: 3, Keep: 2} } // off
	s.look(ctx, at(15, 5, 0))
	if st := s.Status(ctx, at(15, 6, 0)); st.Problem != "" || len(st.Files) != 2 {
		t.Errorf("off: %+v", st)
	}
	s.mu.Lock()
	if _, err := s.Now(ctx); !errors.Is(err, ErrBusy) {
		t.Errorf("two at once: %v", err)
	}
	s.mu.Unlock()
}

// Queue 93: with a password set, a full copy beside every plain one, the same
// number of each kept; one that fails is told, and the plain copy is good.
func TestNightlyFullCopies(t *testing.T) {
	s, told := service(t)
	key := bytes.Repeat([]byte{7}, 32)
	s.Store.Box, _ = secret.New(key)
	s.About = func() fullcopy.Manifest { return fullcopy.About(key, nil) }
	ctx := context.Background()
	at := func(day, hour, minute int) time.Time { return time.Date(2026, 12, day, hour, minute, 0, 0, time.Local) }
	const password = "nightly copies 1"
	if err := s.SetFull(ctx, password); err != nil {
		t.Fatal(err)
	}
	if v := s.Store.Setting(ctx, fullKey); v == "" || strings.Contains(v, "nightly") || strings.Contains(v, "salt") {
		t.Errorf("stored in clear: %q", v)
	}
	for day := 10; day <= 13; day++ {
		s.look(ctx, at(day, 3, 0))
	}
	if got := names(t, s); got != "mayak-2026-12-13-030000.db mayak-2026-12-13-030000.mayak mayak-2026-12-12-030000.db mayak-2026-12-12-030000.mayak" {
		t.Fatalf("kept: %q", got)
	}
	for _, day := range []string{"12", "13"} {
		c, err := fullcopy.Check(t.TempDir(), fullcopy.Source{File: s.Path("mayak-2026-12-" + day + "-030000.mayak"), Password: password})
		if err != nil || !c.NewKey {
			t.Errorf("does not open: %v", err)
		}
	}
	for _, bad := range []string{"", "..", "mayak-2026-12-01-030000.db", "../mayak.db", "mayak-2026-12-13-030000.db.part"} {
		if p := s.Path(bad); p != "" {
			t.Errorf("%q: %s", bad, p)
		}
	}
	if st := s.Status(ctx, at(13, 4, 0)); !st.Full || st.Problem != "" || len(*told) != 0 {
		t.Errorf("%+v, told %v", st, *told)
	}

	s.Store.Box, _ = secret.New(bytes.Repeat([]byte{8}, 32)) // a plain copy restored with another key
	s.look(ctx, at(14, 3, 0))
	s.look(ctx, at(14, 4, 1))
	s.look(ctx, at(14, 9, 0))
	if len(*told) != 1 || !strings.Contains((*told)[0], "the full copy: ") {
		t.Errorf("told: %v", *told)
	}
	if got := names(t, s); !strings.HasPrefix(got, "mayak-2026-12-14-030000.db mayak-2026-12-13-030000.db ") {
		t.Errorf("the plain copies of other nights pushed out: %q", got)
	}
	if st := s.Status(ctx, at(14, 10, 0)); st.Problem != "failed" {
		t.Errorf("%+v", st)
	}
	if err := s.SetFull(ctx, ""); err != nil {
		t.Fatal(err)
	}
	s.look(ctx, at(15, 3, 0))
	if st := s.Status(ctx, at(15, 4, 0)); st.Full || st.Problem != "" || st.Files[0].Full || st.Files[0].Name != "mayak-2026-12-15-030000.db" {
		t.Errorf("switched off: %+v", st)
	}
}
