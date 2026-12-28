package fullcopy

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mayak/internal/config"
	"mayak/internal/secret"
	"mayak/internal/store"
)

// install makes a data folder with a key of its own, one site and one router
// with a password; it is closed again.
func install(t *testing.T, site string) (dir string, key []byte) {
	t.Helper()
	t.Setenv("ENCRYPTION_KEY", "")
	dir, key = t.TempDir(), random(32)
	if err := config.WriteKey(config.KeyFile(dir), key); err != nil {
		t.Fatal(err)
	}
	box, _ := secret.New(key)
	pw, _ := box.Encrypt("Router-Pass-1")
	inDB(t, dir, func(db *sql.DB) {
		for _, q := range []string{
			"INSERT INTO users (id, username, password_hash, role) VALUES (1, 'root', 'x', 'superadmin'), (2, 'eve', 'x', 'viewer')",
			"INSERT INTO sites (name) VALUES ('" + site + "')",
			"INSERT INTO devices (name, host, password_enc) VALUES ('gw', '10.0.0.1', '" + pw + "')",
			"INSERT INTO settings (key, value) VALUES ('config.ids.mode', 'auto')",
		} {
			if _, err := db.Exec(q); err != nil {
				t.Fatal(q, err)
			}
		}
	})
	return dir, key
}

func inDB(t *testing.T, dir string, f func(*sql.DB)) {
	t.Helper()
	db, err := store.Open(filepath.Join(dir, "mayak.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	f(db)
}

func one(t *testing.T, dir, q string) (v string) {
	t.Helper()
	inDB(t, dir, func(db *sql.DB) {
		if err := db.QueryRow(q).Scan(&v); err != nil {
			t.Fatal(q, err)
		}
	})
	return v
}

func siteOf(t *testing.T, dir string) string {
	t.Helper()
	return one(t, dir, "SELECT name FROM sites")
}

// opens: the password of the router is read with the key of the folder.
func opens(t *testing.T, dir string) bool {
	t.Helper()
	key, err := config.ExistingKey(dir)
	if err != nil || key == nil {
		t.Fatal("no key", err)
	}
	box, _ := secret.New(key)
	p, err := box.Decrypt(one(t, dir, "SELECT password_enc FROM devices"))
	return err == nil && p == "Router-Pass-1"
}

func fullOf(t *testing.T, dir string, key []byte) string {
	t.Helper()
	temp, err := Temp(dir)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "all"+Ext)
	if _, err := Make(file, temp, filepath.Join(dir, "mayak.db"), quick(t, password), About(key, nil)); err != nil {
		t.Fatal(err)
	}
	if left, _ := os.ReadDir(temp); len(left) != 0 {
		t.Errorf("the plain database stayed: %v", left)
	}
	if err := ClearTemp(dir); err != nil || exists(temp) {
		t.Error("the folder stayed", err)
	}
	return file
}

// state: every file of the folder with what is in it.
func state(t *testing.T, dir string) string {
	t.Helper()
	var out strings.Builder
	filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			t.Fatal(err)
		}
		rel, _ := filepath.Rel(dir, p)
		out.WriteString(rel)
		if !d.IsDir() {
			b, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			out.Write(b)
		}
		return nil
	})
	return out.String()
}

func TestFullCopyOnCleanFolder(t *testing.T) {
	from, key := install(t, "Kyiv")
	inDB(t, from, func(db *sql.DB) {
		for _, q := range []string{
			"INSERT INTO upgrade_schedules (username, run_at, plan, stop_after, status, created_at) VALUES ('root', 1, '[]', 1, 'pending', 1)",
			"INSERT INTO sessions (user_id, access_hash, refresh_hash, access_expires, refresh_expires, rotated_at, created_at, last_used_at) VALUES (1, 'a', 'b', 9e12, 9e12, 1, 1, 1)",
		} {
			if _, err := db.Exec(q); err != nil {
				t.Fatal(q, err)
			}
		}
	})
	file := fullOf(t, from, key)
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	for _, plain := range []string{"SQLite format 3", "Kyiv", hex.EncodeToString(key), "Router-Pass-1"} {
		if bytes.Contains(raw, []byte(plain)) {
			t.Errorf("%q can be read in the file", plain)
		}
	}

	to := t.TempDir()
	src := Source{File: file, Name: "all.mayak", Password: password, By: "root"}
	if c, err := Check(to, src); err != nil || !c.Full || c.State.Devices != 1 || c.State.Opened != 1 || !c.NewKey {
		t.Fatalf("check: %+v, %v", c, err)
	}
	if left, _ := os.ReadDir(to); len(left) != 0 {
		t.Fatalf("a check left %v", left)
	}
	c, err := Stage(context.Background(), to, src)
	if err != nil {
		t.Fatal(err)
	}
	if c.About.Key != "" || !c.After.Blocking || c.After.Waiting != 1 || strings.Join(c.After.Admins, " ") != "root" {
		t.Errorf("told: %+v", c)
	}
	if exists(filepath.Join(to, "mayak.db")) {
		t.Fatal("in place before it was asked for")
	}
	if err := c.Arm(); err != nil {
		t.Fatal(err)
	}
	if _, err := Stage(context.Background(), to, src); !errors.Is(err, ErrArmed) {
		t.Errorf("another one over it: %v", err)
	}
	if out, err := Finish(to, 0); err != nil || out == nil || out.Err != nil || out.Name != "all.mayak" || out.By != "root" {
		t.Fatalf("%+v %v", out, err)
	}
	if siteOf(t, to) != "Kyiv" || !opens(t, to) {
		t.Error("not the installation that was copied")
	}
	if one(t, to, "SELECT COUNT(*) FROM sessions") != "0" {
		t.Error("somebody is still signed in")
	}
	if one(t, to, "SELECT COUNT(*) FROM settings WHERE key='upgrades.paused'") != "1" {
		t.Error("the scheduled upgrade would start")
	}
	if got := one(t, to, "SELECT detail FROM activity WHERE action='db-restore'"); !strings.Contains(got, "put back by root") {
		t.Errorf("activity: %q", got)
	}
	if exists(filepath.Join(to, stageDir)) {
		t.Error("the staging folder stayed")
	}
	if out, err := Finish(to, 0); out != nil || err != nil {
		t.Errorf("a second time: %+v %v", out, err)
	}
	if siteOf(t, from) != "Kyiv" || one(t, from, "SELECT COUNT(*) FROM sessions") != "1" {
		t.Error("the first installation changed")
	}
}

// What must not be put back changes nothing and leaves nothing behind.
func TestRefusedCopies(t *testing.T) {
	from, key := install(t, "Kyiv")
	file := fullOf(t, from, key)
	raw, _ := os.ReadFile(file)
	to, _ := install(t, "Lviv")
	before := state(t, to)
	tmp := t.TempDir()
	write := func(name string, b []byte) string {
		p := filepath.Join(tmp, name)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	newer := filepath.Join(tmp, "newer.db")
	if _, err := store.BackupTo(filepath.Join(from, "mayak.db"), newer); err != nil {
		t.Fatal(err)
	}
	plain := filepath.Join(tmp, "plain.db")
	if err := store.CopyFile(newer, plain); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", newer)
	if err != nil {
		t.Fatal(err)
	}
	db.Exec("PRAGMA user_version=9999")
	db.Close()
	k := quick(t, password)
	future := filepath.Join(tmp, "future"+Ext)
	m := About(key, nil)
	if _, err := Create(future, k, m, newer); err != nil { // the database itself is newer
		t.Fatal(err)
	}
	m.Schema = 9999
	told := filepath.Join(tmp, "told"+Ext)
	if _, err := Create(told, k, m, newer); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		file, password string
		want           error
		say            string
	}{
		"no password":          {file, "", ErrPasswordOf, ""},
		"another password":     {file, password + "!", ErrPassword, ""},
		"cut off, one piece":   {write("cut", raw[:len(raw)-100]), password, ErrPassword, ""},
		"a database of others": {plain, "", ErrOtherKey, ""},
		"newer":                {newer, "", nil, "newer Mayak"},
		"newer, full":          {future, password, nil, "newer Mayak"},
		"newer, as it says":    {told, password, nil, "newer Mayak"},
		"something else":       {write("text", bytes.Repeat([]byte("text "), 1000)), "", store.ErrNotCopy, ""},
		"half a database":      {write("half", func() []byte { b, _ := os.ReadFile(plain); return b[:len(b)/2] }()), "", store.ErrDamaged, ""},
		"no such file":         {filepath.Join(tmp, "nowhere"), "", fs.ErrNotExist, ""},
		"a folder":             {tmp, "", nil, "not a file"},
		"full, of something else": {func() string {
			p := filepath.Join(tmp, "odd"+Ext)
			if _, err := Create(p, k, About(key, nil), write("odd", random(9000))); err != nil {
				t.Fatal(err)
			}
			return p
		}(), password, store.ErrNotCopy, ""},
	} {
		for what, f := range map[string]func() error{
			"stage": func() error {
				_, err := Stage(context.Background(), to, Source{File: c.file, Name: name, Password: c.password})
				return err
			},
			"check": func() error { _, err := Check(to, Source{File: c.file, Name: name, Password: c.password}); return err },
		} {
			err := f()
			if err == nil || c.want != nil && !errors.Is(err, c.want) || !strings.Contains(err.Error(), c.say) {
				t.Errorf("%s, %s: %v", what, name, err)
			}
			if state(t, to) != before {
				t.Fatalf("%s, %s: something changed", what, name)
			}
		}
	}
	t.Setenv("ENCRYPTION_KEY", strings.Repeat("ab", 32))
	if _, err := Stage(context.Background(), to, Source{File: file, Password: password}); !errors.Is(err, ErrEnvironment) {
		t.Errorf("a key given by the environment: %v", err)
	}
	if state(t, to) != before {
		t.Error("something changed")
	}
}

// A stop at any point of the renames is made good by the next start.
func TestStoppedHalfWay(t *testing.T) {
	from, key := install(t, "Kyiv")
	file := fullOf(t, from, key)
	const steps = 5
	for at := range steps {
		to, _ := install(t, "Lviv")
		c, err := Stage(context.Background(), to, Source{File: file, Name: "all", Password: password, By: "root"})
		if err != nil {
			t.Fatal(err)
		}
		if err := c.Arm(); err != nil {
			t.Fatal(err)
		}
		db, k, dir := filepath.Join(to, stagedDB), config.KeyFile(to), filepath.Join(to, stageDir)
		aside := asidePrefix + c.mark.Stamp
		for i, r := range [][2]string{{k, k + aside}, {filepath.Join(dir, stagedKey), k}, {db, db + aside}, {filepath.Join(dir, stagedDB), db}} {
			if i < at {
				if err := os.Rename(r[0], r[1]); err != nil {
					t.Fatal(err)
				}
			}
		}
		if out, err := Finish(to, 0); err != nil || out == nil || out.Err != nil {
			t.Fatalf("after %d renames: %+v %v", at, out, err)
		}
		if siteOf(t, to) != "Kyiv" || !opens(t, to) {
			t.Errorf("after %d renames: not the copy", at)
		}
		// what was there before is whole beside it
		old := t.TempDir()
		for _, f := range c.Aside() {
			if err := store.CopyFile(filepath.Join(to, f), filepath.Join(old, strings.TrimSuffix(f, aside))); err != nil {
				t.Fatal(err)
			}
		}
		if siteOf(t, old) != "Lviv" || !opens(t, old) {
			t.Errorf("after %d renames: the installation before is lost", at)
		}
	}
}

// A mark that cannot be read, or not removed, for a while: what was prepared
// stays whole, and the next start does the rest.
func TestMarkOutOfReach(t *testing.T) {
	from, key := install(t, "Kyiv")
	file := fullOf(t, from, key)
	to, _ := install(t, "Lviv")
	c, err := Stage(context.Background(), to, Source{File: file, Name: "all", Password: password, By: "root"})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Arm(); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(to, stageDir)
	at, away := filepath.Join(dir, stagedMark), filepath.Join(to, "mark-away")
	db := filepath.Join(to, stagedDB)
	whole := func(when string) {
		t.Helper()
		if !exists(filepath.Join(dir, stagedDB)) || !exists(filepath.Join(dir, stagedKey)) {
			t.Fatalf("%s: the prepared copy is gone", when)
		}
	}
	// a folder that is not empty in its place: neither read nor removed
	if err := errors.Join(os.Rename(at, away), os.MkdirAll(filepath.Join(at, "x"), 0o700)); err != nil {
		t.Fatal(err)
	}
	if err := Discard(to); err == nil {
		t.Error("the mark is still there, and nothing was said")
	}
	whole("not removed")
	// the power failed between the renames of the database
	if err := os.Rename(db, db+asidePrefix+c.mark.Stamp); err != nil {
		t.Fatal(err)
	}
	if out, err := Finish(to, 0); err == nil {
		t.Errorf("not read, and the server starts: %+v", out)
	}
	whole("not read")
	// damaged, with no database there: not for the program to decide
	if err := errors.Join(os.RemoveAll(at), os.WriteFile(at, []byte("{"), 0o600)); err != nil {
		t.Fatal(err)
	}
	if out, err := Finish(to, 0); !errors.Is(err, errMarkDamaged) {
		t.Errorf("damaged: %+v %v", out, err)
	}
	whole("damaged")
	if err := errors.Join(os.Remove(at), os.Rename(away, at)); err != nil {
		t.Fatal(err)
	}
	if out, err := Finish(to, 0); err != nil || out.Err != nil {
		t.Fatalf("%+v %v", out, err)
	}
	if siteOf(t, to) != "Kyiv" || !opens(t, to) {
		t.Error("not the copy")
	}
}

// A full copy is not made with a key that is not the database's.
func TestForeignKey(t *testing.T) {
	dir, key := install(t, "Kyiv")
	k, err := NewKey(password)
	if err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(t.TempDir(), "all"+Ext)
	for _, c := range []struct {
		key  []byte
		want error
	}{{random(32), ErrForeignKey}, {key, nil}} {
		temp, err := Temp(dir)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = Make(dst, temp, filepath.Join(dir, stagedDB), k, About(c.key, nil)); !errors.Is(err, c.want) {
			t.Errorf("%v, want %v", err, c.want)
		}
		if exists(dst) != (c.want == nil) {
			t.Error("the file:", exists(dst))
		}
		os.RemoveAll(temp)
	}
}

// A database somebody holds open: everything goes back, and the server starts
// with what it had.
func TestDatabaseInUse(t *testing.T) {
	from, key := install(t, "Kyiv")
	file := fullOf(t, from, key)
	to, _ := install(t, "Lviv")
	c, err := Stage(context.Background(), to, Source{File: file, Name: "all", Password: password})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Arm(); err != nil {
		t.Fatal(err)
	}
	inDB(t, to, func(db *sql.DB) {
		if out, err := Finish(to, 0); err != nil || !errors.Is(out.Err, store.ErrInUse) {
			t.Errorf("%+v %v", out, err)
		}
	})
	if siteOf(t, to) != "Lviv" || !opens(t, to) || exists(filepath.Join(to, stageDir)) {
		t.Error("not as it was")
	}
	for _, f := range c.Aside() {
		if exists(filepath.Join(to, f)) {
			t.Error("left aside:", f)
		}
	}

	// let go while it waits
	c, err = Stage(context.Background(), to, Source{File: file, Name: "all", Password: password})
	if err != nil {
		t.Fatal(err)
	}
	c.Arm()
	db, err := store.Open(filepath.Join(to, stagedDB))
	if err != nil {
		t.Fatal(err)
	}
	time.AfterFunc(300*time.Millisecond, func() { db.Close() }) // unguarded: a test
	if out, err := Finish(to, 20*time.Second); err != nil || out.Err != nil {
		t.Fatalf("%+v %v", out, err)
	}
	if siteOf(t, to) != "Kyiv" || !opens(t, to) {
		t.Error("not the copy")
	}
}

// A copy of the database alone goes back with the key that is here.
func TestPlainCopy(t *testing.T) {
	dir, _ := install(t, "Kyiv")
	copied := filepath.Join(t.TempDir(), "copy.db")
	if _, err := store.BackupTo(filepath.Join(dir, "mayak.db"), copied); err != nil {
		t.Fatal(err)
	}
	inDB(t, dir, func(db *sql.DB) { db.Exec("UPDATE sites SET name='Lviv'") })
	keyBefore, _ := os.ReadFile(config.KeyFile(dir))
	c, err := Stage(context.Background(), dir, Source{File: copied, Name: "copy.db", By: "root"})
	if err != nil || c.Full || c.NewKey || len(c.Aside()) != 1 {
		t.Fatalf("%+v %v", c, err)
	}
	c.Arm()
	if out, err := Finish(dir, 0); err != nil || out.Err != nil {
		t.Fatal(out, err)
	}
	keyNow, _ := os.ReadFile(config.KeyFile(dir))
	if siteOf(t, dir) != "Kyiv" || !opens(t, dir) || !bytes.Equal(keyBefore, keyNow) {
		t.Error("not the copy, or another key")
	}
}

func TestService(t *testing.T) {
	from, key := install(t, "Kyiv")
	raw, _ := os.ReadFile(fullOf(t, from, key))
	to, _ := install(t, "Lviv")
	before := state(t, to)
	s := &Service{DataDir: to}
	ctx := context.Background()
	src := Source{Name: "all", Password: password, By: "root"}
	if _, _, err := s.Prepare(ctx, src, 1); !errors.Is(err, ErrNoFile) {
		t.Errorf("nothing sent: %v", err)
	}
	if err := s.Upload(bytes.NewReader(raw[:100]), int64(len(raw))); err == nil {
		t.Error("half a file taken")
	}
	if state(t, to) != before {
		t.Error("half a file stayed")
	}
	if err := s.Upload(bytes.NewReader(raw), int64(len(raw))); err != nil {
		t.Fatal(err)
	}
	wrong := src
	wrong.Password = "something else"
	if _, _, err := s.Prepare(ctx, wrong, 1); !errors.Is(err, ErrPassword) {
		t.Errorf("wrong password: %v", err)
	}
	_, token, err := s.Prepare(ctx, src, 1) // the file is still here
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		token string
		user  int64
	}{{"", 1}, {token[:63] + "x", 1}, {token, 2}} {
		if _, err := s.Arm(c.token, c.user); !errors.Is(err, ErrExpired) {
			t.Errorf("started by %+v: %v", c, err)
		}
	}
	if err := s.Cancel(); err != nil || state(t, to) != before {
		t.Error("something stayed", err)
	}
	if _, err := s.Arm(token, 1); !errors.Is(err, ErrExpired) {
		t.Errorf("after it was given up: %v", err)
	}
	if err := s.Upload(bytes.NewReader(raw), int64(len(raw))); err != nil {
		t.Fatal(err)
	}
	if _, token, err = s.Prepare(ctx, src, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Arm(token, 1); err != nil {
		t.Fatal(err)
	}
	if err := s.Cancel(); !errors.Is(err, ErrArmed) {
		t.Errorf("given up when it was too late: %v", err)
	}
	if err := s.Upload(bytes.NewReader(raw), int64(len(raw))); !errors.Is(err, ErrArmed) {
		t.Errorf("another file: %v", err)
	}
	if out, err := Finish(to, 0); err != nil || out.Err != nil || siteOf(t, to) != "Kyiv" {
		t.Error(out, err)
	}
}
