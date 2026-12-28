package fullcopy

// Putting a copy back: a full one, or one of the database alone.
//
// Everything that can go wrong with a copy goes wrong aside, in a folder of
// its own beside the database, while the server runs on (Stage): it is
// opened, checked, brought up to date and made ready. What is left are a few
// renames, done at the start of the server before anything reads the data
// folder (Finish). A stop in the middle of them is made good by the next
// start; when one fails, all are taken back.

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"mayak/internal/config"
	"mayak/internal/fleet"
	"mayak/internal/secret"
	"mayak/internal/store"
)

const (
	stageDir    = "restore.tmp" // in the data folder: its rights, and renames on one disk
	stagedDB    = "mayak.db"
	stagedKey   = "secrets.json"
	stagedMark  = "ready.json"
	stagedFile  = "upload"
	asidePrefix = ".before-restore-"

	// reserve stays free on the disk of the data folder.
	reserve = 200 << 20
)

var (
	ErrArmed        = errors.New("a restore is already under way")
	ErrPasswordOf   = errors.New("this is a full copy: its password is needed")
	ErrNoKey        = errors.New("there is no key for the passwords stored in this copy: put the .secrets.json that belongs to it into the data folder, or restore a full copy")
	ErrOtherKey     = errors.New("the key of this installation is not the one of this copy: it opens none of its passwords. Put the .secrets.json that belongs to the copy into the data folder, or restore a full copy")
	ErrEnvironment  = errors.New("this server takes its key from ENCRYPTION_KEY, and the copy brings another one: start Mayak without that variable on an empty data folder, then restore")
	errMarkDamaged  = errors.New("the note of the prepared restore cannot be read")
	stampRe         = regexp.MustCompile(`^\d{8}T\d{6}Z$`)
	stagedLeftovers = []string{stagedDB, stagedDB + "-wal", stagedDB + "-shm", stagedDB + "-journal", stagedKey, stagedMark + ".tmp"}
)

// Source: the copy to put back, and who asked for it.
type Source struct {
	File     string
	Name     string // how it is told of
	Password string // of a full copy
	By       string
}

// Staged: a copy made ready to take the place of the database.
type Staged struct {
	Full   bool
	Name   string
	About  Manifest // of a full copy; without its key
	State  store.CopyState
	After  fleet.Restored
	NewKey bool // the copy brings a key of its own
	mark   mark
	dir    string
}

// mark is written last: with it the next start of the server does the rest.
type mark struct {
	Stamp  string `json:"stamp"`
	Name   string `json:"name"`
	By     string `json:"by"`
	NewKey bool   `json:"newKey"`
}

// Stage makes the copy ready beside the database of dataDir, which is not
// touched. On an error nothing is left behind.
func Stage(ctx context.Context, dataDir string, src Source) (_ *Staged, err error) {
	dir := filepath.Join(dataDir, stageDir)
	if exists(filepath.Join(dir, stagedMark)) {
		return nil, ErrArmed
	}
	if err := errors.Join(os.MkdirAll(dir, 0o700), clearStaged(dir)); err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			clearStaged(dir)
			os.Remove(dir) // unless the file sent by the page is in it
		}
	}()
	s := &Staged{Name: src.Name, dir: dir, mark: mark{Stamp: store.Stamp(), Name: src.Name, By: src.By}}
	key, box, err := s.look(dataDir, src)
	if err != nil {
		return nil, err
	}
	db := filepath.Join(dir, stagedDB)
	if !s.Full {
		if err := room(dir, 2*s.State.Bytes); err != nil {
			return nil, err
		}
		if err := store.CopyFile(src.File, db); err != nil {
			return nil, err
		}
	}
	err = store.Prepare(db, func(d *sql.DB) (err error) {
		s.After, err = (&fleet.Store{DB: d, Box: box}).AfterRestore(ctx, src.Name, s.detail())
		return err
	})
	if err != nil {
		return nil, err
	}
	if s.NewKey {
		s.mark.NewKey = true
		if err := config.WriteKey(filepath.Join(dir, stagedKey), key); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// Check looks a copy over as Stage does and makes nothing ready: a full one
// is opened in the system's folder for temporary files, and is gone after.
func Check(dataDir string, src Source) (*Staged, error) {
	dir, err := os.MkdirTemp("", "mayak-check-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	s := &Staged{Name: src.Name, dir: dir}
	if _, _, err := s.look(dataDir, src); err != nil {
		return nil, err
	}
	return s, nil
}

// look opens the copy (a full one into s.dir) and sees whether it is whole,
// not of a newer Mayak, and which key opens the passwords in it.
func (s *Staged) look(dataDir string, src Source) (key []byte, box *secret.Box, err error) {
	if st, err := os.Stat(src.File); err != nil {
		return nil, nil, err
	} else if !st.Mode().IsRegular() {
		return nil, nil, errors.New("not a file")
	}
	if s.Full, err = Is(src.File); err != nil {
		return nil, nil, err
	}
	key, keyErr := config.ExistingKey(dataDir)
	db := src.File
	if s.Full {
		db = filepath.Join(s.dir, stagedDB)
		here := key // nil when it cannot be read: one more reason to restore
		if key, err = s.unseal(src, db); err != nil {
			return nil, nil, err
		}
		if s.NewKey = !bytes.Equal(here, key); s.NewKey && os.Getenv("ENCRYPTION_KEY") != "" {
			return nil, nil, ErrEnvironment
		}
	} else if keyErr != nil {
		return nil, nil, keyErr
	}
	if key != nil {
		if box, err = secret.New(key); err != nil {
			return nil, nil, err
		}
	}
	if s.State, err = store.InspectCopy(db, box); err != nil {
		return nil, nil, err
	}
	if s.State.Secrets > 0 && s.State.Opened == 0 {
		if box == nil {
			return nil, nil, ErrNoKey
		}
		return nil, nil, ErrOtherKey
	}
	return key, box, nil
}

// detail: what the activity log of the copy says of its return.
func (s *Staged) detail() string {
	what := "a copy of the database"
	if s.Full {
		what = "a full copy of " + s.About.Made.UTC().Format("2006-01-02 15:04") + " UTC"
		if s.About.Host != "" {
			what += " from " + s.About.Host
		}
	}
	return fmt.Sprintf("%s put back by %s; the database before it is kept as %s", what, s.mark.By, stagedDB+asidePrefix+s.mark.Stamp)
}

func (s *Staged) unseal(src Source, db string) ([]byte, error) {
	if src.Password == "" {
		return nil, ErrPasswordOf
	}
	f, err := os.Open(src.File)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	r, err := Open(f, src.Password)
	if err != nil {
		return nil, err
	}
	s.About = r.Manifest
	s.About.Key = ""
	if s.About.Schema > store.Schema() {
		return nil, store.Newer(s.About.Schema)
	}
	key, err := hex.DecodeString(r.Manifest.Key)
	if err != nil || len(key) != 32 {
		return nil, ErrDamaged
	}
	if err := room(s.dir, 2*s.About.Bytes); err != nil {
		return nil, err
	}
	out, err := os.OpenFile(db, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	w := bufio.NewWriterSize(out, 1<<20)
	if err := r.Database(w); err != nil {
		out.Close()
		return nil, err
	}
	return key, errors.Join(w.Flush(), out.Sync(), out.Close())
}

// room: the copy, and another one its migration makes.
func room(dir string, need int64) error {
	if free, err := store.FreeSpace(dir); err == nil && int64(free) < need+reserve { // unknown: tried
		return NoRoom(free, need)
	}
	return nil
}

// NoRoom: what is said of a disk that is too full.
func NoRoom(free uint64, need int64) error {
	return fmt.Errorf("not enough room on the disk: %d MB free, up to %d MB needed and %d MB stay free", free>>20, need>>20, reserve>>20)
}

// Arm: from now on the next start of the server puts the copy in place.
func (s *Staged) Arm() error {
	b, err := json.Marshal(s.mark)
	if err != nil {
		return err
	}
	path := filepath.Join(s.dir, stagedMark)
	f, err := os.OpenFile(path+".tmp", os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	return os.Rename(path+".tmp", path)
}

// Aside: the names in the data folder under which the database in use is
// kept, and its key when the copy brings one.
func (s *Staged) Aside() []string {
	out := []string{stagedDB + asidePrefix + s.mark.Stamp}
	if s.NewKey {
		out = append(out, filepath.Base(config.KeyFile(""))+asidePrefix+s.mark.Stamp)
	}
	return out
}

// Outcome: what became of a restore at this start of the server.
type Outcome struct {
	Name string
	By   string
	Err  error // nil: the copy is the database now; else everything is as it was
}

// Finish is called before the server reads anything of its data folder: it
// puts a copy that is ready in place, waiting up to wait for the database to
// be let go. A nil Outcome: there was nothing to do. An error: neither done
// nor taken back - the server must not start on that, the next call goes on
// from there.
func Finish(dataDir string, wait time.Duration) (*Outcome, error) {
	dir := filepath.Join(dataDir, stageDir)
	raw, err := readMark(filepath.Join(dir, stagedMark), wait)
	if errors.Is(err, fs.ErrNotExist) {
		if err := Discard(dataDir); err != nil { // of a server that stopped before anything was decided
			slog.Warn("a restore not carried out: its files are still there", "folder", dir, "err", err)
		}
		return nil, nil
	}
	if err != nil { // nobody knows how far it came: nothing is thrown away
		return nil, fmt.Errorf("a restore was prepared, and its note cannot be read; the next start tries again: %w", err)
	}
	var m mark
	if json.Unmarshal(raw, &m) != nil || !stampRe.MatchString(m.Stamp) {
		if err = errMarkDamaged; !exists(filepath.Join(dataDir, stagedDB)) {
			return nil, fmt.Errorf("%w, and there is no database in %s: what was there before is kept as %s%s*, the copy that was to be restored is in %s. Put one of them back by hand", err, dataDir, stagedDB, asidePrefix, dir)
		}
	}
	if err == nil {
		err = m.put(dataDir, dir, wait)
	}
	out := &Outcome{Name: m.Name, By: m.By, Err: err}
	switch {
	case err == nil:
		slog.Info("restored", "copy", m.Name, "by", m.By, "the database before", stagedDB+asidePrefix+m.Stamp)
	case m.halfway(dataDir, dir):
		return out, fmt.Errorf("a restore stopped half way, and the next start tries again (what was there before is kept beside it, as *%s%s): %w", asidePrefix, m.Stamp, err)
	default:
		slog.Error("the restore failed; everything is as it was before", "copy", m.Name, "err", err)
	}
	if err := Discard(dataDir); err != nil {
		slog.Warn("files of the restore are still there", "folder", dir, "err", err)
	}
	return out, nil
}

// readMark tries for as long as wait: a virus scanner may hold the file.
func readMark(path string, wait time.Duration) ([]byte, error) {
	for until := time.Now().Add(wait); ; time.Sleep(250 * time.Millisecond) {
		b, err := os.ReadFile(path)
		if err == nil || errors.Is(err, fs.ErrNotExist) || time.Now().After(until) {
			return b, err
		}
	}
}

// put does the renames: the key, then the database. On an error they are
// taken back.
func (m mark) put(dataDir, dir string, wait time.Duration) error {
	path := filepath.Join(dataDir, stagedDB)
	until := time.Now().Add(wait)
	for {
		err := store.Free(path)
		if err == nil {
			if err = m.swapKey(dataDir, dir); err == nil {
				err = store.Swap(filepath.Join(dir, stagedDB), path, path+asidePrefix+m.Stamp)
			}
			if err == nil {
				syncDir(dataDir)
				return nil
			}
		}
		err = errors.Join(err, m.keyBack(dataDir, dir))
		if time.Now().After(until) {
			return err
		}
		time.Sleep(250 * time.Millisecond) // the last requests of this server, or a virus scanner
	}
}

// halfway: something of the renames is neither done nor taken back.
func (m mark) halfway(dataDir, dir string) bool {
	if m.Stamp == "" {
		return false // no name was made of it
	}
	key := config.KeyFile(dataDir)
	return exists(filepath.Join(dataDir, stagedDB)+asidePrefix+m.Stamp) ||
		m.NewKey && (exists(key+asidePrefix+m.Stamp) || !exists(filepath.Join(dir, stagedKey)))
}

func (m mark) swapKey(dataDir, dir string) error {
	key, staged := config.KeyFile(dataDir), filepath.Join(dir, stagedKey)
	if !m.NewKey || !exists(staged) { // the same key, or done before a stop
		return nil
	}
	if exists(key) {
		if err := os.Rename(key, key+asidePrefix+m.Stamp); err != nil {
			return err
		}
	}
	return os.Rename(staged, key)
}

func (m mark) keyBack(dataDir, dir string) error {
	key, staged := config.KeyFile(dataDir), filepath.Join(dir, stagedKey)
	aside := key + asidePrefix + m.Stamp
	if !m.NewKey {
		return nil
	}
	if !exists(staged) {
		if err := os.Rename(key, staged); err != nil {
			return err
		}
	}
	if exists(aside) {
		return os.Rename(aside, key)
	}
	return nil
}

// Discard forgets a copy made ready, and one sent by the page.
func Discard(dataDir string) error {
	dir := filepath.Join(dataDir, stageDir)
	if !exists(dir) {
		return nil
	}
	err := errors.Join(clearStaged(dir), remove(filepath.Join(dir, stagedFile)))
	return errors.Join(err, os.Remove(dir)) // only when it is empty: nothing of others is deleted
}

// clearStaged: the mark goes first and the rest only without it. A stop in
// between must not leave a mark that speaks of files half deleted: the next
// start would swap the key and not the database.
func clearStaged(dir string) error {
	err := remove(filepath.Join(dir, stagedMark))
	if err != nil {
		return err
	}
	for _, f := range stagedLeftovers {
		err = errors.Join(err, remove(filepath.Join(dir, f)))
	}
	_, e := store.PruneCopies(filepath.Join(dir, stagedDB), 0)
	if errors.Is(e, fs.ErrNotExist) {
		e = nil
	}
	return errors.Join(err, e)
}

func remove(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// syncDir: the renames, down to the disk (Linux, macOS; Windows has no such
// thing and does not need it).
func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		d.Sync()
		d.Close()
	}
}
