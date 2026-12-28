package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"mayak/internal/config"
	"mayak/internal/fullcopy"
	"mayak/internal/store"
	"mayak/internal/unixsvc"
	"mayak/internal/winsvc"
)

// restoreCommand: `mayak restore FILE [--check] [--password-stdin]
// [--data-dir DIR]` (SPEC M7.10, queues 62 and 93): puts a copy back, a full
// one or one of the database. The copy is checked first, and that the key
// opens what is encrypted in it; --check stops there and may run while the
// server does. A full copy brings its key: an empty data folder will do.
func restoreCommand(args []string) error {
	fs := flag.NewFlagSet("restore", flag.ContinueOnError)
	check := fs.Bool("check", false, "only check the copy and the key, change nothing")
	stdin := fs.Bool("password-stdin", false, "read the password of a full copy from stdin instead of asking")
	dataDir := fs.String("data-dir", "", dataDirHelp)
	var file string
	if len(args) > 0 && args[0] != "" && args[0][0] != '-' { // the file may come first
		file, args = args[0], args[1:]
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if file == "" && fs.NArg() == 1 {
		file = fs.Arg(0)
	} else if fs.NArg() > 0 {
		file = ""
	}
	if file == "" {
		return &cliError{"restore: usage: mayak restore FILE [--check] [--password-stdin] [--data-dir DIR]"}
	}
	fail := func(err error) error { return &cliError{"restore: " + err.Error()} }
	dir, err := serverDataDir(*dataDir)
	if err != nil {
		return err
	}
	if st, err := os.Stat(dir); err != nil || !st.IsDir() {
		return &cliError{fmt.Sprintf("restore: there is no data folder %s. Name the server's with --data-dir", dir)}
	}
	path := filepath.Join(dir, "mayak.db")
	if a, err := os.Stat(file); err == nil {
		if b, err := os.Stat(path); err == nil && os.SameFile(a, b) {
			return &cliError{"restore: " + file + " is the database itself, not a copy"}
		}
	}
	src := fullcopy.Source{File: file, Name: filepath.Base(file), By: "the command mayak restore"}
	if full, err := fullcopy.Is(file); err != nil {
		return fail(err)
	} else if full {
		if src.Password, err = copyPassword(*stdin, false); err != nil {
			return fail(err)
		}
	}
	inUse := &cliError{"restore: Mayak is running on this database. Stop it (mayak service stop), restore, start it again. Nothing was changed"}
	var c *fullcopy.Staged
	if *check {
		c, err = fullcopy.Check(dir, src)
	} else {
		if err := store.Free(path); errors.Is(err, store.ErrInUse) {
			return inUse
		} else if err != nil {
			return fail(err)
		}
		c, err = fullcopy.Stage(context.Background(), dir, src)
	}
	if err != nil {
		return fail(err)
	}
	if c.NewKey && serviceHasKey(dir) {
		return errors.Join(fail(fullcopy.ErrEnvironment), giveUp(*check, dir))
	}
	fmt.Printf("Copy:   %s, %.1f MB, of %s\n", file, float64(c.State.Bytes)/(1<<20), c.State.Modified.Format("2006-01-02 15:04"))
	if c.Full {
		fmt.Printf("        a full copy, made %s on %s by Mayak %s\n", c.About.Made.Local().Format("2006-01-02 15:04"), c.About.Host, c.About.Program)
	}
	fmt.Printf("        whole; %d devices, %d users, schema %d (this program: %d)\n", c.State.Devices, c.State.Users, c.State.Schema, c.State.Program)
	if note := olderCopy(c.State); note != "" {
		fmt.Println(note)
	}
	if c.State.Secrets == 0 {
		fmt.Println("Key:    nothing in the copy is encrypted")
	} else {
		fmt.Printf("Key:    opens %d of %d stored secrets\n", c.State.Opened, c.State.Secrets)
	}
	if *check {
		fmt.Println("Checked only: nothing was changed.")
		return nil
	}
	had := fileThere(path)
	if err := c.Arm(); err != nil {
		return errors.Join(fail(err), giveUp(false, dir))
	}
	out, err := fullcopy.Finish(dir, 0)
	if err != nil {
		return fail(err)
	}
	if errors.Is(out.Err, store.ErrInUse) {
		return inUse
	}
	if out.Err != nil {
		return fail(out.Err)
	}
	if err := errors.Join(ownLike(path, dir), ownLikeIf(c.NewKey, config.KeyFile(dir), dir)); err != nil { // the service's account must be able to open them
		fmt.Fprintln(os.Stderr, "warning: the owner of the restored files was not set:", err)
	}
	fmt.Println("Restored:", path)
	if had {
		var aside []string
		for _, f := range c.Aside() {
			if f = filepath.Join(dir, f); fileThere(f) {
				aside = append(aside, f)
			}
		}
		fmt.Println("The database before is kept as", strings.Join(aside, ", its key as "))
	}
	if c.After.Waiting > 0 {
		fmt.Printf("Scheduled upgrades: %d waiting, paused. See on the Upgrades page which are still wanted.\n", c.After.Waiting)
	}
	fmt.Println("Everybody signs in again. Users, their passwords and the API keys are those of the copy: check them if any was removed since.")
	fmt.Println("Superadmins in the copy:", strings.Join(c.After.Admins, ", "))
	fmt.Println("Start the server now (mayak service start).")
	return nil
}

// olderCopy: a copy of an older schema is brought up to this program's, and
// the older program then refuses it. Said before and after: who goes back to
// an older Mayak has to restore with that one (rehearsal of queue 143).
func olderCopy(c store.CopyState) string {
	if c.Schema >= c.Program {
		return ""
	}
	return "        made by an older Mayak: this program brings it up to its own version, and the older Mayak will not open it then.\n" +
		"        To go back to the older Mayak, restore the copy with the mayak.exe (mayak) of that version instead"
}

func giveUp(check bool, dir string) error {
	if check {
		return nil
	}
	return fullcopy.Discard(dir)
}

func fileThere(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func ownLikeIf(is bool, file, dir string) error {
	if !is {
		return nil
	}
	return ownLike(file, dir)
}

// serviceHasKey: the installed service works on this data folder and is
// given its key by the environment: it would not look at the one the copy
// brings.
func serviceHasKey(dir string) bool {
	for _, installed := range []func() (args, env []string){winsvc.Installed, unixsvc.Installed} {
		args, env := installed()
		if d := serviceDataDir(args, env); d == "" || filepath.Clean(d) != filepath.Clean(dir) {
			continue
		}
		for _, e := range env {
			if name, v, _ := strings.Cut(e, "="); strings.EqualFold(name, "ENCRYPTION_KEY") && v != "" {
				return true
			}
		}
	}
	return false
}
