//go:build linux

package unixsvc

import (
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
)

// DefaultDataDir: where the service keeps its data unless told otherwise.
func DefaultDataDir() string { return "/var/lib/mayak" }

// Installed: the command line (without the program) and the environment the
// installed unit starts with, its drop-ins included; nothing when there is none.
func Installed() (args, env []string) {
	files := []string{UnitPath}
	drop, _ := filepath.Glob(UnitPath + ".d/*.conf") // sorted; a later one wins
	for _, f := range append(files, drop...) {
		text, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		a, e := unitCommand(string(text))
		if a != nil {
			args = a
		}
		env = append(e, env...) // the first DATA_DIR of the list is the last one written
	}
	return args, env
}

// Install writes and enables mayak.service; the account "mayak" is made if
// missing, the data folder is its own (0700). Root only.
func Install(o Options) error {
	if os.Geteuid() != 0 {
		return errors.New("service install: run as root (sudo)")
	}
	if _, err := os.Stat("/run/systemd/system"); err != nil {
		return errors.New("service install: systemd is not running here; start `mayak serve` another way")
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		return err
	}
	if _, err := user.Lookup(Name); err != nil {
		nologin := "/usr/sbin/nologin"
		if _, err := os.Stat(nologin); err != nil {
			nologin = "/sbin/nologin"
		}
		if err := run("useradd", "--system", "--user-group", "--no-create-home", "--home-dir", "/nonexistent", "--shell", nologin, Name); err != nil {
			return err
		}
	}
	u, err := user.Lookup(Name)
	if err != nil {
		return err
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	if err := os.MkdirAll(o.DataDir, 0o700); err != nil {
		return err
	}
	if err := os.Chown(o.DataDir, uid, gid); err != nil {
		return err
	}
	if err := os.Chmod(o.DataDir, 0o700); err != nil {
		return err
	}
	unit := SystemdUnit(exe, o.Args, o.DataDir, Name, lowPort(o.Args))
	if err := os.WriteFile(UnitPath, []byte(unit), 0o644); err != nil {
		return err
	}
	if err := run("systemctl", "daemon-reload"); err != nil {
		return err
	}
	if err := run("systemctl", "enable", Name+".service"); err != nil {
		return err
	}
	fmt.Println("unit written:", UnitPath, "- start it with: mayak service start (logs: journalctl -u mayak)")
	return nil
}

func Start() error { return run("systemctl", "start", Name+".service") }
func Stop() error  { return run("systemctl", "stop", Name+".service") }

// Uninstall stops and removes the unit; the data folder and the account stay.
func Uninstall() error {
	if os.Geteuid() != 0 {
		return errors.New("service uninstall: run as root (sudo)")
	}
	run("systemctl", "disable", "--now", Name+".service")
	if err := os.Remove(UnitPath); err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := run("systemctl", "daemon-reload"); err != nil {
		return err
	}
	fmt.Println("service removed; the data folder and the account", Name, "are kept")
	return nil
}
