//go:build darwin

package unixsvc

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
)

// DefaultDataDir: where the service keeps its data unless told otherwise.
func DefaultDataDir() string { return "/Library/Application Support/Mayak/data" }

// Installed: the command line (without the program) and the environment of
// the installed launchd job; nothing when there is none.
func Installed() (args, env []string) {
	text, err := os.ReadFile(PlistPath)
	if err != nil {
		return nil, nil
	}
	return plistCommand(string(text))
}

// DefaultLogDir: where launchd writes the service's output.
func DefaultLogDir() string { return "/Library/Logs/Mayak" }

// freeID: a free id below 500 for both a user and a group (hidden system accounts).
func freeID() (int, error) {
	used := map[int]bool{}
	for _, list := range [][]string{{"-list", "/Users", "UniqueID"}, {"-list", "/Groups", "PrimaryGroupID"}} {
		out, err := exec.Command("dscl", append([]string{"."}, list...)...).Output()
		if err != nil {
			return 0, fmt.Errorf("dscl: %v", err)
		}
		for _, line := range strings.Split(string(out), "\n") {
			if f := strings.Fields(line); len(f) == 2 {
				if n, err := strconv.Atoi(f[1]); err == nil {
					used[n] = true
				}
			}
		}
	}
	for id := 300; id < 500; id++ {
		if !used[id] {
			return id, nil
		}
	}
	return 0, errors.New("no free account id below 500")
}

func ensureAccount() error {
	if _, err := user.Lookup(MacUser); err == nil {
		return nil
	}
	id, err := freeID()
	if err != nil {
		return err
	}
	ids := strconv.Itoa(id)
	for _, a := range [][]string{
		{"-create", "/Groups/" + MacUser}, {"-create", "/Groups/" + MacUser, "PrimaryGroupID", ids},
		{"-create", "/Groups/" + MacUser, "RealName", "Mayak"}, {"-create", "/Groups/" + MacUser, "Password", "*"},
		{"-create", "/Users/" + MacUser}, {"-create", "/Users/" + MacUser, "UniqueID", ids},
		{"-create", "/Users/" + MacUser, "PrimaryGroupID", ids}, {"-create", "/Users/" + MacUser, "UserShell", "/usr/bin/false"},
		{"-create", "/Users/" + MacUser, "NFSHomeDirectory", "/var/empty"}, {"-create", "/Users/" + MacUser, "RealName", "Mayak"},
		{"-create", "/Users/" + MacUser, "Password", "*"}, {"-create", "/Users/" + MacUser, "IsHidden", "1"},
	} {
		if err := run("dscl", append([]string{"."}, a...)...); err != nil {
			return err
		}
	}
	return nil
}

// Install writes and loads the launchd job; the account _mayak is made if
// missing, the data and log folders are its own. Root only.
func Install(o Options) error {
	if os.Geteuid() != 0 {
		return errors.New("service install: run as root (sudo)")
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		return err
	}
	if err := ensureAccount(); err != nil {
		return err
	}
	u, err := user.Lookup(MacUser)
	if err != nil {
		return err
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	logDir := o.LogDir
	if logDir == "" {
		logDir = DefaultLogDir()
	}
	for _, dir := range []string{o.DataDir, logDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		if err := os.Chown(dir, uid, gid); err != nil {
			return err
		}
		os.Chmod(dir, 0o700)
	}
	run("launchctl", "bootout", "system/"+Label) // an older one
	if err := os.WriteFile(PlistPath, []byte(LaunchdPlist(exe, o.Args, logDir, MacUser)), 0o644); err != nil {
		return err
	}
	if err := run("launchctl", "bootstrap", "system", PlistPath); err != nil {
		return err
	}
	fmt.Println("launchd job loaded and started:", PlistPath, "- log:", logDir+"/mayak.log")
	return nil
}

func Start() error {
	if err := run("launchctl", "kickstart", "system/"+Label); err != nil {
		return run("launchctl", "bootstrap", "system", PlistPath)
	}
	return nil
}

// Stop ends the server; KeepAlive restarts it only after a failure, and a
// stop by SIGTERM is a clean exit.
func Stop() error { return run("launchctl", "kill", "SIGTERM", "system/"+Label) }

// Uninstall unloads and removes the job; the data folder and the account stay.
func Uninstall() error {
	if os.Geteuid() != 0 {
		return errors.New("service uninstall: run as root (sudo)")
	}
	run("launchctl", "bootout", "system/"+Label)
	if err := os.Remove(PlistPath); err != nil && !os.IsNotExist(err) {
		return err
	}
	fmt.Println("service removed; the data folder and the account", MacUser, "are kept")
	return nil
}
