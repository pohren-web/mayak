package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"mayak/internal/config"
	"mayak/internal/unixsvc"
	"mayak/internal/winsvc"
)

// serverDataDir: the data folder of the server on this computer, for the
// commands that work on its database (reset-admin, user, seed-demo, backup):
// --data-dir, else DATA_DIR, else what the installed service runs with, else
// the default of `mayak serve`. The service's comes before that default: on
// Linux and macOS the two differ, and `sudo mayak reset-admin` made a new
// database beside the binary and said it was done (audit D19).
func serverDataDir(flagDir string) (string, error) {
	if flagDir != "" {
		return filepath.Abs(flagDir)
	}
	if os.Getenv("DATA_DIR") == "" {
		if dir := serviceDataDir(winsvc.Installed()); dir != "" {
			return dir, nil
		}
		if dir := serviceDataDir(unixsvc.Installed()); dir != "" {
			return dir, nil
		}
	}
	return config.DataDir()
}

// serviceDataDir: the folder a service with this command line and
// environment uses - like the server, DATA_DIR before the flag; "" when they
// name none.
func serviceDataDir(args, env []string) string {
	for _, e := range env {
		if name, v, ok := strings.Cut(e, "="); ok && v != "" && strings.EqualFold(name, "DATA_DIR") {
			return v
		}
	}
	dir := ""
	for i, a := range args {
		name, v, inline := strings.Cut(a, "=")
		if name != "--data-dir" && name != "-data-dir" {
			continue
		}
		if !inline && i+1 < len(args) {
			v = args[i+1]
		}
		dir = v
	}
	return dir
}

// serverDB is serverDataDir with the server's database in it. A command that
// finds none must not make a new one: it would report success on a database
// nobody uses.
func serverDB(verb, flagDir string) (dir string, err error) {
	if dir, err = serverDataDir(flagDir); err != nil {
		return "", err
	}
	_, err = os.Stat(filepath.Join(dir, "mayak.db"))
	switch {
	case err == nil:
		return dir, nil
	case errors.Is(err, fs.ErrNotExist):
		return "", &cliError{fmt.Sprintf("%s: there is no Mayak database in %s. Name the server's data folder with --data-dir (a new server makes its database at the first start)", verb, dir)}
	case errors.Is(err, fs.ErrPermission):
		return "", &cliError{fmt.Sprintf("%s: %s may not be read by this account: run the command as Administrator (Windows) or with sudo (Linux, macOS)", verb, dir)}
	}
	return "", fmt.Errorf("%s: %w", verb, err)
}
