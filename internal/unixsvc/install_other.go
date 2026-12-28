//go:build !linux && !darwin

package unixsvc

import "errors"

var errNotUnix = errors.New("systemd and launchd services exist only on Linux and macOS")

func DefaultDataDir() string { return "" }

// Installed: the command line (without the program) and the environment of
// the installed service; nothing on this system.
func Installed() (args, env []string) { return nil, nil }
func Install(Options) error           { return errNotUnix }
func Start() error                    { return errNotUnix }
func Stop() error                     { return errNotUnix }
func Uninstall() error                { return errNotUnix }
