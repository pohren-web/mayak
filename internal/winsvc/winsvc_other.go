//go:build !windows

package winsvc

import (
	"context"
	"errors"
)

var errNotWindows = errors.New("Windows services exist only on Windows (systemd unit / launchd plist: not in the spike)")

type InstallOptions struct {
	Args    []string
	DataDir string
	LogDir  string
}

func Installed() (args, env []string)              { return nil, nil }
func IsService() bool                              { return false }
func RunService(func(context.Context) error) error { return errNotWindows }
func Install(InstallOptions) error                 { return errNotWindows }
func Start() error                                 { return errNotWindows }
func Stop() error                                  { return errNotWindows }
func Uninstall() error                             { return errNotWindows }
