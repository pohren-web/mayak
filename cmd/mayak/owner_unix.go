//go:build !windows

package main

import (
	"os"
	"syscall"
)

// ownLike gives file the owner of dir: a restore with sudo must leave a
// database the service's account can open.
func ownLike(file, dir string) error {
	st, err := os.Stat(dir)
	if err != nil {
		return err
	}
	s, ok := st.Sys().(*syscall.Stat_t)
	if !ok || os.Geteuid() != 0 {
		return nil
	}
	return os.Chown(file, int(s.Uid), int(s.Gid))
}
