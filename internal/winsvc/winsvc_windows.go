//go:build windows

// Package winsvc runs Mayak as a native Windows service and installs it
// from the binary itself — no WinSW, no .NET (REVIEW PKG-4). The service runs
// under the virtual account NT SERVICE\Mayak, not LocalSystem (SEC-18).
package winsvc

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

func IsService() bool {
	ok, err := svc.IsWindowsService()
	return err == nil && ok
}

// Installed: the command line (without the program) and the environment of
// the installed service, from its registry key - everybody may read that, the
// service manager only answers an administrator. Nothing when there is none.
func Installed() (args, env []string) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\`+Name, registry.QUERY_VALUE)
	if err != nil {
		return nil, nil
	}
	defer k.Close()
	env, _, _ = k.GetStringsValue("Environment")
	if image, typ, err := k.GetStringValue("ImagePath"); err == nil {
		if typ == registry.EXPAND_SZ {
			if s, err := registry.ExpandString(image); err == nil {
				image = s
			}
		}
		if words, err := windows.DecomposeCommandLine(image); err == nil && len(words) > 1 {
			args = words[1:]
		}
	}
	return args, env
}

type handler struct{ run func(context.Context) error }

func (h handler) Execute(_ []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- h.run(ctx) }() // unguarded: the program itself, the service manager starts it again
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				status <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending}
				cancel()
				<-done
				return false, 0
			}
		case err := <-done:
			// Stopped on its own: report a failure so the recovery actions restart it.
			if err != nil {
				return true, 1
			}
			return false, 0
		}
	}
}

// RunService blocks until the Service Control Manager stops the service.
func RunService(run func(context.Context) error) error {
	return svc.Run(Name, handler{run})
}

type InstallOptions struct {
	Args    []string // command line for the service, e.g. serve --port 3000
	DataDir string
	LogDir  string
}

func Install(o InstallOptions) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	exe, _ = filepath.Abs(exe)
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("service manager (run as Administrator): %w", err)
	}
	defer m.Disconnect()
	if s, err := m.OpenService(Name); err == nil {
		s.Close()
		return fmt.Errorf("service %s already exists; run `mayak service uninstall` first", Name)
	}
	s, err := m.CreateService(Name, exe, mgr.Config{
		DisplayName:      "Mayak - MikroTik fleet manager",
		Description:      "Self-hosted MikroTik fleet manager.",
		StartType:        mgr.StartAutomatic,
		DelayedAutoStart: true,
		ServiceStartName: Account, // virtual account, no password
	}, o.Args...)
	if err != nil {
		return fmt.Errorf("create service: %w", err)
	}
	defer s.Close()
	err = s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 10 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 60 * time.Second},
	}, 3600)
	if err != nil {
		return fmt.Errorf("recovery actions: %w", err)
	}
	// Data and logs: SYSTEM, Administrators and the service account only.
	for _, dir := range []string{o.DataDir, o.LogDir} {
		if err := protectDir(dir); err != nil {
			return err
		}
	}
	return nil
}

// protectDir puts explicit, inheritable entries on the folder only and resets
// existing children to inherit them. Never "/inheritance:r ... /T": on a
// reinstall over existing data that strips every entry from the files
// (inheritance flags do not apply to files) and locks the service out of its
// own database (REVIEW PKG-9).
func protectDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	out, err := exec.Command("icacls.exe", dir, "/inheritance:r",
		"/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", Account+":(OI)(CI)M",
		"/Q").CombinedOutput()
	if err != nil {
		return fmt.Errorf("icacls %s: %v: %s", dir, err, out)
	}
	if entries, _ := os.ReadDir(dir); len(entries) > 0 {
		out, err := exec.Command("icacls.exe", filepath.Join(dir, "*"), "/reset", "/T", "/C", "/Q").CombinedOutput()
		if err != nil {
			return fmt.Errorf("icacls /reset %s: %v: %s", dir, err, out)
		}
	}
	return nil
}

func withService(fn func(*mgr.Service) error) error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("service manager (run as Administrator): %w", err)
	}
	defer m.Disconnect()
	s, err := m.OpenService(Name)
	if err != nil {
		return fmt.Errorf("service %s is not installed", Name)
	}
	defer s.Close()
	return fn(s)
}

func waitFor(s *mgr.Service, want svc.State, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		st, err := s.Query()
		if err != nil {
			return err
		}
		if st.State == want {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("service did not reach state %d (now %d)", want, st.State)
		}
		time.Sleep(300 * time.Millisecond)
	}
}

func Start() error {
	return withService(func(s *mgr.Service) error {
		if err := s.Start(); err != nil {
			return err
		}
		return waitFor(s, svc.Running, 30*time.Second)
	})
}

func Stop() error {
	return withService(func(s *mgr.Service) error {
		if _, err := s.Control(svc.Stop); err != nil {
			if errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
				return nil
			}
			return err
		}
		return waitFor(s, svc.Stopped, 30*time.Second)
	})
}

func Uninstall() error {
	_ = Stop()
	return withService(func(s *mgr.Service) error { return s.Delete() })
}
