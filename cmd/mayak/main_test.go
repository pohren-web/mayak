package main

import (
	"reflect"
	"strings"
	"testing"

	"mayak/internal/store"
)

// Queue 143: a copy of an older Mayak put back by this one is lost for the
// older one; the command says so, and says nothing when there is no such loss.
func TestRestoreSaysAnOlderCopyIsBroughtUp(t *testing.T) {
	if s := olderCopy(store.CopyState{Schema: 93, Program: 94}); !strings.Contains(s, "older Mayak will not open it") {
		t.Errorf("an older copy: %q", s)
	}
	if s := olderCopy(store.CopyState{Schema: 94, Program: 94}); s != "" {
		t.Errorf("a copy of the same schema: %q", s)
	}
}

// A2 (attack review 2026-11-12): the listen address reaches the service's
// command line, so an upgrade that re-creates the service keeps it.
func TestServiceArgsCarryTheListenAddress(t *testing.T) {
	f, err := parseServeFlags("service install", []string{
		"--host", "127.0.0.1", "--port", "3000", "--syslog-port", "0", "--provider", "live", "--read-only",
	})
	if err != nil {
		t.Fatal(err)
	}
	f.dataDir = `C:\ProgramData\Mayak\data`
	want := []string{"serve", "--host", "127.0.0.1", "--port", "3000", "--syslog-port", "0",
		"--provider", "live", "--read-only", "--data-dir", `C:\ProgramData\Mayak\data`}
	if got := f.serviceArgs(); !reflect.DeepEqual(got, want) {
		t.Fatalf("service args\n got %q\nwant %q", got, want)
	}

	f, err = parseServeFlags("service install", []string{"--port", "3000"})
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range f.serviceArgs() {
		if a == "--host" || a == "--syslog-host" {
			t.Fatalf("no --host or --syslog-host given, but the service gets one: %q", f.serviceArgs())
		}
	}
}

// The web UI on this computer only, the syslog receiver on the LAN: its own
// address reaches the service's command line too, so an upgrade keeps it.
func TestServiceArgsCarryTheSyslogAddress(t *testing.T) {
	f, err := parseServeFlags("service install", []string{
		"--host", "127.0.0.1", "--port", "3000", "--syslog-host", "192.0.2.223", "--syslog-port", "5514", "--read-only",
	})
	if err != nil {
		t.Fatal(err)
	}
	f.dataDir = `C:\ProgramData\Mayak\data`
	want := []string{"serve", "--host", "127.0.0.1", "--port", "3000", "--syslog-host", "192.0.2.223", "--syslog-port", "5514",
		"--read-only", "--data-dir", `C:\ProgramData\Mayak\data`}
	if got := f.serviceArgs(); !reflect.DeepEqual(got, want) {
		t.Fatalf("service args\n got %q\nwant %q", got, want)
	}
}

func TestHostFlagIsAnIPAddress(t *testing.T) {
	for _, name := range []string{"--host", "--syslog-host"} {
		for _, ok := range []string{"127.0.0.1", "0.0.0.0", "::1", "::", "192.0.2.223"} {
			if _, err := parseServeFlags("serve", []string{name, ok}); err != nil {
				t.Errorf("%s %s: %v", name, ok, err)
			}
		}
		for _, bad := range []string{"", "localhost", "127.0.0.1:3000", "300.1.1.1", "fe80::1%eth0", "0.0.0.0 "} {
			_, err := parseServeFlags("serve", []string{name, bad})
			if err == nil || !strings.Contains(err.Error(), name+" ") {
				t.Errorf("%s %q: want an error naming %s, got %v", name, bad, name, err)
			}
		}
	}
}

// A13 (attack review 2026-11-12): --read-only and READ_ONLY=false in the
// environment disagree - no start, instead of the environment winning.
func TestReadOnlyFlagAgainstTheEnvironment(t *testing.T) {
	ro, err := parseServeFlags("serve", []string{"--read-only"})
	if err != nil {
		t.Fatal(err)
	}
	rw, err := parseServeFlags("serve", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		env  string
		f    serveFlags
		fail bool
	}{
		{"", ro, false}, {"true", ro, false}, {"false", ro, true}, {"ture", ro, true}, // a typo is config.Load's to report; no start either way
		{"", rw, false}, {"true", rw, false}, {"false", rw, false},
	} {
		t.Setenv("READ_ONLY", c.env)
		err := c.f.check()
		if (err != nil) != c.fail {
			t.Errorf("READ_ONLY=%q, --read-only %v: %v", c.env, c.f.readOnly, err)
		}
		if err != nil && (!strings.Contains(err.Error(), "--read-only") || !strings.Contains(err.Error(), "READ_ONLY="+c.env)) {
			t.Errorf("the message names neither side: %v", err)
		}
	}
}

// A9: the host names the web UI answers to reach the service's command line
// (an upgrade keeps them); a value that is not a list of names stops at once.
func TestAllowedHostsFlag(t *testing.T) {
	f, err := parseServeFlags("service install", []string{"--allowed-hosts", "mayak.example.com,.corp.example"})
	if err != nil {
		t.Fatal(err)
	}
	f.dataDir = `C:\data`
	want := []string{"serve", "--allowed-hosts", "mayak.example.com,.corp.example", "--data-dir", `C:\data`}
	if got := f.serviceArgs(); !reflect.DeepEqual(got, want) {
		t.Fatalf("service args\n got %q\nwant %q", got, want)
	}
	for _, bad := range []string{"http://mayak", "mayak:3000", "a b", "*,x", ","} {
		if _, err := parseServeFlags("serve", []string{"--allowed-hosts", bad}); err == nil || !strings.Contains(err.Error(), "--allowed-hosts") {
			t.Errorf("--allowed-hosts %q: want an error naming the flag, got %v", bad, err)
		}
	}
}
