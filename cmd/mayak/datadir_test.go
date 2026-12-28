package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Audit D19: the folder of the installed service, read like the server reads
// its own command line and environment.
func TestServiceDataDir(t *testing.T) {
	for _, c := range []struct {
		args, env []string
		want      string
	}{
		{nil, nil, ""},
		{[]string{"serve", "--port", "3000"}, nil, ""},
		{[]string{"serve", "--data-dir", "/var/lib/mayak", "--read-only"}, nil, "/var/lib/mayak"},
		{[]string{"serve", "--data-dir=/srv/a=b"}, nil, "/srv/a=b"},
		{[]string{"serve", "-data-dir", "/one", "--data-dir", "/two"}, nil, "/two"},
		{[]string{"serve", "--data-dir"}, nil, ""},
		{[]string{"serve", "--data-dir", "/flag"}, []string{"LOG_LEVEL=debug", "DATA_DIR=/env"}, "/env"}, // env wins, as in serve
		{[]string{"serve", "--data-dir", "/flag"}, []string{"DATA_DIR="}, "/flag"},
	} {
		if got := serviceDataDir(c.args, c.env); got != c.want {
			t.Errorf("%q %q: %q, want %q", c.args, c.env, got, c.want)
		}
	}
}

func TestServerDBMakesNone(t *testing.T) {
	env, flag := t.TempDir(), t.TempDir()
	t.Setenv("DATA_DIR", env)
	if _, err := serverDB("reset-admin", ""); err == nil || !strings.Contains(err.Error(), env) {
		t.Fatalf("no database: %v", err)
	}
	for _, dir := range []string{env, flag} {
		if err := os.WriteFile(filepath.Join(dir, "mayak.db"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if dir, err := serverDB("reset-admin", ""); err != nil || dir != env {
		t.Errorf("DATA_DIR: %q %v", dir, err)
	}
	if dir, err := serverDB("reset-admin", flag); err != nil || dir != flag {
		t.Errorf("--data-dir: %q %v", dir, err)
	}
}
