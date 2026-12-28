package logfile

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Audit D21: a full log starts a new file, the last few stay, no line is cut.
func TestLogTurnsAndKeepsTheLastFew(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mayak.log")
	if err := os.WriteFile(path, []byte("before the restart\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	w, err := Open(path, 100, 2)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 40 {
		if n, err := w.Write([]byte("line " + string(rune('A'+i%26)) + " 456789\n")); err != nil || n != 14 {
			t.Fatal(n, err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	files, _ := filepath.Glob(path + "*")
	if len(files) != 3 {
		t.Fatalf("files: %v", files)
	}
	for _, f := range files {
		b, _ := os.ReadFile(f)
		if len(b) == 0 || len(b) > 100 || !strings.HasPrefix(string(b), "line ") || !strings.HasSuffix(string(b), "\n") {
			t.Errorf("%s: %q", f, b)
		}
	}
	if b, _ := os.ReadFile(path); !strings.HasSuffix(string(b), "line N 456789\n") {
		t.Errorf("the newest line is not in the current file: %q", b)
	}
}

// A file that cannot be moved aside (open in another program): the log goes on.
func TestLogGoesOnWhenItCannotTurn(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mayak.log")
	if err := os.MkdirAll(filepath.Join(path+".1", "in the way"), 0o700); err != nil {
		t.Fatal(err)
	}
	w, err := Open(path, 50, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	for range 10 {
		if _, err := w.Write([]byte("0123456789012345678\n")); err != nil {
			t.Fatal(err)
		}
	}
	if b, _ := os.ReadFile(path); len(b) != 200 {
		t.Errorf("%d bytes kept of 200", len(b))
	}
}
