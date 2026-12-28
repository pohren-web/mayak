package config

import (
	"os"
	"path/filepath"
	"testing"
)

// Audit D20: the log is in a folder of Mayak's own, whatever data folder was
// chosen; the default installation keeps its place.
func TestLogDirIsAlwaysMayaksOwn(t *testing.T) {
	base := t.TempDir()
	t.Setenv("ProgramData", base)
	if got, want := LogDir(filepath.Join(base, AppName, "data")), filepath.Join(base, AppName, "logs"); got != want {
		t.Errorf("default: %s, want %s", got, want)
	}
	for _, dir := range []string{filepath.Join(base, "Mayak files"), filepath.Join(base, AppName), base} {
		if got, want := LogDir(dir), filepath.Join(dir, "logs"); got != want {
			t.Errorf("%s: %s, want %s", dir, got, want)
		}
	}
	if _, err := os.Stat(filepath.Join(base, AppName)); err == nil {
		t.Error("asking for the folder made it")
	}
}
