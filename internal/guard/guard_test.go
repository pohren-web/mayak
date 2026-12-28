package guard

import (
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Audit D6: a panic in one piece of work is an error of that work.
func TestDo(t *testing.T) {
	var told []string
	Tell(func(task, where string) { told = append(told, task+" | "+where) })
	defer Tell(nil)
	if err := Do("nothing", func() {}); err != nil {
		t.Fatalf("work that returned: %v", err)
	}
	var list []int
	index := func() { _ = list[3] }
	err := Do("poll of device 5", index)
	var p *Panic
	if !errors.As(err, &p) || p.Task != "poll of device 5" || !strings.Contains(err.Error(), "index out of range") {
		t.Fatalf("a panic is the work's error, got %v", err)
	}
	// a second time within the hour: not told again
	Do("poll of device 6", index)
	if len(told) != 1 || !strings.HasPrefix(told[0], "poll of device 5 | internal/guard/guard_test.go:") || !strings.Contains(told[0], "index out of range") {
		t.Fatalf("told: %q", told)
	}
	// a value that is not the runtime's may carry data: its text is not told
	Do("other", func() { panic("password=secret") })
	if len(told) != 2 || strings.Contains(told[1], "secret") {
		t.Fatalf("told: %q", told)
	}
	if err := Err("feed", func() error { return errors.New("HTTP 500") }); err == nil || err.Error() != "HTTP 500" {
		t.Fatalf("the work's own error: %v", err)
	}
	if err := Err("feed", func() error { index(); return nil }); !errors.As(err, &p) || p.Task != "feed" {
		t.Fatalf("a panic of work with an error: %v", err)
	}
	// a panic while telling does not come through
	Tell(func(string, string) { panic("again") })
	if err := Do("third", func() { var m map[string]int; m["x"] = 1 }); err == nil {
		t.Fatal("no error")
	}
}

func TestLoop(t *testing.T) {
	old := restartAfter
	restartAfter = time.Millisecond
	defer func() { restartAfter = old }()
	runs := 0
	Loop(context.Background(), "loop", func(context.Context) {
		if runs++; runs < 3 {
			panic("again")
		}
	})
	if runs != 3 {
		t.Fatalf("ran %d times: started again after a panic until it returns", runs)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var n atomic.Int32
	done := make(chan struct{})
	restartAfter = time.Hour
	go func() {
		defer close(done)
		Loop(ctx, "loop", func(context.Context) { n.Add(1); panic("always") })
	}()
	time.Sleep(20 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the end of the context did not end the pause")
	}
	if n.Load() != 1 {
		t.Fatalf("ran %d times within the pause", n.Load())
	}
}

// Every goroutine and every timer of the program runs through this package,
// or says next to it why a panic there may end the server: "// unguarded: …".
func TestEveryGoroutineIsGuarded(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, dir := range []string{"internal", "cmd"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			rel, _ := filepath.Rel(root, path)
			if strings.HasPrefix(filepath.ToSlash(rel), "internal/guard/") {
				return nil
			}
			src, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			lines := strings.Split(string(src), "\n")
			set := token.NewFileSet()
			file, err := parser.ParseFile(set, path, src, 0)
			if err != nil {
				return err
			}
			ast.Inspect(file, func(n ast.Node) bool {
				what := ""
				switch x := n.(type) {
				case *ast.GoStmt:
					what = "go statement"
				case *ast.CallExpr:
					if s, ok := x.Fun.(*ast.SelectorExpr); ok && s.Sel.Name == "AfterFunc" {
						what = "AfterFunc"
					}
				}
				if what == "" {
					return true
				}
				found++
				line := set.Position(n.Pos()).Line
				if text := lines[line-1]; !strings.Contains(text, "// unguarded: ") && !strings.Contains(text, "guard.") {
					t.Errorf("%s:%d: %s without guard.Go, guard.Loop or guard.Do, and without \"// unguarded: why\"", filepath.ToSlash(rel), line, what)
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if found == 0 {
		t.Fatal("nothing was looked at")
	}
}
