// Package guard keeps an error in one background task from ending the whole
// server (audit D6). A Go program ends when a panic is not recovered, in
// whatever goroutine: a nil value met while reading one router's answer
// would stop the polling, the log receiver and the web pages of the fleet.
// Do and Go run one piece of work, Loop an endless task; a panic in it is
// logged with its stack, told to the activity log, and the rest goes on.
//
// What runs here must not leave a lock taken behind: it takes its locks with
// defer, or holds them over plain assignments only. Every goroutine of the
// program starts through this package or says why not (guard_test.go).
package guard

import (
	"context"
	"fmt"
	"log/slog"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"time"
)

// Panic is the error of a piece of work that ended in a panic.
type Panic struct {
	Task  string // "poll of device 5"
	Value any
	Where string // the line of our code it happened in: "internal/poller/live.go:120"
}

func (p *Panic) Error() string {
	return fmt.Sprintf("internal error in %s: %v (%s)", p.Task, p.Value, p.Where)
}

// Marker starts every log line about a recovered panic (the API suite fails
// a test whose server wrote one).
const Marker = "internal error, the server goes on"

const (
	logEvery   = time.Minute // one place in the code is logged at most so often
	stackEvery = time.Hour   // ... with its stack
	tellEvery  = time.Hour   // ... and told (Tell)
)

type place struct {
	logged, stacked, told time.Time
	skipped               int
}

var (
	mu     sync.Mutex
	places = map[string]*place{}
	tell   func(task, where string)
)

// Tell sets who is told of a recovered panic - the activity log -, at most
// once an hour for one place in the code. where names the place and, for an
// error of the runtime (an index, a nil pointer), what it was: a panic value
// of another kind could carry data and stays in the server's log.
func Tell(f func(task, where string)) {
	mu.Lock()
	defer mu.Unlock()
	tell = f
}

// Do runs one piece of work. A panic in it is recovered, logged and
// returned as a *Panic; nil: f returned.
func Do(task string, f func()) (err error) {
	defer func() {
		if v := recover(); v != nil {
			p := &Panic{Task: task, Value: v, Where: where()}
			report(p, debug.Stack())
			err = p
		}
	}()
	f()
	return nil
}

// Err is Do for work that returns an error: its own, or the *Panic.
func Err(task string, f func() error) error {
	var err error
	if p := Do(task, func() { err = f() }); p != nil {
		return p
	}
	return err
}

// Go runs one piece of work in a goroutine of its own.
func Go(task string, f func()) {
	go func() { Do(task, f) }()
}

// restartAfter: the pause before an endless task starts again after its
// first panic; doubled after each one, to five minutes at most.
var restartAfter = 5 * time.Second

// Loop runs an endless task until it returns by itself or ctx ends; after a
// panic it is started again, after a pause.
func Loop(ctx context.Context, task string, f func(context.Context)) {
	pause := restartAfter
	for {
		began := time.Now()
		if Do(task, func() { f(ctx) }) == nil {
			return
		}
		if time.Since(began) > time.Hour {
			pause = restartAfter
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(pause):
		}
		pause = min(pause*2, 5*time.Minute)
	}
}

// where: the innermost line of this program (not of a library, not of this
// package) on the stack of the panic being recovered.
func where() string {
	pcs := make([]uintptr, 64)
	frames := runtime.CallersFrames(pcs[:runtime.Callers(3, pcs)])
	first := ""
	for {
		f, more := frames.Next()
		if !strings.HasPrefix(f.Function, "runtime.") && !strings.HasSuffix(f.File, "/guard/guard.go") {
			at := fmt.Sprintf("%s:%d", short(f.File), f.Line)
			if strings.HasPrefix(f.Function, "mayak/") {
				return at
			}
			if first == "" {
				first = at
			}
		}
		if !more {
			break
		}
	}
	if first == "" {
		return "unknown place"
	}
	return first
}

// short: a source file from "internal/" or "cmd/" on, else its name.
func short(file string) string {
	file = strings.ReplaceAll(file, `\`, "/")
	for _, dir := range []string{"/internal/", "/cmd/"} {
		if i := strings.LastIndex(file, dir); i >= 0 {
			return file[i+1:]
		}
	}
	return file[strings.LastIndex(file, "/")+1:]
}

func report(p *Panic, stack []byte) {
	now := time.Now()
	mu.Lock()
	x := places[p.Where]
	if x == nil {
		x = &place{}
		places[p.Where] = x
	}
	log, skipped := now.Sub(x.logged) >= logEvery, x.skipped
	if log {
		x.logged, x.skipped = now, 0
	} else {
		x.skipped++
	}
	full := log && now.Sub(x.stacked) >= stackEvery
	if full {
		x.stacked = now
	}
	told := tell
	if told != nil && now.Sub(x.told) >= tellEvery {
		x.told = now
	} else {
		told = nil
	}
	mu.Unlock()
	if log {
		attrs := []any{"task", p.Task, "error", fmt.Sprint(p.Value), "at", p.Where}
		if skipped > 0 {
			attrs = append(attrs, "not logged since", skipped)
		}
		if full {
			attrs = append(attrs, "stack", string(stack))
		}
		slog.Error(Marker, attrs...)
	}
	if told == nil {
		return
	}
	what := p.Where
	if e, ok := p.Value.(runtime.Error); ok {
		what += ": " + e.Error()
	}
	defer func() { recover() }() // the telling itself must not end the server either
	told(p.Task, what)
}
