package vlan

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"mayak/internal/fleet"
	"mayak/internal/ops"
	"mayak/internal/poller"
)

// Editor changes the VLANs of a bridge.
type Editor struct {
	Exec   poller.Executor
	Backup func(ctx context.Context, t fleet.Target) (string, error) // a complete backup, or why not
}

// RefusedError: the plan would cut Mayak off, or the router has changed since
// it was confirmed.
type RefusedError struct{ Why []string }

func (e *RefusedError) Error() string { return "nothing was changed: " + strings.Join(e.Why, "; ") }

func service(t fleet.Target) string {
	if t.Method == "rest" {
		return "www-ssl"
	}
	return "ssh"
}

// Read reads the state of a router. Only reads.
func (e Editor) Read(ctx context.Context, t fleet.Target, as poller.Cred) (*State, error) {
	out, err := e.Exec.Exec(ctx, t, as, ReadScript(service(t)))
	if err != nil {
		return nil, err
	}
	return Parse(out)
}

// Apply makes a bridge what is wanted: reads the router anew, refuses when the
// plan is not the one that was confirmed (its commands) or would cut Mayak off,
// takes a backup, and runs it under an undo timer (ADR-0013). It stays only
// when a new login reads the router back and finds nothing left to change.
func (e Editor) Apply(ctx context.Context, t fleet.Target, as poller.Cred, want Want, confirmed []string, after time.Duration) error {
	s, err := e.Read(ctx, t, as)
	if err != nil {
		return err
	}
	p, err := s.PlanFor(want)
	if err != nil {
		return err
	}
	switch {
	case len(p.Refused) > 0:
		return &RefusedError{p.Refused}
	case Script(p.Do) != Script(confirmed):
		return &RefusedError{[]string{"the router has changed since the plan was made: look at the new one"}}
	case len(p.Do) == 0:
		return nil
	}
	if e.Backup == nil {
		return errors.New("nothing was changed: no way to take a backup")
	}
	if _, err := e.Backup(ctx, t); err != nil {
		return fmt.Errorf("no backup, so nothing was changed: %w", err)
	}
	return e.run(ctx, t, as, p, want, after)
}

// run: a plan under its undo timer, without the questions before it.
func (e Editor) run(ctx context.Context, t fleet.Target, as poller.Cred, p *Plan, want Want, after time.Duration) error {
	_, err := ops.Guarded(ctx, e.Exec, t, as, ops.Change{Do: Script(p.Do), Undo: Script(p.Undo), After: after,
		Check: func(ctx context.Context, exec func(string) (string, error)) error {
			out, err := exec(ReadScript(service(t)))
			if err != nil {
				return err
			}
			s, err := Parse(out)
			if err != nil {
				return err
			}
			left, err := s.PlanFor(want)
			if err != nil {
				return err
			}
			if len(left.Do) > 0 {
				return fmt.Errorf("the router did not take all of it, left: %s", strings.Join(left.Do, "; "))
			}
			return nil
		}})
	return err
}
