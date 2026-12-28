package ops

// A change under an undo timer (queue 126, ADR-0013): the one way for every
// write that may cut the router off. The router itself is given what takes the
// change back before the change is sent; the change stays only when Mayak has
// logged in anew after it, found it right and told the router so. Whatever
// happens to the link, to Mayak or to the power of the router in between, the
// router goes back alone. The scripts are in internal/routeros/undo.go.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"mayak/internal/fleet"
	"mayak/internal/poller"
	"mayak/internal/routeros"
)

// Change is a write with what takes it back.
type Change struct {
	Do   string
	Undo string // may run twice: a reboot in the middle starts it again
	// After: how long the router waits for the confirmation
	After time.Duration
	// Check, on a fresh login after the change: nil = the router answers. An
	// error: the change is taken back.
	Check func(ctx context.Context, exec func(script string) (string, error)) error
}

const (
	UndoAfterMin     = 60 * time.Second
	UndoAfterMax     = 15 * time.Minute
	UndoAfterDefault = 2 * time.Minute
	// undoGrace after the deadline: the tick, five tries, the way back of the
	// links, and logins the router refuses at first
	undoGrace = 2 * time.Minute
)

// UndoTimeout: how long a guarded change may take on one router in all.
func UndoTimeout(after time.Duration) time.Duration { return after + undoGrace + time.Minute }

var undoAfterMin = UndoAfterMin // tests shorten it

// undoPause between two looks at a router that does not answer or is going
// back; tests shorten it.
var undoPause = 3 * time.Second

// TakenBackError: the change did not stay, and the router is as it was before.
type TakenBackError struct{ Why error }

func (e *TakenBackError) Error() string {
	return "the change was taken back, the router is as before: " + e.Why.Error()
}
func (e *TakenBackError) Unwrap() error { return e.Why }

// UnsureError: what the router has now is not known; somebody has to look.
type UnsureError struct{ Why string }

func (e *UnsureError) Error() string { return e.Why }

// Guarded makes a change under an undo timer. nil: it is made, checked and
// confirmed, and nothing of the timer is left on the router. *TakenBackError:
// it was made and taken back. *UnsureError: look at the router. Any other
// error: nothing was changed. The output is that of Change.Do.
func Guarded(ctx context.Context, x poller.Executor, t fleet.Target, as poller.Cred, c Change) (string, error) {
	switch {
	case strings.TrimSpace(c.Do) == "" || strings.TrimSpace(c.Undo) == "":
		return "", errors.New("nothing was sent: a change and what takes it back are both needed")
	case c.After < undoAfterMin || c.After > UndoAfterMax:
		return "", fmt.Errorf("nothing was sent: the router can wait %s to %s for the confirmation", UndoAfterMin, UndoAfterMax)
	}
	var id [4]byte
	rand.Read(id[:])
	g := &guarded{x: x, t: t, as: as, name: routeros.UndoPrefix + hex.EncodeToString(id[:])}

	// 1. both scripts can be read by this RouterOS
	out, err := g.exec(ctx, 30*time.Second, routeros.UndoCheck(c.Do, c.Undo))
	if err != nil {
		return "", fmt.Errorf("nothing was sent: %w", err)
	}
	do, undo := routeros.ParseProblems(out)
	for what, p := range map[string]string{"the commands": do, "what takes them back": undo} {
		if p != "" {
			return "", fmt.Errorf("nothing was sent, the router cannot read %s: %w", what, &poller.CommandError{Line: p})
		}
	}

	// 2. the timer is on the router and runs. Its deadline counts from here:
	// Mayak's own reckoning ends a little before the router's.
	end := time.Now().Add(c.After)
	out, err = g.exec(ctx, 45*time.Second, routeros.UndoArm(g.name, c.Undo, int(c.After/time.Second)))
	armed, deadline, ok := routeros.ParseUndoArmed(out)
	if err != nil || !ok {
		if err == nil {
			err = fmt.Errorf("unexpected answer: %q", strings.TrimSpace(out))
		}
		g.now(ctx) // it may be there all the same; without a change it only goes away
		return "", fmt.Errorf("nothing was changed, the undo timer could not be set: %w", err)
	}

	// 3. is it still wanted (independent audit I3)? Then the change. A change
	// that cuts its own connection answers nothing: a part of the time is left
	// for the login after it.
	var why string
	if g.t, why = still(ctx, t); why != "" {
		g.t = t
		g.now(ctx)
		return "", fmt.Errorf("nothing was changed: %s", why)
	}
	said, err := g.exec(ctx, time.Until(end)/2, routeros.UndoApply(g.name, c.Do))
	var ns *poller.NotSentError
	switch {
	case errors.As(err, &ns): // never begun: the timer goes away without doing anything
		g.now(ctx)
		return said, fmt.Errorf("nothing was changed: %w", err)
	case err != nil && !errors.Is(err, poller.ErrLost): // refused, perhaps half way
		g.now(ctx)
		return said, g.back(ctx, end, err)
	}

	// 4. a fresh login, the change done to its end, and right
	var silent error // why the router was not reached at first
	for {
		err = g.confirm(ctx, c, armed, deadline, end)
		var away *awayError
		if errors.As(err, &away) {
			silent = err
		}
		if err == nil {
			return said, nil
		}
		var final *finalError
		if errors.As(err, &final) {
			g.now(ctx)
			if final.late && silent != nil { // it went back while it was not reached: that is the reason
				return said, g.back(ctx, end, silent)
			}
			return said, g.back(ctx, end, final.why)
		}
		if time.Until(end) < 5*time.Second || !pause(ctx) {
			return said, g.back(ctx, end, err)
		}
	}
}

type guarded struct {
	x    poller.Executor
	t    fleet.Target
	as   poller.Cred
	name string
	kept bool // the confirmation was sent, its answer not seen: a timer that is gone then was confirmed
}

func (g *guarded) exec(ctx context.Context, max time.Duration, script string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, max)
	defer cancel()
	return g.x.Exec(ctx, g.t, g.as, script)
}

// now asks the router to take the change back without waiting; when it does not
// hear, its own deadline does it.
func (g *guarded) now(ctx context.Context) {
	g.exec(ctx, 20*time.Second, routeros.UndoNow(g.name))
}

func (g *guarded) look(ctx context.Context) (routeros.UndoState, error) {
	out, err := g.exec(ctx, 20*time.Second, routeros.UndoLook(g.name))
	if err != nil {
		return "", err
	}
	s, ok := routeros.ParseUndoState(out)
	if !ok {
		return "", fmt.Errorf("unexpected answer: %q", strings.TrimSpace(out))
	}
	return s, nil
}

// finalError: no use in trying again before the deadline.
type finalError struct {
	why  error
	late bool // the router had begun to take the change back
}

// awayError: no login after the change, for now.
type awayError struct{ why error }

func (e *awayError) Error() string {
	return "the router did not answer after the change: " + e.why.Error()
}
func (e *awayError) Unwrap() error { return e.why }

func (e *finalError) Error() string { return e.why.Error() }

func (g *guarded) confirm(ctx context.Context, c Change, armed, deadline int, end time.Time) error {
	state, err := g.look(ctx)
	switch {
	case err != nil:
		return &awayError{err}
	case state == routeros.UndoGone && g.kept:
		return nil
	case state == routeros.UndoArmed: // the command goes on, or was cut off in the middle
		return errors.New("the change did not run to its end")
	case state != routeros.UndoApplied:
		return &finalError{why: errors.New("the router was already taking the change back"), late: true}
	}
	if c.Check != nil {
		err := c.Check(ctx, func(script string) (string, error) { return g.exec(ctx, 30*time.Second, script) })
		var ns *poller.NotSentError
		if errors.As(err, &ns) || errors.Is(err, poller.ErrLost) {
			return &awayError{err}
		}
		if err != nil {
			return &finalError{why: err}
		}
	}
	out, err := g.exec(ctx, max(time.Until(end), time.Second), routeros.UndoKeep(g.name, armed, deadline))
	if err == nil && strings.TrimSpace(out) == "kept" {
		return nil
	}
	g.kept = g.kept || errors.Is(err, poller.ErrLost)
	if err == nil {
		err = fmt.Errorf("unexpected answer: %q", strings.TrimSpace(out))
	}
	return fmt.Errorf("the change could not be confirmed: %v", err) // not %w: no refusal of the change itself
}

// back waits until the router says that it went back (nil: it had heard the
// confirmation after all).
func (g *guarded) back(ctx context.Context, end time.Time, why error) error {
	last := errors.New("no answer")
	for limit := end.Add(undoGrace); time.Now().Before(limit); {
		s, err := g.look(ctx)
		switch {
		case err != nil:
			last = err
		case s == routeros.UndoReturned:
			g.exec(ctx, 20*time.Second, routeros.UndoForget(g.name)) // the next timer cleans up otherwise
			return &TakenBackError{Why: why}
		case s == routeros.UndoFailed:
			return &UnsureError{Why: "the router could not take the change back (" + why.Error() + "): check this router"}
		case s == routeros.UndoGone && g.kept:
			return nil
		case s == routeros.UndoGone:
			return &UnsureError{Why: "the undo timer is gone and it is not known why (" + why.Error() + "): check this router"}
		default:
			last = errors.New("it was still taking the change back")
		}
		if !pause(ctx) {
			break
		}
	}
	return &UnsureError{Why: fmt.Sprintf("%v; whether the router went back is not known (%v): check this router", why, last)}
}

func pause(ctx context.Context) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(undoPause):
		return true
	}
}
