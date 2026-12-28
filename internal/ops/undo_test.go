package ops

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"mayak/internal/fleet"
	"mayak/internal/poller"
)

// spoiled is the simulator with a line that can be broken: before a script is
// sent (nothing arrives) or after it ran (its answer is lost).
type spoiled struct {
	poller.Mock
	mu     sync.Mutex
	sent   []string // the first words of what reached the router
	before func(script string) bool
	after  func(script string) bool
}

func (s *spoiled) Exec(ctx context.Context, t fleet.Target, as poller.Cred, script string) (string, error) {
	if s.before != nil && s.before(script) {
		return "", &poller.NotSentError{Reason: "timeout"}
	}
	first, _, _ := strings.Cut(script, "\n")
	s.mu.Lock()
	s.sent = append(s.sent, first)
	s.mu.Unlock()
	out, err := s.Mock.Exec(ctx, t, as, script)
	if s.after != nil && s.after(script) {
		return "", poller.ErrLost
	}
	return out, err
}

func (s *spoiled) verbs() (v []string) {
	for _, l := range s.sent {
		if f := strings.Fields(l); len(f) > 3 && f[1] == "mayak" {
			v = append(v, f[3])
		} else {
			v = append(v, l)
		}
	}
	return v
}

func shortUndo(t *testing.T) {
	was, pause := undoAfterMin, undoPause
	undoAfterMin, undoPause = time.Second, 50*time.Millisecond
	t.Cleanup(func() { undoAfterMin, undoPause = was, pause })
}

// router of the simulator that answers and can be written to
func mockTarget(id int64) fleet.Target {
	return fleet.Target{ID: id, Name: "gw", Host: "198.18.0.1", Method: "ssh", Username: "ops", WriteUsername: "writer"}
}

func is(script, verb string) bool { return strings.HasPrefix(script, "# mayak undo "+verb+" ") }

const channelIs = ":put [/system package update get channel]"

func TestGuardedChange(t *testing.T) {
	shortUndo(t)
	channel := func(want string) func(context.Context, func(string) (string, error)) error {
		return func(_ context.Context, exec func(string) (string, error)) error {
			out, err := exec(channelIs)
			if err == nil && strings.TrimSpace(out) != want {
				err = errors.New("the channel is " + strings.TrimSpace(out))
			}
			return err
		}
	}
	set := func(c string) string { return "/system package update set channel=" + c }
	for i, c := range []struct {
		what          string
		x             *spoiled
		change        Change
		back, unsure  bool
		says, channel string
		last          string // the last script sent
	}{
		{what: "confirmed", x: &spoiled{}, change: Change{Do: set("testing"), Undo: set("stable"), Check: channel("testing")}, channel: "testing", last: "keep"},
		{what: "the check says no", x: &spoiled{}, change: Change{Do: set("testing"), Undo: set("stable"), Check: channel("development")}, back: true, says: "the channel is testing", channel: "stable", last: "forget"},
		{what: "refused half way", x: &spoiled{}, change: Change{Do: set("testing") + "\n:error \"no\"", Undo: set("stable")}, back: true, says: "no (:error", channel: "stable", last: "forget"},
		{what: "never answers after the change", change: Change{Do: set("testing") + "\n/interface ethernet disable ether1", Undo: set("stable")}, x: &spoiled{}, back: true, says: "did not answer after the change", channel: "stable", last: "forget"},
		{what: "the answer to the change is lost, the change is there", x: &spoiled{after: func(s string) bool { return is(s, "apply") }},
			change: Change{Do: set("testing"), Undo: set("stable")}, channel: "testing", last: "keep"},
		{what: "the answer to the confirmation is lost", x: &spoiled{after: func(s string) bool { return is(s, "keep") }},
			change: Change{Do: set("testing"), Undo: set("stable")}, channel: "testing", last: "look"},
		{what: "the timer cannot be sent", x: &spoiled{before: func(s string) bool { return is(s, "arm") }},
			change: Change{Do: set("testing"), Undo: set("stable")}, says: "nothing was changed", channel: "stable", last: "now"},
		{what: "the answer to the timer is lost", x: &spoiled{after: func(s string) bool { return is(s, "arm") }},
			change: Change{Do: set("testing"), Undo: set("development")}, says: "nothing was changed", channel: "stable", last: "now"},
		{what: "the change cannot be sent", x: &spoiled{before: func(s string) bool { return is(s, "apply") }},
			change: Change{Do: set("testing"), Undo: set("development")}, says: "nothing was changed", channel: "stable", last: "now"},
		{what: "an undo the router cannot read", x: &spoiled{}, change: Change{Do: set("testing"), Undo: "bla"}, says: "cannot read what takes them back: bad command name bla", channel: "stable", last: "check"},
		{what: "an undo that fails", x: &spoiled{}, change: Change{Do: set("testing"), Undo: ":error \"x\"", Check: channel("no")}, unsure: true, says: "could not take the change back", channel: "testing", last: "look"},
		{what: "no undo", x: &spoiled{}, change: Change{Do: set("testing")}, says: "nothing was sent", channel: "stable"},
	} {
		t.Run(c.what, func(t *testing.T) {
			dev := mockTarget(int64(900 + i))
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			if _, err := (poller.Mock{}).Exec(ctx, dev, poller.Cred{}, set("stable")); err != nil {
				t.Fatal(err)
			}
			c.change.After = 2 * time.Second
			_, err := Guarded(ctx, c.x, dev, poller.Cred{}, c.change)
			var back *TakenBackError
			var unsure *UnsureError
			if (err == nil) != (c.says == "") || errors.As(err, &back) != c.back || errors.As(err, &unsure) != c.unsure || err != nil && !strings.Contains(err.Error(), c.says) {
				t.Errorf("%v", err)
			}
			out, err := (poller.Mock{}).Exec(ctx, dev, poller.Cred{}, channelIs)
			if err != nil || strings.TrimSpace(out) != c.channel {
				t.Errorf("the channel is %q (%v), want %q", out, err, c.channel)
			}
			v := c.x.verbs()
			if c.last != "" && (len(v) == 0 || v[len(v)-1] != c.last) {
				t.Errorf("sent %v, want %s last", v, c.last)
			}
			// a change is never sent before its timer answered
			armed := false
			for _, s := range v {
				armed = armed || s == "arm"
				if s == "apply" && !armed {
					t.Errorf("the change went first: %v", v)
				}
			}
		})
	}
}

// Stopped, or the account gone, while the timer was set: the change is not sent.
func TestGuardedAsksAgain(t *testing.T) {
	shortUndo(t)
	x := &spoiled{}
	ctx := context.WithValue(t.Context(), stillKey{}, func(t fleet.Target) (fleet.Target, string) { return t, "stopped by admin" })
	_, err := Guarded(ctx, x, mockTarget(950), poller.Cred{}, Change{Do: ":put a", Undo: ":put b", After: 2 * time.Second})
	if err == nil || !strings.Contains(err.Error(), "stopped by admin") || strings.Contains(strings.Join(x.verbs(), " "), "apply") {
		t.Errorf("%v, sent %v", err, x.verbs())
	}
}

// A run under an undo timer: a router that did not confirm stops the run at
// once, a refusal counts for the safety stop.
func TestRunUnderUndo(t *testing.T) {
	shortUndo(t)
	for _, c := range []struct{ command, status, reason string }{
		{":put ok", "done", ""},
		{"/interface ethernet disable ether1", "stopped", "gw-a did not confirm the change and took it back"},
		{":error \"no\"", "stopped", "safety stop after 2 failure(s)"},
	} {
		st, a, u, targets := opsFixture(t)
		r := &Runner{Store: st, User: a.UserByID, Exec: poller.Mock{}}
		id, err := r.Start(t.Context(), u, c.command, poller.Cred{}, Safety{StopAfter: 2, Undo: ":put undone", UndoAfter: 2 * time.Second}, targets)
		if err != nil {
			t.Fatal(err)
		}
		r.Wait()
		run, err := st.RunByID(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		if reason := strings.TrimSpace(str(run.StopReason)); run.Status != c.status || reason != c.reason || run.Undo != ":put undone" || run.UndoAfter != 2 {
			t.Errorf("%s: %s %q %+v", c.command, run.Status, reason, run)
		}
	}
}
