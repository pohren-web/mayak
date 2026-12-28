package poller

import (
	"context"
	"errors"
	"testing"

	"mayak/internal/fleet"
)

type countExec struct{ n int }

func (c *countExec) Exec(context.Context, fleet.Target, Cred, string) (string, error) {
	c.n++
	return "ok", nil
}

// Queue 138: the gate asks before every command and lets nothing through that
// is not marked now, nor when it cannot find out; a run-as account is no way round.
func TestGate(t *testing.T) {
	x := &countExec{}
	allowed, broken := map[int64]bool{1: true}, error(nil)
	g := Gate{Executor: x, Allowed: func(_ context.Context, id int64) (bool, error) { return allowed[id], broken }}
	run := func(id int64) error {
		_, err := g.Exec(context.Background(), fleet.Target{ID: id}, Cred{Username: "admin", Password: "x"}, ":put ok")
		return err
	}
	if err := run(1); err != nil || x.n != 1 {
		t.Fatalf("a marked router: %v, %d sent", err, x.n)
	}
	var ns *NotSentError
	if err := run(2); !errors.As(err, &ns) || ns.Reason != NotMarked || x.n != 1 {
		t.Fatalf("a router not marked: %v, %d sent", err, x.n)
	}
	allowed[1] = false
	if err := run(1); !errors.As(err, &ns) || x.n != 1 {
		t.Fatalf("the mark was taken off: %v, %d sent", err, x.n)
	}
	allowed[1], broken = true, errors.New("disk full")
	if err := run(1); !errors.As(err, &ns) || x.n != 1 {
		t.Fatalf("not known: %v, %d sent", err, x.n)
	}
}

func TestRefusalOfAnUnmarkedRouter(t *testing.T) {
	d := &fleet.Device{Method: "ssh", Enabled: true, Status: "online"}
	if why := Refusal(d, false); why != NotMarked {
		t.Fatalf("%q", why)
	}
	d.WriteAllowed = true
	if why := Refusal(d, false); why != "" {
		t.Fatalf("%q", why)
	}
}
