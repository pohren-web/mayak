package poller

import (
	"context"
	"errors"
	"testing"
	"time"
)

// A table that hangs must not hold the session of the polls until a poll
// waiting for it gives up and calls the router offline.
func TestMapLetsTheSessionGo(t *testing.T) {
	if mapCommand > 15*time.Second {
		t.Errorf("%v: a poll waits 30 s for all of its own commands", mapCommand)
	}
	var asked []string
	run := letGo(context.Background(), 20*time.Millisecond, func(ctx context.Context, cmd string) (string, error) {
		asked = append(asked, cmd)
		if cmd == "hangs" {
			<-ctx.Done()
			return "", ctx.Err()
		}
		if cmd == "refused" {
			return "", errors.New("refused")
		}
		return "ok", nil
	})
	for _, c := range []struct {
		cmd string
		ok  bool
	}{{"a", true}, {"refused", false}, {"b", true}, {"hangs", false}, {"c", false}} {
		if _, err := run(c.cmd); (err == nil) != c.ok {
			t.Errorf("%s: %v", c.cmd, err)
		}
	}
	if len(asked) != 4 {
		t.Errorf("asked after one hung: %v", asked)
	}
}
