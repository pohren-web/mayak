package api

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"mayak/internal/poller"
)

// REVIEW R14: only a connection closed by the router reads as "rebooting";
// no answer in time is a reboot sent but not confirmed, and anything that
// never reached the router is a failure.
func TestRebootOutcome(t *testing.T) {
	for _, c := range []struct {
		err, ctxErr error
		want        rebootResult
	}{
		{nil, nil, rebootSent},
		{poller.ErrLost, nil, rebootSent},
		{fmt.Errorf("no answer in time: %w", poller.ErrLost), context.DeadlineExceeded, rebootUnconfirmed},
		{poller.ErrLost, context.DeadlineExceeded, rebootUnconfirmed}, // REST: the request timed out
		{&poller.NotSentError{Reason: "timeout"}, context.DeadlineExceeded, rebootFailed},
		{&poller.CommandError{Line: "not enough permissions"}, nil, rebootFailed},
		{errors.New("other"), nil, rebootFailed},
	} {
		if got := rebootOutcome(c.err, c.ctxErr); got != c.want {
			t.Errorf("%v (context: %v): %v, want %v", c.err, c.ctxErr, got, c.want)
		}
	}
}
