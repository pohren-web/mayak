package ops

import (
	"errors"
	"fmt"
	"testing"

	"mayak/internal/poller"
)

func TestSafetyStop(t *testing.T) {
	for _, c := range []struct {
		s             Safety
		failed, total int
		want          bool
	}{
		{Safety{StopAfter: 1}, 0, 10, false},
		{Safety{StopAfter: 1}, 1, 10, true},
		{Safety{StopAfter: 3}, 2, 10, false},
		{Safety{StopAfter: 3}, 3, 10, true},
		{Safety{}, 9, 10, false}, // no limits: the run goes to the end
		{Safety{StopPercent: 50}, 1, 4, false},
		{Safety{StopPercent: 50}, 2, 4, true},
		{Safety{StopPercent: 10}, 1, 30, false}, // 3.3 %
		{Safety{StopPercent: 10}, 3, 30, true},
		{Safety{StopAfter: 5, StopPercent: 20}, 2, 10, true}, // whichever comes first
	} {
		if got := c.s.Stopped(c.failed, c.total); got != c.want {
			t.Errorf("%+v, %d of %d failed: %v, want %v", c.s, c.failed, c.total, got, c.want)
		}
	}
}

// REVIEW R7: a bulk run always has a limit, and a router that cannot be
// reached or is cut off during the command stops a run of several devices
// at once.
func TestSafetyNeedsALimit(t *testing.T) {
	for _, c := range []struct {
		s    Safety
		want bool
	}{
		{Safety{}, false},
		{Safety{CheckReachable: true}, false},
		{Safety{StopAfter: 1}, true},
		{Safety{StopPercent: 1}, true},
		{Safety{StopAfter: 0, StopPercent: 100}, true},
	} {
		if got := c.s.Limited(); got != c.want {
			t.Errorf("%+v: limited %v, want %v", c.s, got, c.want)
		}
	}
}

func TestLostDeviceStopsTheRun(t *testing.T) {
	notSent := &poller.NotSentError{Reason: "timeout"}
	for _, c := range []struct {
		err   error
		total int
		want  string
	}{
		{nil, 5, ""},
		{&poller.CommandError{Line: "bad command name x"}, 5, ""}, // the router answered: counts against the limits only
		{notSent, 5, "r1 could not take the command: timeout"},
		{fmt.Errorf("wrapped: %w", notSent), 5, "r1 could not take the command: timeout"},
		{poller.ErrLost, 5, "r1 was cut off during the command"},
		{fmt.Errorf("no answer in time: %w", poller.ErrLost), 2, "r1 was cut off during the command"},
		{poller.ErrLost, 1, ""}, // a run of one device: nothing left to protect
		{errors.New("other"), 5, ""},
	} {
		if got := lostDevice(c.err, "r1", c.total); got != c.want {
			t.Errorf("%v of %d: %q, want %q", c.err, c.total, got, c.want)
		}
	}
}

// REVIEW R12: the activity log never carries a command's text.
func TestLogDetailKeepsTheCommandOut(t *testing.T) {
	cmd := Job{Kind: "commands", Command: "/user set admin password=Not-In-The-Log-1\n:put ok", As: poller.Cred{Username: "ops", Password: "x"}}
	if got, want := logDetail(cmd), "a command of 2 line(s), kept with the run only (as ops)"; got != want {
		t.Errorf("commands: %q, want %q", got, want)
	}
	up := Job{Kind: "upgrade", Command: "upgrade RouterOS to the latest of its channel (backup first)\nr1: 7.23 → 7.24 (stable)"}
	if got, want := logDetail(up), "upgrade RouterOS to the latest of its channel (backup first) …"; got != want {
		t.Errorf("upgrade: %q, want %q", got, want)
	}
}

// REVIEW R20: a run of several devices never goes on without a limit, even
// when it was stored with none (an upgrade schedule made before the API
// refused stopAfter 0).
func TestLimitForSeveralDevices(t *testing.T) {
	for _, c := range []struct {
		s    Safety
		n    int
		want Safety
	}{
		{Safety{}, 1, Safety{}},
		{Safety{}, 2, Safety{StopAfter: 1}},
		{Safety{CheckReachable: true}, 5, Safety{StopAfter: 1, CheckReachable: true}},
		{Safety{StopAfter: 3}, 5, Safety{StopAfter: 3}},
		{Safety{StopPercent: 50}, 5, Safety{StopPercent: 50}},
	} {
		if got := limitFor(c.s, c.n); got != c.want {
			t.Errorf("%+v of %d: %+v, want %+v", c.s, c.n, got, c.want)
		}
	}
}
