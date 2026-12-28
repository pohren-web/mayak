package poller

// The login entries of a router's own log, read back for the login watch
// (queue 80): over the device's polling session, so without a login of its
// own; one fixed command that only reads.

import (
	"context"
	"errors"
	"sync"
	"time"

	"mayak/internal/fleet"
	"mayak/internal/routeros"
)

// LoginReader reads the logins a router wrote down itself.
type LoginReader interface {
	ReadLogins(ctx context.Context, t fleet.Target) ([]routeros.LoginRecord, error)
}

var errNoLogClock = errors.New("the router's log or its clock cannot be read")

// ReadLogins reads them from a live router (not a demo device, not SNMP).
func (l *Live) ReadLogins(ctx context.Context, t fleet.Target) ([]routeros.LoginRecord, error) {
	if IsDemo(t) {
		return nil, errors.New("demo device: never contacted in live mode")
	}
	if t.Method == "snmp" {
		return nil, errors.New("polled over SNMP: its log cannot be read")
	}
	if unpinnedSecond(t) {
		return nil, errUnpinnedSecond
	}
	as, err := l.proofOf(t)
	if err != nil {
		return nil, err
	}
	var list []routeros.LoginRecord
	ok := false
	if t.Method == "rest" {
		c := l.restClient(t, as)
		var rows []routeros.Record
		if err := c.Get(ctx, routeros.LoginLogPath, &rows); err != nil {
			return nil, err
		}
		// the clock after the log: an entry is never newer than it
		var clock routeros.Record
		if err := c.Get(ctx, "/system/clock", &clock); err != nil {
			return nil, err
		}
		list, ok = routeros.LoginsFromLog(clock, rows)
	} else {
		out, err := l.session(t, as).Run(ctx, routeros.LoginLogCommand)
		if err != nil {
			return nil, err
		}
		list, ok = routeros.LoginsFromLines(out)
	}
	if !ok {
		return nil, errNoLogClock
	}
	return list, nil
}

// MockLog is what the simulated routers have in their logs: the logins the
// syslog receiver heard from them (Hear). A router tagged sim-empty-log has
// written down none of it, as when somebody else sent the messages from its
// address; one tagged sim-no-log does not let its log be read.
type MockLog struct {
	mu   sync.Mutex
	logs map[int64][]heard
}

type heard struct {
	at time.Time
	routeros.LoginRecord
}

const mockLogLines = 1000 // as RouterOS keeps by default

// Hear adds one login of router device.
func (m *MockLog) Hear(device int64, at time.Time, r routeros.LoginRecord) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.logs == nil {
		m.logs = map[int64][]heard{}
	}
	list := append(m.logs[device], heard{at, r})
	m.logs[device] = list[max(len(list)-mockLogLines, 0):]
}

func (m Mock) ReadLogins(_ context.Context, t fleet.Target) ([]routeros.LoginRecord, error) {
	out := []routeros.LoginRecord{}
	if hasTag(t, "sim-no-log") {
		return nil, errors.New("not enough permissions (9)")
	}
	if m.Log == nil || hasTag(t, "sim-empty-log") {
		return out, nil
	}
	m.Log.mu.Lock()
	defer m.Log.mu.Unlock()
	for _, h := range m.Log.logs[t.ID] {
		h.Age = time.Since(h.at)
		out = append(out, h.LoginRecord)
	}
	return out, nil
}
