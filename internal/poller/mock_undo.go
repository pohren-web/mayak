package poller

// The undo timer (queue 126, ADR-0013) on the simulator: the scripts of
// internal/routeros/undo.go are known by their first line. A simulated router
// takes back what was not confirmed by its deadline, or after a reboot, and
// answers again then.

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"mayak/internal/fleet"
	"mayak/internal/routeros"
)

type mockTimer struct {
	name, state, undo string
	armed, deadline   time.Time
}

var mockTimers = map[int64]*mockTimer{} // device -> its timer (mockState held)

var mockEpoch = time.Now() // "uptime" of the simulated routers in the answers of the timer

func mockUptime(at time.Time) int { return int(at.Sub(mockEpoch) / time.Second) }

// mockUndoDue runs what the router does by itself: called before anything else
// is asked of it.
func (m Mock) mockUndoDue(ctx context.Context, t fleet.Target) {
	mockState.Lock()
	x := mockTimers[t.ID]
	now := time.Now()
	due := x != nil && x.state != "returned" && x.state != "failed" &&
		(x.state == "now" || now.After(x.deadline) || mockState.bootedAt[t.ID].After(x.armed))
	if due && x.state == "ready" {
		delete(mockTimers, t.ID)
		due = false
	}
	if due {
		x.state = "returned"
		delete(mockState.cutUntil, t.ID)
	}
	mockState.Unlock()
	if !due {
		return
	}
	if _, err := m.runKnown(ctx, t, false, x.undo); err != nil {
		mockState.Lock()
		x.state = "failed"
		mockState.Unlock()
	}
}

// mockUndo answers a script of the undo timer; ok = it was one.
func (m Mock) mockUndo(ctx context.Context, t fleet.Target, readOnly bool, script string) (out string, err error, ok bool) {
	first, _, _ := strings.Cut(script, "\n")
	f := strings.Fields(first)
	if len(f) < 5 || strings.Join(f[:3], " ") != "# mayak undo" {
		return "", nil, false
	}
	verb, name := f[3], f[4]
	fail := func(what string) (string, error, bool) {
		return "", &CommandError{Line: what + " (:error; line 3)"}, true
	}
	mockState.Lock()
	x := mockTimers[t.ID]
	if x != nil && x.name != name && verb != "arm" {
		x = nil
	}
	switch verb {
	case "check":
		mockState.Unlock()
		return mockParse(script), nil, true
	case "arm":
		defer mockState.Unlock()
		if readOnly {
			return "", &CommandError{Line: "not enough permissions (9) (/system/scheduler/add; line 6)"}, true
		}
		if x != nil && x.state != "returned" && x.state != "failed" {
			return fail("another change waits for its confirmation on this router")
		}
		seconds, _ := strconv.Atoi(f[5])
		now := time.Now()
		mockTimers[t.ID] = &mockTimer{name: name, state: "ready", undo: parsed(parsed(script, "$ok"), ""), armed: now, deadline: now.Add(time.Duration(seconds) * time.Second)}
		return fmt.Sprintf("armed %d %d\r\n", mockUptime(now), mockUptime(now)+seconds), nil, true
	case "apply":
		if x == nil || x.state != "ready" {
			mockState.Unlock()
			return fail("the undo timer is not ready")
		}
		x.state = "armed"
		mockState.Unlock()
		out, err := m.runKnown(ctx, t, readOnly, parsed(script, ""))
		if err != nil {
			return out, err, true
		}
		mockState.Lock()
		defer mockState.Unlock()
		if x.state == "armed" {
			x.state = "applied"
		}
		if time.Now().Before(mockState.cutUntil[t.ID]) {
			return out, ErrLost, true // the change cut its own connection
		}
		return out, nil, true
	case "keep":
		defer mockState.Unlock()
		switch {
		case x == nil:
			return fail("the undo timer is gone")
		case x.state != "applied":
			return fail("the change is not confirmed in its state")
		}
		delete(mockTimers, t.ID)
		return "kept\r\n", nil, true
	case "now":
		defer mockState.Unlock()
		if x != nil && x.state == "ready" {
			delete(mockTimers, t.ID)
		} else if x != nil && (x.state == "armed" || x.state == "applied") {
			x.state = "now"
		}
		return "ok\r\n", nil, true
	case "look":
		defer mockState.Unlock()
		if x == nil {
			return "state\r\n", nil, true
		}
		return "state " + x.state + "\r\n", nil, true
	case "forget":
		defer mockState.Unlock()
		if x != nil && (x.state == "returned" || x.state == "failed") {
			delete(mockTimers, t.ID)
		}
		return "", nil, true
	}
	mockState.Unlock()
	return "", nil, false
}

// mockParse: how the simulator reads the two scripts of UndoCheck: a line that
// is no path and no ":" word is a bad command.
func mockParse(script string) string {
	var b strings.Builder
	for _, text := range routeros.Literals(script) {
		if text == "mayak-undo-between" {
			b.WriteString(text + "\r\n")
			continue
		}
		for n, l := range strings.Split(text, "\n") {
			if l = strings.TrimSpace(l); l != "" && !strings.ContainsAny(l[:1], "/:#") {
				word, _, _ := strings.Cut(l, " ")
				fmt.Fprintf(&b, "(<%%%% bad command name %s (line %d column 1) %s)", word, n+1, word)
				break
			}
		}
		b.WriteString("\r\n")
	}
	return b.String()
}

// parsed: the literal of a script after "[:parse ", or the one that holds with.
func parsed(script, with string) string {
	if with != "" {
		for _, l := range routeros.Literals(script) {
			if strings.Contains(l, with) {
				return l
			}
		}
		return ""
	}
	if _, rest, ok := strings.Cut(script, "[:parse "); ok {
		if l := routeros.Literals(rest); len(l) > 0 {
			return l[0]
		}
	}
	return ""
}

// runKnown: what is under a timer, a script known by its first line or plain lines.
func (m Mock) runKnown(ctx context.Context, t fleet.Target, readOnly bool, script string) (string, error) {
	if out, err, ok := mockWGEdit(t, readOnly, script); ok {
		return out, err
	}
	return m.run(ctx, t, readOnly, script)
}
