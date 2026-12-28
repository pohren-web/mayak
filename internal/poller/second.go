package poller

// The second address of a device (SPEC M17.8). A router reached through two
// providers has two addresses; the poller polls it at one and:
//
//   - on the first, when it does not answer there (offline — not a refused
//     account or another key), asks at the second at once and stays there if
//     it answers as the same router;
//   - on the second, asks at the first again every few minutes (and at once
//     when the second stops answering), and goes back when it answers;
//   - on the first, checks the second every few minutes, so a second address
//     that would not work is known before it is needed (an alert).
//
// The second address is sent no password before the router there showed the
// pinned identity: in live mode it is tried only once the SSH host key (REST:
// the certificate) is pinned, which the SSH and TLS handshakes check before
// any credential goes out; never trusted on first use there. A router that
// presents another key or serial at the second address is not polled there,
// and nothing it presented is offered for acceptance.

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"mayak/internal/fleet"
)

// secondPolls: the address not polled is tried every this many polls while
// the device answers where it is (5 minutes at the default interval).
const secondPolls = 5

func (p *Poller) secondEvery(t fleet.Target) time.Duration {
	if every := secondPolls * p.interval(t); every > 0 {
		return every
	}
	return secondPolls * time.Minute
}

// secondState: when the first address was last tried while on the second
// (only in memory: after a restart the first is tried at the first poll).
type secondState struct {
	mu   sync.Mutex
	back map[int64]time.Time
}

func (s *secondState) due(id int64, now time.Time, every time.Duration) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.back == nil {
		s.back = map[int64]time.Time{}
	}
	if now.Sub(s.back[id]) < every {
		return false
	}
	s.back[id] = now
	return true
}

// errUnpinnedSecond: the live provider never trusts a key on first use at the
// second address, whoever asks (a poll, a command, a backup, a read).
var errUnpinnedSecond = errors.New("at the second address, but the router's identity is not pinned: not contacted (SPEC M17.8)")

func unpinnedSecond(t fleet.Target) bool {
	if !t.OnSecond {
		return false
	}
	if t.Method == "rest" {
		return t.TLSCert == ""
	}
	return t.SSHHostKey == ""
}

// secondUsable: may the second address be tried, and if not, why.
func (p *Poller) secondUsable(t fleet.Target) (bool, string) {
	if !p.Live { // the simulator contacts nothing
		return true, ""
	}
	pinned := t.SSHHostKey != ""
	if t.Method == "rest" {
		pinned = t.TLSCert != ""
	}
	if !pinned {
		return false, "not tried yet: the router's identity is pinned at its first contact on the first address"
	}
	return true, ""
}

// answered: the router answered and is the pinned one.
func answered(s fleet.Snapshot) bool { return s.Status == "online" }

func (p *Poller) second(ctx context.Context, t fleet.Target, snap fleet.Snapshot) (fleet.Snapshot, fleet.Target) {
	if t.Second == "" {
		return snap, t
	}
	now := time.Now()
	every := p.secondEvery(t)
	checkDue := now.Sub(t.SecondChecked) >= every
	usable, why := p.secondUsable(t)
	if !t.OnSecond {
		switch {
		case !usable: // not checked yet: no alert for a device just added
			slog.Debug("second address not tried", "device", t.ID, "why", why)
		case snap.Status == "offline": // the first does not answer: the second at once
			alt := p.probe(ctx, t.At(t.Second))
			if answered(alt) {
				p.recordSecond(ctx, t, fleet.SecondCheck{Active: true, Checked: true, OK: true})
				p.switched(t, "second", t.Second, snap.Error)
				return alt, t.At(t.Second)
			}
			p.recordSecond(ctx, t, fleet.SecondCheck{Checked: true, Error: secondError(alt)})
		case checkDue:
			alt := p.probe(ctx, t.At(t.Second))
			p.recordSecond(ctx, t, fleet.SecondCheck{Checked: true, OK: answered(alt), Error: secondError(alt)})
		}
		return snap, t
	}
	// on the second: back to the first when it answers again
	if !answered(snap) || p.seconds.due(t.ID, now, every) {
		back := p.probe(ctx, t.At(t.First))
		if answered(back) {
			p.recordSecond(ctx, t, fleet.SecondCheck{Checked: true, OK: answered(snap), Error: secondError(snap)})
			p.switched(t, "first", t.First, "")
			return back, t.At(t.First)
		}
	}
	if checkDue || !answered(snap) {
		p.recordSecond(ctx, t, fleet.SecondCheck{Active: true, Checked: true, OK: answered(snap), Error: secondError(snap)})
	}
	if !answered(snap) && snap.Status != "offline" {
		// another key, account or router at the second address: the device
		// is not reached; nothing seen there is stored as its identity
		snap = fleet.Snapshot{Status: "offline", Error: "at the second address: " + secondError(snap)}
	}
	return snap, t
}

func secondError(s fleet.Snapshot) string {
	if answered(s) {
		return ""
	}
	if s.Error != "" {
		return s.Status + ": " + s.Error
	}
	return s.Status
}

// recordSecond stores a check and tells a change of the second address's
// state: "down" when it stops answering (or never did), "up" when it answers
// again.
func (p *Poller) recordSecond(ctx context.Context, t fleet.Target, c fleet.SecondCheck) {
	stored, err := p.Store.RecordSecond(ctx, t, c)
	if err != nil || !stored || !c.Checked || p.Pub == nil {
		return
	}
	prev := t.SecondOK
	state := ""
	switch {
	case !c.OK && (prev == nil || *prev):
		state = "down"
	case c.OK && prev != nil && !*prev:
		state = "up"
	}
	if state != "" {
		p.Pub.Publish(Event{SiteID: t.SiteID, Payload: map[string]any{"type": "second-address", "deviceId": t.ID, "state": state,
			"address": t.Second, "error": c.Error}})
	}
}

// switched tells that the device is polled at the other address now.
func (p *Poller) switched(t fleet.Target, to, address, why string) {
	if p.Pub == nil {
		return
	}
	p.Pub.Publish(Event{SiteID: t.SiteID, Payload: map[string]any{"type": "second-address", "deviceId": t.ID, "state": to,
		"address": address, "error": why}})
}
