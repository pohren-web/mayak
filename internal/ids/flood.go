package ids

import (
	"cmp"
	"context"
	"fmt"
	"net/netip"
	"time"
)

// What unproven messages may do within an hour (audit D17, ADR-0008
// "Trust"). Anybody who can send UDP to the receiver can write "login failure
// ... from <any address>": 15 000 such messages made 3000 rows and 3000
// webhooks. So of the addresses whose failures did not come in trusted
// messages only the first ones of an hour are told one by one and listed;
// the rest is counted and told once, when the hour is over. A trusted
// detection is never held back by this.
const (
	floodTell  = 20   // told by a webhook one by one
	floodList  = 100  // listed (stored)
	floodTotal = 1000 // listed at the same time
)

// flood: the current hour of unproven detections.
type flood struct {
	start           time.Time
	told, listed    int
	untold, dropped int // not told one by one; of them not listed either
}

// Flood: how many addresses of the current hour were not told one by one and
// how many of them are not listed, and when that hour ends (zero: no flood).
func (s *Service) Flood() (untold, dropped int, until time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.hour.untold == 0 {
		return 0, 0, time.Time{}
	}
	return s.hour.untold, s.hour.dropped, s.hour.start.Add(time.Hour)
}

// unproven: one more address reached the threshold in messages that prove
// nothing; what may be done with it (s.mu held).
func (s *Service) unproven(ctx context.Context, at time.Time) (list, tell bool) {
	s.floodOver(ctx, at)
	if s.hour.start.IsZero() {
		s.hour.start = at
	}
	h := &s.hour
	if list = h.listed < floodList && s.unconfirmed() < floodTotal; list {
		h.listed++
	}
	if tell = list && h.told < floodTell; tell {
		h.told++
		return list, tell
	}
	h.untold++
	if !list {
		h.dropped++
	}
	if h.untold == 1 {
		s.Store.Log(ctx, nil, "ids-flood", "", fmt.Sprintf("more than %d addresses within an hour failed to log in too often by messages that prove nothing (a flood of forged syslog?): "+
			"the next ones are not told one by one, and from %d an hour not listed; their number follows. Confirmed addresses are listed and told as always", h.told, floodList))
	}
	return list, tell
}

// floodOver: the hour is over - what it held back is told in one message
// (s.mu held).
func (s *Service) floodOver(ctx context.Context, now time.Time) {
	if s.hour.start.IsZero() || now.Sub(s.hour.start) < time.Hour {
		return
	}
	h := s.hour
	s.hour = flood{}
	if h.untold == 0 {
		return
	}
	s.win.again() // one that was not listed and goes on may be listed now
	s.Store.Log(ctx, nil, "ids-flood", "", fmt.Sprintf("%d more addresses within the hour, not confirmed; %d of them not listed", h.untold, h.dropped))
	if s.OnFlood != nil {
		s.OnFlood(h.untold, h.dropped)
	}
}

// again: every address may trip once more.
func (w *Window) again() {
	w.mu.Lock()
	defer w.mu.Unlock()
	clear(w.tipped)
	clear(w.retry)
}

func (s *Service) unconfirmed() (n int) {
	for _, o := range s.active {
		if !o.Confirmed {
			n++
		}
	}
	return n
}

// maxSources: how many addresses a Window counts at a time. When a new one
// comes on top, one of a few picked at random goes: the one with the fewest
// failures, so a flood of addresses with one failure each does not push out
// those that keep trying.
const maxSources = 20000

// room makes place for one more address (w.mu held).
func (w *Window) room() {
	if len(w.hits) < cmp.Or(w.max, maxSources) {
		return
	}
	var victim netip.Addr
	n, fewest, found := 0, 0, false
	for ip, list := range w.hits { // Go starts a map at a random place
		if !found || len(list) < fewest {
			victim, fewest, found = ip, len(list), true
		}
		if n++; n == 16 {
			break
		}
	}
	delete(w.hits, victim)
	delete(w.tipped, victim)
	delete(w.retry, victim)
}
