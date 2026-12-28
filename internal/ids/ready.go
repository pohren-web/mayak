package ids

// Is a router's word enough for a block (queue 81)? Auto mode blocks what a
// trusted message told of (ADR-0008 "Trust", ADR-0011) and the router's own
// log bears out (confirm.go). What a router lacks for that is shown on the
// Security page before anybody switches auto mode on.

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"mayak/internal/fleet"
	"mayak/internal/routeros"
)

// What a router lacks (Lacks), in the order they are to be set right.
const (
	LackSNMP      = "snmp"          // polled over SNMP: its log cannot be read
	LackOffline   = "offline"       // did not answer its last poll
	LackSyslog    = "no-syslog"     // nothing came from it lately
	LackTrusted   = "not-trusted"   // what comes is not TCP from its management address, or not CEF
	LackVersion   = "old-routeros"  // RouterOS before 7.18 has no CEF: updated first
	LackLogin     = "no-login"      // trusted messages, but no login among them yet
	LackLogUnread = "log-unread"    // the last reading of its log failed
	LackLogAsked  = "log-not-asked" // its log was not read for heardLately
	LackOwn       = "own-unknown"   // its log shows no login of Mayak itself: under which address it sees Mayak is not known
	LackSource    = "not-a-source"  // added by an admin of some sites or an API key: nobody of all sites stands behind it
)

const (
	heardLately = 7 * 24 * time.Hour
	// heardBoth: a router that went back from the trusted way to another one
	// is told of after this long
	heardBoth = 24 * time.Hour
	heardSave = 10 * time.Minute
)

// cefSince: the first RouterOS that sends its log in CEF.
const cefSince = "7.18"

// Lacks: what router d still needs for a block to follow from its messages;
// empty: nothing.
func Lacks(d *fleet.Device, h fleet.Heard, now time.Time) []string {
	out := []string{}
	if !d.IDSSource {
		out = append(out, LackSource)
	}
	since := now.Add(-heardLately).UnixMilli()
	if d.Method == "snmp" {
		out = append(out, LackSNMP)
	} else if d.Status != "online" {
		out = append(out, LackOffline)
	}
	switch last := max(h.TrustedAt, h.OtherAt); {
	case last < since:
		out = append(out, LackSyslog)
	case h.TrustedAt < since || h.TrustedAt < last-heardBoth.Milliseconds():
		out = append(out, LackTrusted)
	case h.LoginAt < since:
		out = append(out, LackLogin)
	}
	if h.TrustedAt < since && d.RouterOS != nil {
		if v, _ := routeros.SplitVersion(*d.RouterOS); v != "" && v[0] >= '1' && v[0] <= '9' && routeros.CompareVersions(v, cefSince) < 0 {
			out = append(out, LackVersion)
		}
	}
	if d.Method != "snmp" {
		switch {
		case h.LogAt < since:
			out = append(out, LackLogAsked)
		case h.LogError != "":
			out = append(out, LackLogUnread)
		case h.OwnAt < now.Add(-learnedFor).UnixMilli():
			out = append(out, LackOwn)
		}
	}
	return out
}

// MeasuredHours: how many hours of the measurement router d was a part of: an
// attack on it would have been counted. 0 when it lacks something for that;
// being offline just now takes away nothing that was measured.
func MeasuredHours(m *Measured, lacks []string, h fleet.Heard) int {
	for _, l := range lacks {
		if l != LackOffline {
			return 0
		}
	}
	if m == nil || h.TrustedSince == 0 {
		return 0
	}
	return m.HoursSince(h.TrustedSince)
}

// noteHeard keeps how a message of the router came; written at most every
// heardSave for each kind, as every message passes here.
func (s *Service) noteHeard(ctx context.Context, device int64, at time.Time, trusted, login bool) {
	s.heardMu.Lock()
	defer s.heardMu.Unlock()
	if s.heard == nil {
		s.heard = map[int64]fleet.Heard{}
	}
	h, ms := s.heard[device], at.UnixMilli()
	due := func(last *int64) int64 {
		if ms-*last < heardSave.Milliseconds() {
			return 0
		}
		*last = ms
		return ms
	}
	var t, o, l int64
	if trusted {
		t = due(&h.TrustedAt)
	} else {
		o = due(&h.OtherAt)
	}
	if login {
		l = due(&h.LoginAt)
	}
	if t == 0 && o == 0 && l == 0 {
		return
	}
	if err := s.Store.SaveHeard(ctx, device, t, o, l); err != nil {
		slog.Warn("ids: how a router's syslog came was not stored", "err", err)
		return // the next message tries again
	}
	s.heard[device] = h
}

// errOffline: not asked, so nothing is known of its log.
var errOffline = errors.New("offline at its last poll")

// noteLogRead keeps how reading a router's log went.
func (s *Service) noteLogRead(ctx context.Context, device int64, at time.Time, err error) {
	if errors.Is(err, errOffline) || ctx.Err() != nil { // not the router's doing
		return
	}
	failed := ""
	if err != nil {
		failed = err.Error()
	}
	if err := s.Store.SaveLogRead(ctx, device, at.UnixMilli(), failed); err != nil {
		slog.Warn("ids: how a router's log was read was not stored", "err", err)
	}
}

// AskLog reads the router's own log now (at most once per LogEvery): the
// logins in it.
func (s *Service) AskLog(ctx context.Context, device int64) ([]routeros.LoginRecord, error) {
	list, _, err := s.loginsOf(ctx, device, time.Now())
	return list, err
}
