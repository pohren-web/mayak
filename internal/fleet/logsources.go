package fleet

// Which routers send their log here (queue 61): the log digest, the log
// rules and the login-attack watch see only what a router sends, and one
// that stopped sending looks just like one where nothing happens.

import (
	"context"
	"time"

	"mayak/internal/auth"
)

// LogSource: when a device last sent a line of its own.
type LogSource struct {
	DeviceID int64   `json:"deviceId"`
	Device   string  `json:"device"`
	SiteID   *int64  `json:"siteId"`
	Site     *string `json:"site"`
	Status   string  `json:"status"`
	Enabled  bool    `json:"enabled"`
	FirstAt  *int64  `json:"firstAt"` // epoch ms; nil: never
	LastAt   *int64  `json:"lastAt"`
	// State: ok, silent (it used to send), never, or idle - not judged: the
	// device is disabled or not online, or the silence is not watched
	State string `json:"state"`
	// AckRef: what an acknowledgement of kind "log-silent" names: this silence,
	// not the next one
	AckRef string `json:"ackRef,omitempty"`
}

// LogSilence: from when on a silence counts. nil: no receiver.
type LogSilence struct {
	Hours     func() int // a live setting; 0 = off
	Listening time.Time  // since when the receiver runs
}

// silenceGrace: after a start the routers get this long to be heard: while
// Mayak was stopped nobody could be.
const silenceGrace = time.Hour

// Before: a device last heard before this is silent; false: nothing is judged.
func (l *LogSilence) Before(now time.Time) (time.Time, bool) {
	if l == nil || l.Hours() <= 0 || now.Sub(l.Listening) < silenceGrace {
		return time.Time{}, false
	}
	return now.Add(-time.Duration(l.Hours()) * time.Hour), true
}

// LogSources: every device the user sees, with its state.
func (s *Store) LogSources(ctx context.Context, u *auth.User, silence *LogSilence) ([]LogSource, error) {
	where, args := u.DeviceFilter("d")
	rows, err := s.DB.QueryContext(ctx, `SELECT d.id, d.name, d.site_id, s.name, d.status, d.enabled, l.first_at, l.last_at
		FROM devices d LEFT JOIN sites s ON s.id = d.site_id LEFT JOIN log_seen l ON l.device_id = d.id
		WHERE `+where+` ORDER BY d.name, d.id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	before, judged := silence.Before(now())
	out := []LogSource{}
	for rows.Next() {
		var x LogSource
		if err := rows.Scan(&x.DeviceID, &x.Device, &x.SiteID, &x.Site, &x.Status, &x.Enabled, &x.FirstAt, &x.LastAt); err != nil {
			return nil, err
		}
		switch {
		case x.LastAt == nil:
			x.State = "never"
		case !judged || !x.Enabled || x.Status != "online":
			x.State = "idle"
		case *x.LastAt < before.UnixMilli():
			x.State, x.AckRef = "silent", "since "+time.UnixMilli(*x.LastAt).UTC().Format("2006-01-02 15:04")+" UTC"
		default:
			x.State = "ok"
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

// SilentLogs: of LogSources, the ones that stopped sending.
func (s *Store) SilentLogs(ctx context.Context, u *auth.User, silence *LogSilence) ([]LogSource, error) {
	out := []LogSource{}
	if _, judged := silence.Before(now()); !judged {
		return out, nil
	}
	all, err := s.LogSources(ctx, u, silence)
	for _, x := range all {
		if x.State == "silent" {
			out = append(out, x)
		}
	}
	return out, err
}

// LogSilenceTold keeps that the webhooks are told of the silence since last;
// false: they were already.
func (s *Store) LogSilenceTold(ctx context.Context, device, last int64) (bool, error) {
	r, err := s.DB.ExecContext(ctx, "UPDATE log_seen SET told_at=? WHERE device_id=? AND told_at IS NOT ?", last, device, last)
	if err != nil {
		return false, err
	}
	n, err := r.RowsAffected()
	return n > 0, err
}

// HeardAgain: a device whose silence was told and that sends again.
type HeardAgain struct{ DeviceID, Since int64 }

// LogsHeardAgain returns them once.
func (s *Store) LogsHeardAgain(ctx context.Context) ([]HeardAgain, error) {
	var out []HeardAgain
	if err := s.eachRow(ctx, func(scan func(...any) error) error {
		var h HeardAgain
		if err := scan(&h.DeviceID, &h.Since); err != nil {
			return err
		}
		out = append(out, h)
		return nil
	}, "SELECT device_id, told_at FROM log_seen WHERE told_at IS NOT NULL AND last_at > told_at ORDER BY device_id"); err != nil {
		return nil, err
	}
	for _, h := range out {
		if _, err := s.DB.ExecContext(ctx, "UPDATE log_seen SET told_at=NULL WHERE device_id=? AND told_at=?", h.DeviceID, h.Since); err != nil {
			return nil, err
		}
	}
	return out, nil
}
