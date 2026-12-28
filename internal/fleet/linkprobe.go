package fleet

// The uplink probe (SPEC M16.3): besides "the interface runs", whether the
// provider answers and how well it carries: the router pings targets out of
// the uplink. The last probe of each uplink is kept as it was; every probe
// counts into the uplink's history (queue 92): loss, delay (RTT) and jitter.

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"mayak/internal/auth"
)

// LinkProbe: the last probe of one uplink. The delays are in ms.
type LinkProbe struct {
	State    string   `json:"state"` // answers | silent | unknown (the router could not ping: see error)
	Target   *string  `json:"target"`
	Sent     *int     `json:"sent"`
	Received *int     `json:"received"`
	RTT      *float64 `json:"rttMs"`    // the mean; nil: not told
	Jitter   *float64 `json:"jitterMs"` // the mean difference between two replies one after the other
	Error    *string  `json:"error"`
	At       string   `json:"at"` // UTC

	RTTMin, RTTMax *float64 `json:"-"`
	Pairs          int      `json:"-"` // of replies, what Jitter is the mean of
	Comment        string   `json:"-"` // the interface's, for who is told of it
}

// measured: did the probe tell how well the link carries.
func (p LinkProbe) measured() bool {
	return p.State == "answers" && p.Sent != nil && p.Received != nil && *p.Sent > 0
}

// RecordLinkProbe keeps the probe of iface on the device and adds it to the
// history: one row for itself, one for its hour. A probe the router could not
// make adds nothing.
func (s *Store) RecordLinkProbe(ctx context.Context, deviceID int64, iface string, p LinkProbe, at time.Time) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `INSERT INTO uplink_probes (device_id, iface, state, target, sent, received, rtt_ms, jitter_ms, error, at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (device_id, iface) DO UPDATE SET state=excluded.state, target=excluded.target, sent=excluded.sent,
		received=excluded.received, rtt_ms=excluded.rtt_ms, jitter_ms=excluded.jitter_ms, error=excluded.error, at=excluded.at`,
		deviceID, iface, p.State, p.Target, p.Sent, p.Received, p.RTT, p.Jitter, p.Error, at.UnixMilli()); err != nil {
		return err
	}
	if p.State == "silent" || p.measured() {
		var silent, sent, received, replies, pairs int
		var rtt, jitter float64
		if p.State == "silent" {
			silent = 1
		} else {
			sent, received = *p.Sent, *p.Received
			if p.RTT != nil {
				rtt, replies = *p.RTT*float64(received), received
			}
			if p.Jitter != nil {
				jitter, pairs = *p.Jitter*float64(p.Pairs), p.Pairs
			}
		}
		for hourly, ts := range []int64{at.UnixMilli(), hourOf(at)} {
			if _, err := tx.ExecContext(ctx, `INSERT INTO uplink_quality
				(device_id, iface, hourly, ts, probes, silent, sent, received, rtt_sum, rtt_n, rtt_min, rtt_max, jitter_sum, jitter_n)
				VALUES (?,?,?,?,1,?,?,?,?,?,?,?,?,?) ON CONFLICT (device_id, iface, hourly, ts) DO UPDATE SET
				probes = probes + 1, silent = silent + excluded.silent, sent = sent + excluded.sent, received = received + excluded.received,
				rtt_sum = rtt_sum + excluded.rtt_sum, rtt_n = rtt_n + excluded.rtt_n,
				rtt_min = MIN(COALESCE(rtt_min, excluded.rtt_min), COALESCE(excluded.rtt_min, rtt_min)),
				rtt_max = MAX(COALESCE(rtt_max, excluded.rtt_max), COALESCE(excluded.rtt_max, rtt_max)),
				jitter_sum = jitter_sum + excluded.jitter_sum, jitter_n = jitter_n + excluded.jitter_n`,
				deviceID, iface, hourly, ts, silent, sent, received, rtt, replies, p.RTTMin, p.RTTMax, jitter, pairs); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

// LinkProbeDays: how long the single probes are kept; the hours as long as
// the uplink's traffic (UplinkDays).
const LinkProbeDays = 7

// pruneLinkQuality drops what is older, in small writes.
func (s *Store) pruneLinkQuality(ctx context.Context) error {
	for hourly, days := range []int{LinkProbeDays, UplinkDays} {
		cutoff := now().Add(-time.Duration(days) * 24 * time.Hour).UnixMilli()
		var rest breather
		for {
			res, err := s.DB.ExecContext(ctx, `DELETE FROM uplink_quality WHERE (device_id, iface, hourly, ts) IN
				(SELECT device_id, iface, hourly, ts FROM uplink_quality WHERE hourly = ? AND ts < ? LIMIT 5000)`, hourly, cutoff)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n < 5000 {
				break
			}
			if err := rest.pause(ctx); err != nil {
				return err
			}
		}
	}
	return nil
}

// LinkQuality: how well an uplink carried over a span.
type LinkQuality struct {
	Probes int      `json:"probes"`
	Silent int      `json:"silent"`  // of them, those nobody answered
	Loss   *float64 `json:"lossPct"` // of the requests of the others; nil: none
	RTT    *float64 `json:"rttMs"`   // the mean
	RTTMin *float64 `json:"rttMinMs"`
	RTTMax *float64 `json:"rttMaxMs"`
	Jitter *float64 `json:"jitterMs"`
}

// LinkQualityPoint: one point of an uplink's chart.
type LinkQualityPoint struct {
	Ts string `json:"ts"` // the probe's time or the start of the hour or day, UTC
	LinkQuality
}

const linkQualitySums = `COALESCE(SUM(probes), 0), COALESCE(SUM(silent), 0), COALESCE(SUM(sent), 0), COALESCE(SUM(received), 0),
	COALESCE(SUM(rtt_sum), 0), COALESCE(SUM(rtt_n), 0), MIN(rtt_min), MAX(rtt_max), COALESCE(SUM(jitter_sum), 0), COALESCE(SUM(jitter_n), 0)`

func (q *LinkQuality) scan(scan func(...any) error, before ...any) error {
	var sent, received, replies, pairs int64
	var rtt, jitter float64
	if err := scan(append(before, &q.Probes, &q.Silent, &sent, &received, &rtt, &replies, &q.RTTMin, &q.RTTMax, &jitter, &pairs)...); err != nil {
		return err
	}
	mean := func(sum float64, n int64) *float64 {
		if n == 0 {
			return nil
		}
		v := sum / float64(n)
		return &v
	}
	q.Loss, q.RTT, q.Jitter = mean(100*float64(sent-received), sent), mean(rtt, replies), mean(jitter, pairs)
	return nil
}

// linkQuality: the uplink since then, by whole hours; nil: never probed.
func (s *Store) linkQuality(ctx context.Context, id int64, iface string, since time.Time) (*LinkQuality, error) {
	var q LinkQuality
	row := s.DB.QueryRowContext(ctx, "SELECT "+linkQualitySums+" FROM uplink_quality WHERE device_id=? AND iface=? AND hourly=1 AND ts >= ?", id, iface, spanStart(since))
	if err := q.scan(row.Scan); err != nil || q.Probes == 0 {
		return nil, err
	}
	return &q, nil
}

// LinkRanges: the spans of an uplink's chart; Step is a point's width (the
// chart draws longer holes as gaps).
var LinkRanges = map[string]struct {
	Span, Step time.Duration
}{
	"24h": {24 * time.Hour, 5 * time.Minute}, "7d": {7 * 24 * time.Hour, time.Hour},
	"30d": {30 * 24 * time.Hour, time.Hour}, "1y": {365 * 24 * time.Hour, 24 * time.Hour},
}

// LinkHistory: the points of an uplink's chart over a range of LinkRanges:
// single probes over a day, hours over a week or a month, days (UTC) over a
// year. The user must see the device.
func (s *Store) LinkHistory(ctx context.Context, u *auth.User, id int64, iface, rng string) ([]LinkQualityPoint, error) {
	r, ok := LinkRanges[rng]
	if !ok {
		return nil, fmt.Errorf("unknown range %q", rng)
	}
	if _, err := s.GetDevice(ctx, u, id); err != nil {
		return nil, err
	}
	hourly, bucket := 1, r.Step.Milliseconds()
	if r.Step < time.Hour {
		hourly, bucket = 0, 1
	}
	rows, err := s.DB.QueryContext(ctx, "SELECT ts / ?1 * ?1, "+linkQualitySums+` FROM uplink_quality
		WHERE device_id=?2 AND iface=?3 AND hourly=?4 AND ts >= ?5 GROUP BY 1 ORDER BY 1`,
		bucket, id, iface, hourly, now().Add(-r.Span).UnixMilli())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []LinkQualityPoint{}
	for rows.Next() {
		var p LinkQualityPoint
		var ts int64
		if err := p.scan(rows.Scan, &ts); err != nil {
			return nil, err
		}
		p.Ts = fmtMs(ts)
		out = append(out, p)
	}
	return out, rows.Err()
}

// linkProbes: the device's last probes by interface.
func (s *Store) linkProbes(ctx context.Context, deviceID int64) (map[string]*LinkProbe, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT iface, state, target, sent, received, rtt_ms, jitter_ms, error, at FROM uplink_probes WHERE device_id=?`, deviceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]*LinkProbe{}
	for rows.Next() {
		var iface string
		var p LinkProbe
		var target, errText sql.NullString
		var sent, received sql.NullInt64
		var at int64
		if err := rows.Scan(&iface, &p.State, &target, &sent, &received, &p.RTT, &p.Jitter, &errText, &at); err != nil {
			return nil, err
		}
		if target.Valid {
			p.Target = &target.String
		}
		if errText.Valid {
			p.Error = &errText.String
		}
		if sent.Valid {
			n := int(sent.Int64)
			p.Sent = &n
		}
		if received.Valid {
			n := int(received.Int64)
			p.Received = &n
		}
		p.At = time.UnixMilli(at).UTC().Format("2006-01-02 15:04:05")
		out[iface] = &p
	}
	return out, rows.Err()
}
