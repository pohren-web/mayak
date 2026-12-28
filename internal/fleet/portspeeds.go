package fleet

// Port speeds over the fleet (queue 41, SPEC M4.1/M16): the running ports
// that negotiated 10 or 100 Mbit/s — an old device, a bad cable or a port
// forced down — and the uplinks below their usual speed (the highest they ran
// at lately, uplink_speeds). Read-only, from what the polls stored.

import (
	"context"
	"database/sql"
	"regexp"
	"sort"
	"strconv"
	"time"

	"mayak/internal/auth"
)

// SlowMbps: a running port at this speed or below is listed as slow.
const SlowMbps = 100

// usualDays: the usual speed of an uplink is lowered once its highest speed
// was last seen this long ago (a provider that moved it to 100M for good).
const usualDays = 30

var rateRe = regexp.MustCompile(`^([0-9]+(?:\.[0-9]+)?)\s*([MG])(?:bps)?$`)

// RateMbps reads a port speed as RouterOS writes it ("100Mbps", "2.5Gbps")
// or as the simulator does ("1G", "100M"); 0 when it is not one.
func RateMbps(v string) float64 {
	m := rateRe.FindStringSubmatch(v)
	if m == nil {
		return 0
	}
	n, err := strconv.ParseFloat(m[1], 64)
	if err != nil {
		return 0
	}
	if m[2] == "G" {
		n *= 1000
	}
	return n
}

// recordUplinkSpeeds keeps the usual speed of each running uplink (in the
// poll's transaction).
func recordUplinkSpeeds(ctx context.Context, tx querier, deviceID int64, ifaces []IfaceSnap, at time.Time) error {
	ms := at.UnixMilli()
	for _, i := range ifaces {
		mbps := RateMbps(i.Speed)
		if !i.Uplink || !i.Running || i.Disabled || mbps <= 0 {
			continue
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO uplink_speeds (device_id, iface, best, best_mbps, seen_at) VALUES (?,?,?,?,?)
			ON CONFLICT(device_id, iface) DO UPDATE SET best=excluded.best, best_mbps=excluded.best_mbps, seen_at=excluded.seen_at
			WHERE excluded.best_mbps >= uplink_speeds.best_mbps OR uplink_speeds.seen_at < ?`,
			deviceID, i.Name, i.Speed, mbps, ms, ms-usualDays*24*int64(time.Hour/time.Millisecond)); err != nil {
			return err
		}
	}
	return nil
}

// PortSpeed is one port of the report.
type PortSpeed struct {
	DeviceID int64   `json:"deviceId"`
	Device   string  `json:"device"`
	SiteID   *int64  `json:"siteId"`
	Site     *string `json:"site"`
	Port     string  `json:"port"`
	Comment  *string `json:"comment"`
	Speed    string  `json:"speed"`
	Mbps     float64 `json:"mbps"`
	Uplink   bool    `json:"uplink"`
	Usual    *string `json:"usual"` // an uplink's usual speed, when it is faster than now
	Slow     bool    `json:"slow"`  // at SlowMbps or below
	// AckRef: what an acknowledgement of kind "uplink-speed" names (queue 45):
	// the port and its speed now, so another speed raises it again; "" for a
	// port that is not an uplink below its usual speed.
	AckRef string `json:"ackRef,omitempty"`
}

// PortSpeeds lists, for the online devices u sees, the running ports at
// SlowMbps or below and the uplinks below their usual speed; slowest first.
func (s *Store) PortSpeeds(ctx context.Context, u *auth.User) ([]PortSpeed, error) {
	where, args := "1", []any(nil)
	if u != nil {
		where, args = u.DeviceFilter("d")
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT d.id, d.name, d.site_id, st.name, i.name, i.comment, i.speed, i.uplink, us.best, us.best_mbps
		FROM interfaces i JOIN devices d ON d.id = i.device_id
		LEFT JOIN sites st ON st.id = d.site_id
		LEFT JOIN uplink_speeds us ON us.device_id = i.device_id AND us.iface = i.name AND i.uplink = 1
		WHERE i.running = 1 AND COALESCE(i.disabled, 0) = 0 AND COALESCE(i.speed, '') <> '' AND d.status = 'online' AND `+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PortSpeed{}
	for rows.Next() {
		var p PortSpeed
		var best sql.NullString
		var bestMbps sql.NullFloat64
		if err := rows.Scan(&p.DeviceID, &p.Device, &p.SiteID, &p.Site, &p.Port, &p.Comment, &p.Speed, &p.Uplink, &best, &bestMbps); err != nil {
			return nil, err
		}
		p.Mbps = RateMbps(p.Speed)
		if p.Mbps <= 0 {
			continue
		}
		p.Slow = p.Mbps <= SlowMbps
		if p.Uplink && best.Valid && bestMbps.Float64 > p.Mbps {
			p.Usual = &best.String
			p.AckRef = p.Port + " at " + p.Speed
		}
		if p.Slow || p.Usual != nil {
			out = append(out, p)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	sort.SliceStable(out, func(a, b int) bool {
		if out[a].Uplink != out[b].Uplink {
			return out[a].Uplink // uplinks first: a provider link at 100M costs the whole site
		}
		if out[a].Mbps != out[b].Mbps {
			return out[a].Mbps < out[b].Mbps
		}
		if out[a].Device != out[b].Device {
			return out[a].Device < out[b].Device
		}
		return out[a].Port < out[b].Port
	})
	return out, nil
}

// SlowUplinks: of PortSpeeds, the uplinks below their usual speed (queue 45:
// the dashboard's "Needs attention" and the log digest).
func (s *Store) SlowUplinks(ctx context.Context, u *auth.User) ([]PortSpeed, error) {
	all, err := s.PortSpeeds(ctx, u)
	if err != nil {
		return nil, err
	}
	out := []PortSpeed{}
	for _, p := range all {
		if p.Usual != nil {
			out = append(out, p)
		}
	}
	return out, nil
}
