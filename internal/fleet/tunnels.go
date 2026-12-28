package fleet

// The tunnels of the whole fleet on one page (queue 71, SPEC M4.6, M4.7), as
// the polls stored them; which are watched is chosen for several at once.

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"

	"mayak/internal/auth"
)

// keepTimes gives each tunnel just read since when it is as it is and when
// it last went down, from the read before. A tunnel seen for the first time
// has neither: nobody knows how long it has been so.
func keepTimes(ctx context.Context, tx querier, deviceID int64, list []TunnelSnap, at int64) ([]TunnelSnap, error) {
	var raw sql.NullString
	if err := tx.QueryRowContext(ctx, "SELECT tunnels FROM router_state WHERE device_id=?", deviceID).Scan(&raw); err != nil {
		return nil, err
	}
	var before []TunnelSnap
	if raw.Valid {
		if err := json.Unmarshal([]byte(raw.String), &before); err != nil {
			return nil, err
		}
	}
	out := slices.Clone(list)
	for i := range out {
		x := &out[i]
		j := slices.IndexFunc(before, func(b TunnelSnap) bool { return b.ID == x.ID })
		if j < 0 {
			if err := meetTunnel(ctx, tx, deviceID, x.ID, at, x.Up); err != nil {
				return nil, err
			}
			continue
		}
		x.Since, x.LastDown = before[j].Since, before[j].LastDown
		if before[j].Up != x.Up {
			if err := noteTunnel(ctx, tx, deviceID, x.ID, at, x.Up); err != nil {
				return nil, err
			}
			x.Since = &at
			if !x.Up {
				x.LastDown = &at
			}
		}
	}
	return out, nil
}

// FleetTunnel: a tunnel and the device it is on.
type FleetTunnel struct {
	DeviceID int64   `json:"deviceId"`
	Device   string  `json:"device"`
	SiteID   *int64  `json:"siteId"`
	Site     *string `json:"site"`
	Status   string  `json:"status"` // of the device: not online, the tunnel is as it was last read
	ReadAt   int64   `json:"readAt"`
	Watched  bool    `json:"watched"`
	Gone     bool    `json:"gone"` // watched, but not on the router any more
	TunnelSnap
}

// FleetTunnels of the devices u sees that are not switched off.
func (s *Store) FleetTunnels(ctx context.Context, u *auth.User) ([]FleetTunnel, error) {
	where, args := u.DeviceFilter("d")
	rows, err := s.DB.QueryContext(ctx, `SELECT d.id, d.name, d.site_id, s.name, COALESCE(d.status,'unknown'), r.tunnels, r.tunnels_at, d.watched_tunnels
		FROM router_state r JOIN devices d ON d.id = r.device_id LEFT JOIN sites s ON s.id = d.site_id
		WHERE d.enabled=1 AND r.tunnels IS NOT NULL AND `+where+` ORDER BY d.name, d.id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []FleetTunnel{}
	for rows.Next() {
		var d FleetTunnel
		var raw string
		var watched sql.NullString
		if err := rows.Scan(&d.DeviceID, &d.Device, &d.SiteID, &d.Site, &d.Status, &raw, &d.ReadAt, &watched); err != nil {
			return nil, err
		}
		var list []TunnelSnap
		if err := json.Unmarshal([]byte(raw), &list); err != nil {
			return nil, err
		}
		ids := parseWatched(watched)
		for _, x := range list {
			t := d
			t.TunnelSnap, t.Watched = x, slices.Contains(ids, x.ID)
			ids = slices.DeleteFunc(ids, func(id string) bool { return id == x.ID })
			out = append(out, t)
		}
		for _, id := range ids {
			t := d
			t.TunnelSnap, t.Watched, t.Gone = TunnelSnap{ID: id, Name: id}, true, true
			out = append(out, t)
		}
	}
	return out, rows.Err()
}

// TunnelRef names a tunnel of the fleet.
type TunnelRef struct {
	DeviceID int64  `json:"deviceId"`
	ID       string `json:"id"`
}

// WatchChange: what is watched on a device now, by name.
type WatchChange struct {
	Device *Device
	Names  []string
}

// WatchFleetTunnels starts or stops watching these tunnels, all of them or -
// when one cannot be - none.
func (s *Store) WatchFleetTunnels(ctx context.Context, u *auth.User, refs []TunnelRef, on bool) ([]WatchChange, error) {
	type change struct {
		id    int64
		clean []string
	}
	var plan []change
	var out []WatchChange
	picked := map[int64][]string{}
	for _, r := range refs {
		picked[r.DeviceID] = append(picked[r.DeviceID], r.ID)
	}
	for id, tunnels := range picked {
		d, err := s.GetDevice(ctx, u, id)
		if err != nil {
			return nil, err
		}
		st, err := s.routerState(ctx, id)
		if err != nil {
			return nil, err
		}
		want := slices.DeleteFunc(slices.Clone(st.Watched), func(x string) bool { return slices.Contains(tunnels, x) })
		if on {
			want = append(slices.Clone(st.Watched), tunnels...)
		}
		clean, names, err := pickWatched(st, want)
		if err != nil {
			return nil, err
		}
		plan = append(plan, change{id, clean})
		out = append(out, WatchChange{d, names})
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	for _, c := range plan {
		if err := saveWatched(ctx, tx, c.id, c.clean); err != nil {
			return nil, err
		}
	}
	return out, tx.Commit()
}
