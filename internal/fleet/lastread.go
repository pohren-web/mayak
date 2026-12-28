package fleet

// What a router's last poll stored, for the first poll after a start of
// Mayak to be compared with (queue 95): every update is a stop, and what
// went down or came up meanwhile is told then, once.

import (
	"context"
	"database/sql"
	"encoding/json"
)

// LastRead of one router. A part never read is nil.
type LastRead struct {
	Uplinks []IfaceSnap // the interfaces that were uplinks
	BGP     []BGPSnap   // nil too when the router had no session: nobody can tell that from never read
	Tunnels map[string]bool
	Links   map[string]LinkProbe // the last probe of each uplink: State and Target
}

func (s *Store) LastRead(ctx context.Context, deviceID int64) (LastRead, error) {
	var out LastRead
	err := s.eachRow(ctx, func(scan func(...any) error) error {
		i := IfaceSnap{Uplink: true}
		var addrs sql.NullString
		if err := scan(&i.Name, &i.Speed, &i.Running, &i.Disabled, &i.Comment, &addrs); err != nil {
			return err
		}
		if addrs.Valid {
			if err := json.Unmarshal([]byte(addrs.String), &i.Addresses); err != nil {
				return err
			}
		}
		out.Uplinks = append(out.Uplinks, i)
		return nil
	}, `SELECT name, COALESCE(speed, ''), running, disabled, COALESCE(comment, ''), addresses FROM interfaces WHERE device_id=? AND uplink=1`, deviceID)
	if err != nil {
		return out, err
	}
	if out.BGP, err = s.bgpSessions(ctx, deviceID); err != nil {
		return out, err
	}
	var raw sql.NullString
	if err := s.DB.QueryRowContext(ctx, "SELECT tunnels FROM router_state WHERE device_id=?", deviceID).Scan(&raw); err != nil && err != sql.ErrNoRows {
		return out, err
	}
	if raw.Valid {
		var list []TunnelSnap
		if err := json.Unmarshal([]byte(raw.String), &list); err != nil {
			return out, err
		}
		out.Tunnels = make(map[string]bool, len(list))
		for _, x := range list {
			out.Tunnels[x.ID] = x.Up
		}
	}
	err = s.eachRow(ctx, func(scan func(...any) error) error {
		var name string
		var p LinkProbe
		if err := scan(&name, &p.State, &p.Target); err != nil {
			return err
		}
		if out.Links == nil {
			out.Links = map[string]LinkProbe{}
		}
		out.Links[name] = p
		return nil
	}, "SELECT iface, state, target FROM uplink_probes WHERE device_id=?", deviceID)
	return out, err
}

func (s *Store) bgpSessions(ctx context.Context, deviceID int64) ([]BGPSnap, error) {
	var out []BGPSnap
	err := s.eachRow(ctx, func(scan func(...any) error) error {
		var b BGPSnap
		if err := scan(&b.Name, &b.Instance, &b.RemoteAddress, &b.RemoteAS, &b.LocalAS, &b.Established, &b.Uptime, &b.LastStarted, &b.Prefixes); err != nil {
			return err
		}
		out = append(out, b)
		return nil
	}, `SELECT name, COALESCE(instance,''), COALESCE(remote_address,''), COALESCE(remote_as,''), COALESCE(local_as,''),
		established, COALESCE(uptime,''), COALESCE(last_started,''), prefixes FROM bgp_sessions WHERE device_id=? ORDER BY name`, deviceID)
	return out, err
}

func (s *Store) eachRow(ctx context.Context, row func(scan func(...any) error) error, query string, args ...any) error {
	rows, err := s.DB.QueryContext(ctx, query, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		if err := row(rows.Scan); err != nil {
			return err
		}
	}
	return rows.Err()
}
