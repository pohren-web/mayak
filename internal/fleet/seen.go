package fleet

// What the polls already stored that helps to find a thing in the network
// (queue 74): the Wi-Fi clients, what discovery sees on each port, the MAC
// addresses of the devices themselves. Only of the devices u sees.

import (
	"context"
	"encoding/json"

	"mayak/internal/auth"
	"mayak/internal/locate"
)

// SeenByPolls fills one locate.Router per device u sees (without the tables
// read on demand).
func (s *Store) SeenByPolls(ctx context.Context, u *auth.User) (map[int64]*locate.Router, error) {
	where, args := u.DeviceFilter("d")
	out := map[int64]*locate.Router{}
	rows, err := s.DB.QueryContext(ctx, `SELECT d.id, d.name, s.name, COALESCE(d.wifi, '') FROM devices d LEFT JOIN sites s ON s.id = d.site_id WHERE `+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		r := &locate.Router{}
		var wifi string
		if err := rows.Scan(&r.DeviceID, &r.Name, &r.Site, &wifi); err != nil {
			return nil, err
		}
		var w WiFiSnap
		if wifi != "" && json.Unmarshal([]byte(wifi), &w) == nil {
			for _, c := range w.Clients {
				r.Stations = append(r.Stations, locate.Station{Interface: c.Interface, MAC: c.MAC, Address: c.IP, Name: c.Host, SSID: c.SSID, Signal: c.Signal, CAPsMAN: c.CAPsMAN})
			}
		}
		out[r.DeviceID] = r
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows, err = s.DB.QueryContext(ctx, `SELECT i.device_id, i.mac FROM interfaces i JOIN devices d ON d.id = i.device_id WHERE COALESCE(i.mac, '') <> '' AND `+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	owner := map[string]int64{}
	for rows.Next() {
		var id int64
		var mac string
		if err := rows.Scan(&id, &mac); err != nil {
			return nil, err
		}
		if r, m := out[id], locate.MAC(mac); r != nil && m != "" && m != "00:00:00:00:00:00" {
			r.Own = append(r.Own, m)
			owner[m] = id
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows, err = s.DB.QueryContext(ctx, `SELECT n.device_id, COALESCE(n.interface, ''), COALESCE(n.mac, ''), COALESCE(n.address, ''), COALESCE(n.identity, '')
		FROM device_neighbors n JOIN devices d ON d.id = n.device_id WHERE `+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var n locate.Neighbor
		if err := rows.Scan(&id, &n.Interface, &n.MAC, &n.Address, &n.Name); err != nil {
			return nil, err
		}
		if r := out[id]; r != nil {
			n.DeviceID = owner[locate.MAC(n.MAC)]
			r.Neighbors = append(r.Neighbors, n)
		}
	}
	return out, rows.Err()
}
