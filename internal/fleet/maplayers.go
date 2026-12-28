package fleet

// The layers of the network map (SPEC M12, queue 206): which VLANs a port
// carries, the channels and clients of a radio, how warm a device is and
// whether its RouterOS is old. All of it is what the polls stored; no router
// is asked. Numbers only: nobody's address or name is in it.

import (
	"context"
	"encoding/json"
	"math"
	"sort"

	"mayak/internal/auth"
)

const (
	manyVLANs  = 200 // a port with more of them is told as one that carries all
	weakSignal = -70 // dBm, as on the page Wi-Fi
)

type LayerPort struct {
	Role string `json:"role"` // access | trunk | hybrid
	IDs  []int  `json:"ids,omitempty"`
	All  bool   `json:"all,omitempty"`
}

type LayerRadio struct {
	Name      string `json:"name"`
	Band      string `json:"band,omitempty"`
	Frequency string `json:"frequency,omitempty"`
}

type LayerDevice struct {
	Ports       map[string]LayerPort `json:"ports,omitempty"`
	Radios      []LayerRadio         `json:"radios,omitempty"`
	Clients     int                  `json:"clients,omitempty"`
	Weak        int                  `json:"weak,omitempty"` // of the clients: with a weak signal
	Temperature *int                 `json:"temperature,omitempty"`
	RouterOS    string               `json:"routeros,omitempty"`
	Latest      string               `json:"latest,omitempty"` // the release it could have; "": it has it, or not known
	Firmware    bool                 `json:"firmware,omitempty"`

	Channel                          string  `json:"-"`
	FirmwareCurrent, FirmwareUpgrade *string `json:"-"`
}

type LayerVLAN struct {
	ID   int    `json:"id"`
	Name string `json:"name,omitempty"`
}

type MapLayers struct {
	VLANs   []LayerVLAN             `json:"vlans"`
	Devices map[string]*LayerDevice `json:"devices"` // by the key of the node
}

// MapLayers of a view for u, as Topology takes it.
func (s *Store) MapLayers(ctx context.Context, u *auth.User, siteID *int64, none bool) (*MapLayers, error) {
	where, args := u.DeviceFilter("d")
	switch {
	case siteID != nil:
		where, args = where+" AND d.site_id = ?", append(args, *siteID)
	case none:
		where += " AND d.site_id IS NULL"
	}
	out := &MapLayers{VLANs: []LayerVLAN{}, Devices: map[string]*LayerDevice{}}
	rows, err := s.DB.QueryContext(ctx, `SELECT d.id, d.status, d.temperature, COALESCE(d.routeros, ''), COALESCE(NULLIF(d.update_channel, ''), d.channel, ''), d.firmware_current, d.firmware_upgrade, COALESCE(d.wifi, '')
		FROM devices d WHERE `+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var status, wifi string
		var temp *float64
		d := &LayerDevice{}
		if err := rows.Scan(&id, &status, &temp, &d.RouterOS, &d.Channel, &d.FirmwareCurrent, &d.FirmwareUpgrade, &wifi); err != nil {
			return nil, err
		}
		if temp != nil && status == "online" {
			v := int(math.Round(*temp))
			d.Temperature = &v
		}
		var w WiFiSnap
		if wifi != "" && json.Unmarshal([]byte(wifi), &w) == nil {
			d.wifi(&w)
		}
		out.Devices[devKey(id)] = d
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	irows, err := s.DB.QueryContext(ctx, `SELECT i.device_id, i.name, COALESCE(i.type, ''), COALESCE(i.vlan_role, ''), COALESCE(i.vlan_ids, '[]')
		FROM interfaces i JOIN devices d ON d.id = i.device_id WHERE i.vlan_ids IS NOT NULL AND `+where+` ORDER BY i.device_id, i.name`, args...)
	if err != nil {
		return nil, err
	}
	defer irows.Close()
	names := map[int]string{}
	for irows.Next() {
		var id int64
		var name, typ, role, list string
		if err := irows.Scan(&id, &name, &typ, &role, &list); err != nil {
			return nil, err
		}
		var ids []int
		if json.Unmarshal([]byte(list), &ids) != nil || len(ids) == 0 {
			continue
		}
		if typ == "vlan" { // the router's own address in it: it gives the VLAN a name
			if names[ids[0]] == "" {
				names[ids[0]] = name
			}
			continue
		}
		d := out.Devices[devKey(id)]
		if d == nil || role == "" || typ == "bridge" { // the bridge itself is no port a cable is in
			continue
		}
		if d.Ports == nil {
			d.Ports = map[string]LayerPort{}
		}
		if len(ids) > manyVLANs {
			d.Ports[name] = LayerPort{Role: role, All: true}
			continue
		}
		d.Ports[name] = LayerPort{Role: role, IDs: ids}
		for _, v := range ids {
			if _, ok := names[v]; !ok {
				names[v] = ""
			}
		}
	}
	for id, name := range names {
		out.VLANs = append(out.VLANs, LayerVLAN{id, name})
	}
	sort.Slice(out.VLANs, func(i, j int) bool { return out.VLANs[i].ID < out.VLANs[j].ID })
	return out, irows.Err()
}

// wifi: the radios that work and who is on them. A client of a CAPsMAN is on
// another access point, so it is not counted here.
func (d *LayerDevice) wifi(w *WiFiSnap) {
	for _, i := range w.Interfaces {
		if i.Running && !i.Disabled && i.Master == "" {
			d.Radios = append(d.Radios, LayerRadio{i.Name, i.Band, i.Frequency})
		}
	}
	for _, c := range w.Clients {
		if c.CAPsMAN {
			continue
		}
		d.Clients++
		if c.Signal != nil && *c.Signal < weakSignal {
			d.Weak++
		}
	}
}
