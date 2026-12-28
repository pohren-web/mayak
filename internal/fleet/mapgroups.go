package fleet

// Departments on the network map (queue 109): the things of a view by who
// uses them. Which one a thing is in is worked out when it is asked for, from
// what an admin said and from words in names and comments (netmap.GroupOf);
// only what was said is stored.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"sort"
	"strings"

	"mayak/internal/auth"
	"mayak/internal/netmap"
)

// MapGroup is a department as the page shows it. Counts: what is connected,
// by kind; no names, so a viewer may have them.
type MapGroup struct {
	ID      int64          `json:"id"` // 0: what is in no department
	Site    int64          `json:"site"`
	Name    string         `json:"name"`
	Words   []string       `json:"words"`
	Online  int            `json:"online"`
	Lost    int            `json:"lost"` // connected when their switch stopped to answer
	All     int            `json:"all"`  // with those that are switched off
	Unsure  int            `json:"unsure"`
	Kinds   []MapGroupKind `json:"kinds"`
	On      []MapGroupOn   `json:"on"`      // the devices its things hang on, most of them first
	Devices []int64        `json:"devices"` // said of all that is on them
}

type MapGroupKind struct {
	Kind   string `json:"kind"`
	Online int    `json:"online"`
	All    int    `json:"all"`
}

type MapGroupOn struct {
	DeviceID int64  `json:"deviceId"`
	Name     string `json:"name"`
	Status   string `json:"status"`
	N        int    `json:"n"`
}

// gear: what makes up the network and belongs to no department
func gear(kind string) bool { return kind == "ap" || kind == "switch" || kind == "router" }

// groupsOf: the departments of the sites of these devices.
func (s *Store) groupsOf(ctx context.Context, sites map[int64]bool) (map[int64][]netmap.Group, error) {
	out := map[int64][]netmap.Group{}
	rows, err := s.DB.QueryContext(ctx, "SELECT id, site_id, name, words FROM map_groups ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var g netmap.Group
		var site int64
		var words string
		if err := rows.Scan(&g.ID, &site, &g.Name, &words); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(words), &g.Words); err != nil {
			return nil, err
		}
		if sites[site] {
			out[site] = append(out[site], g)
		}
	}
	return out, rows.Err()
}

type portKey struct {
	device int64
	iface  string // "" = the whole device
}

// saidOf: what was said of ports and devices, and of MAC addresses in sites.
func (s *Store) saidOf(ctx context.Context) (map[portKey]int64, map[int64]map[string]int64, error) {
	ports, things := map[portKey]int64{}, map[int64]map[string]int64{}
	rows, err := s.DB.QueryContext(ctx, "SELECT device_id, 0, iface, '', group_id FROM map_group_ports UNION ALL SELECT 0, site_id, '', mac, group_id FROM map_group_things")
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var k portKey
		var site, group int64
		var mac string
		if err := rows.Scan(&k.device, &site, &k.iface, &mac, &group); err != nil {
			return nil, nil, err
		}
		if mac == "" {
			ports[k] = group
			continue
		}
		if things[site] == nil {
			things[site] = map[string]int64{}
		}
		things[site][mac] = group
	}
	return ports, things, rows.Err()
}

// placeInGroups puts the department on every thing of the devices, and gives
// the departments of their sites.
func (s *Store) placeInGroups(ctx context.Context, devices []MapDevice) (map[int64][]netmap.Group, map[portKey]int64, error) {
	sites := map[int64]bool{}
	for _, d := range devices {
		sites[d.Site] = true
	}
	groups, err := s.groupsOf(ctx, sites)
	if err != nil || len(groups) == 0 {
		return groups, nil, err
	}
	ports, things, err := s.saidOf(ctx)
	if err != nil {
		return nil, nil, err
	}
	for i := range devices {
		d := &devices[i]
		here := groups[d.Site]
		// of a device moved to another site what was said there does not hold
		said := func(id int64) int64 {
			if slices.ContainsFunc(here, func(g netmap.Group) bool { return g.ID == id }) {
				return id
			}
			return 0
		}
		for j := range d.Ports {
			p := &d.Ports[j]
			p.Group = said(ports[portKey{d.DeviceID, p.Port}])
			for k := range p.Things {
				t := &p.Things[k]
				if gear(t.Kind) {
					continue
				}
				x := netmap.GroupOf(here, said(things[d.Site][t.MAC]), p.Group, said(ports[portKey{device: d.DeviceID}]), p.Comment, t.Name, t.Host, t.Comment)
				t.Group, t.GroupBy, t.GroupUnsure = x.Group, x.By, x.Unsure
			}
		}
	}
	return groups, ports, nil
}

// MapGroups: the departments of a view with what is in them, and at the end
// what is in none. Without a department there is nothing but that.
func (s *Store) MapGroups(ctx context.Context, u *auth.User, siteID *int64, none bool) ([]MapGroup, error) {
	devices, err := s.MapThings(ctx, u, siteID, none)
	if err != nil {
		return nil, err
	}
	groups, ports, err := s.placeInGroups(ctx, devices)
	if err != nil {
		return nil, err
	}
	rest := &MapGroup{Words: []string{}}
	by := map[int64]*MapGroup{0: rest}
	out := []*MapGroup{}
	for site, list := range groups {
		for _, g := range list {
			by[g.ID] = &MapGroup{ID: g.ID, Site: site, Name: g.Name, Words: g.Words}
			out = append(out, by[g.ID])
		}
	}
	kinds := map[int64]map[string]*MapGroupKind{}
	for _, d := range devices {
		if g := by[ports[portKey{device: d.DeviceID}]]; g != nil && g.ID != 0 && g.Site == d.Site {
			g.Devices = append(g.Devices, d.DeviceID)
		}
		on := map[int64]int{}
		for _, p := range d.Ports {
			for _, t := range p.Things {
				if gear(t.Kind) {
					continue
				}
				g := by[t.Group]
				k := kinds[g.ID][t.Kind]
				if k == nil {
					if kinds[g.ID] == nil {
						kinds[g.ID] = map[string]*MapGroupKind{}
					}
					k = &MapGroupKind{Kind: t.Kind}
					kinds[g.ID][t.Kind] = k
				}
				g.All++
				k.All++
				on[g.ID]++
				if t.GroupUnsure {
					g.Unsure++
				}
				switch {
				case t.Lost:
					g.Lost++
				case t.Online:
					g.Online++
					k.Online++
				}
			}
		}
		for id, n := range on {
			by[id].On = append(by[id].On, MapGroupOn{DeviceID: d.DeviceID, Name: d.Name, Status: d.Status, N: n})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := strings.ToLower(out[i].Name), strings.ToLower(out[j].Name)
		if a != b {
			return a < b
		}
		return out[i].ID < out[j].ID
	})
	res := make([]MapGroup, 0, len(out)+1)
	for _, g := range append(out, rest) {
		for _, k := range netmap.Kinds {
			if x := kinds[g.ID][k]; x != nil {
				g.Kinds = append(g.Kinds, *x)
			}
		}
		if x := kinds[g.ID][""]; x != nil {
			g.Kinds = append(g.Kinds, *x)
		}
		sort.Slice(g.On, func(i, j int) bool {
			if g.On[i].N != g.On[j].N {
				return g.On[i].N > g.On[j].N
			}
			return g.On[i].Name < g.On[j].Name
		})
		if g.Kinds == nil {
			g.Kinds = []MapGroupKind{}
		}
		if g.On == nil {
			g.On = []MapGroupOn{}
		}
		if g.Devices == nil {
			g.Devices = []int64{}
		}
		res = append(res, *g)
	}
	return res, nil
}

// MapGroupNames: the departments of the sites of these devices, to choose from.
func (s *Store) MapGroupNames(ctx context.Context, devices []MapDevice) ([]MapGroupName, error) {
	sites := map[int64]bool{}
	for _, d := range devices {
		sites[d.Site] = true
	}
	groups, err := s.groupsOf(ctx, sites)
	if err != nil {
		return nil, err
	}
	out := []MapGroupName{}
	for site, list := range groups {
		for _, g := range list {
			out = append(out, MapGroupName{ID: g.ID, Site: site, Name: g.Name})
		}
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name) })
	return out, nil
}

type MapGroupName struct {
	ID   int64  `json:"id"`
	Site int64  `json:"site"`
	Name string `json:"name"`
}

const maxMapGroups = 200

// SaveMapGroup makes a department (id 0) or changes one.
func (s *Store) SaveMapGroup(ctx context.Context, id, site int64, name string, words []string) (int64, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, "SELECT id, name FROM map_groups WHERE site_id = ?", site)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var other int64
		var called string
		if err := rows.Scan(&other, &called); err != nil {
			return 0, err
		}
		n++
		if other != id && strings.EqualFold(called, name) {
			return 0, fail(ErrConflict, "a department with this name exists")
		}
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	if words == nil {
		words = []string{}
	}
	list, err := json.Marshal(words)
	if err != nil {
		return 0, err
	}
	if id != 0 {
		_, err = tx.ExecContext(ctx, "UPDATE map_groups SET name = ?, words = ? WHERE id = ?", name, string(list), id)
	} else {
		if n >= maxMapGroups {
			return 0, fail(ErrConflict, "too many departments")
		}
		var res sql.Result
		if res, err = tx.ExecContext(ctx, "INSERT INTO map_groups (site_id, name, words) VALUES (?,?,?)", site, name, string(list)); err == nil {
			id, err = res.LastInsertId()
		}
	}
	if err != nil {
		return 0, err
	}
	return id, tx.Commit()
}

// MapGroupSite: the site (0: none) and the name of a department u may see.
func (s *Store) MapGroupSite(ctx context.Context, u *auth.User, id int64) (int64, string, error) {
	var site int64
	var name string
	err := s.DB.QueryRowContext(ctx, "SELECT site_id, name FROM map_groups WHERE id = ?", id).Scan(&site, &name)
	if errors.Is(err, sql.ErrNoRows) || err == nil && (site == 0 && !u.SeesSiteless() || site != 0 && !u.CanAccessSite(&site)) {
		return 0, "", fail(ErrNotFound, "not found")
	}
	return site, name, err
}

// DeleteMapGroup forgets a department and what was said of its things.
func (s *Store) DeleteMapGroup(ctx context.Context, id int64) error {
	_, err := s.DB.ExecContext(ctx, "DELETE FROM map_groups WHERE id = ?", id)
	return err
}

// SayGroup: this thing (mac), else everything on this port, else on this
// device is of the department; 0: let Mayak tell.
func (s *Store) SayGroup(ctx context.Context, site, device int64, port, mac string, group int64) error {
	var err error
	switch {
	case mac != "" && group == 0:
		_, err = s.DB.ExecContext(ctx, "DELETE FROM map_group_things WHERE site_id = ? AND mac = ?", site, mac)
	case mac != "":
		_, err = s.DB.ExecContext(ctx, "INSERT INTO map_group_things (site_id, mac, group_id) VALUES (?,?,?) ON CONFLICT (site_id, mac) DO UPDATE SET group_id = excluded.group_id", site, mac, group)
	case group == 0:
		_, err = s.DB.ExecContext(ctx, "DELETE FROM map_group_ports WHERE device_id = ? AND iface = ?", device, port)
	default:
		_, err = s.DB.ExecContext(ctx, "INSERT INTO map_group_ports (device_id, iface, group_id) VALUES (?,?,?) ON CONFLICT (device_id, iface) DO UPDATE SET group_id = excluded.group_id", device, port, group)
	}
	return err
}
