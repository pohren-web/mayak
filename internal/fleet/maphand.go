package fleet

// The network map corrected by hand (queue 114; ADR-0012): lines between two
// devices where Mayak sees no cable - a switch without a password, a radio
// bridge that says nothing of itself - and names used on the map only. What
// was drawn is always told from what was seen, is not remembered as a cable,
// and gives way to the cable once Mayak sees one between the two.

import (
	"context"
	"slices"
	"strconv"
	"strings"

	"mayak/internal/auth"
)

// MapLine: a line drawn by hand between two devices.
type MapLine struct {
	ID    int64  `json:"id"`
	A     string `json:"a"` // "d:<id>"
	B     string `json:"b"`
	APort string `json:"aPort"`
	BPort string `json:"bPort"`
	Note  string `json:"note"`
}

// maxLines between two devices: more is a mistake.
const maxLines = 8

func (s *Store) mapLines(ctx context.Context, where string, args ...any) ([]MapLine, error) {
	rows, err := s.DB.QueryContext(ctx, "SELECT id, a_id, b_id, a_port, b_port, note FROM map_lines WHERE "+where+" ORDER BY id", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []MapLine
	for rows.Next() {
		var l MapLine
		var a, b int64
		if err := rows.Scan(&l.ID, &a, &b, &l.APort, &l.BPort, &l.Note); err != nil {
			return nil, err
		}
		l.A, l.B = devKey(a), devKey(b)
		out = append(out, l)
	}
	return out, rows.Err()
}

// byHand adds to a map what people drew and named. devs: the devices u sees;
// a line to any other is not told.
func (s *Store) byHand(ctx context.Context, top *Topology, devs map[int64]*topoDev) error {
	lines, err := s.mapLines(ctx, "1")
	if err != nil {
		return err
	}
	at := map[string]int{}
	for i, n := range top.Nodes {
		at[n.Key] = i
	}
	inside := func(key string) bool { i, ok := at[key]; return ok && !top.Nodes[i].Outside }
	links := map[[2]string]int{}
	for i, l := range top.Links {
		links[pairOf(l.A, l.B)] = i
	}
	drawn := map[[2]string]bool{}
	var since map[int64]int64
	for _, l := range lines {
		a, _ := devOf(l.A)
		b, _ := devOf(l.B)
		if devs[a] == nil || devs[b] == nil || !inside(l.A) && !inside(l.B) {
			continue
		}
		pair := pairOf(l.A, l.B)
		i, linked := links[pair]
		if linked && !drawn[pair] {
			top.Covered = append(top.Covered, l)
			continue
		}
		for _, d := range []*topoDev{devs[a], devs[b]} {
			if _, ok := at[d.node.Key]; !ok {
				n := d.node
				n.Outside = true
				at[n.Key] = len(top.Nodes)
				top.Nodes = append(top.Nodes, n)
			}
		}
		if !linked {
			i = len(top.Links)
			top.Links = append(top.Links, TopoLink{A: pair[0], B: pair[1]})
			links[pair], drawn[pair] = i, true
		}
		p := TopoPort{A: l.APort, B: l.BPort, Hand: l.ID, Note: l.Note}
		if pair[0] != l.A {
			p.A, p.B = p.B, p.A
		}
		link := &top.Links[i]
		link.fill(devs, &p)
		if p.Down {
			if since == nil {
				if since, err = s.offlineSince(ctx); err != nil {
					return err
				}
			}
			for _, d := range []int64{a, b} {
				if v := since[d]; v != 0 && devs[d].node.Status == "offline" && (p.Since == 0 || v < p.Since) {
					p.Since = v
				}
			}
		}
		link.Ports = append(link.Ports, p)
		link.Cables = len(link.Ports)
		// a port that leads to a device leads to no provider
		top.Providers = slices.DeleteFunc(top.Providers, func(x TopoProvider) bool {
			return x.Device == l.A && x.Port == l.APort || x.Device == l.B && x.Port == l.BPort
		})
	}
	rows, err := s.DB.QueryContext(ctx, "SELECT device_id, iface, name FROM map_node_names")
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var iface, name string
		if err := rows.Scan(&id, &iface, &name); err != nil {
			return err
		}
		if i, ok := at[mapNameKey(id, iface)]; ok {
			top.Nodes[i].Own = name
		}
	}
	return rows.Err()
}

func mapNameKey(device int64, iface string) string {
	if iface == "" {
		return devKey(device)
	}
	return "s:" + strconv.FormatInt(device, 10) + ":" + iface
}

// MapNamed takes the key of a node apart that can have a name of its own on
// the map: a device ("d:<id>") or an unmanaged switch ("s:<device>:<port>").
func MapNamed(key string) (device int64, iface string, ok bool) {
	if id, ok := devOf(key); ok && id > 0 {
		return id, "", true
	}
	rest, isWire := strings.CutPrefix(key, "s:")
	id, port, cut := strings.Cut(rest, ":")
	device, err := strconv.ParseInt(id, 10, 64)
	return device, port, isWire && cut && port != "" && err == nil && device > 0
}

// NameOnMap gives a node its name on the map; "": forget it.
func (s *Store) NameOnMap(ctx context.Context, device int64, iface, name string) error {
	if name == "" {
		_, err := s.DB.ExecContext(ctx, "DELETE FROM map_node_names WHERE device_id = ? AND iface = ?", device, iface)
		return err
	}
	_, err := s.DB.ExecContext(ctx, "INSERT INTO map_node_names (device_id, iface, name) VALUES (?,?,?) ON CONFLICT (device_id, iface) DO UPDATE SET name = excluded.name", device, iface, name)
	return err
}

// DrawLine keeps a line between two devices of u, unless Mayak sees a cable
// between them or the same line is there.
func (s *Store) DrawLine(ctx context.Context, u *auth.User, a, b int64, aPort, bPort, note string) (int64, error) {
	if a > b {
		a, b, aPort, bPort = b, a, bPort, aPort
	}
	top, err := s.Topology(ctx, u, nil, false, false)
	if err != nil {
		return 0, err
	}
	for _, l := range top.Links {
		if pairOf(l.A, l.B) == pairOf(devKey(a), devKey(b)) && slices.ContainsFunc(l.Ports, func(p TopoPort) bool { return p.Hand == 0 }) {
			return 0, fail(ErrConflict, "Mayak sees a cable between these two already")
		}
	}
	there, err := s.mapLines(ctx, "a_id = ? AND b_id = ?", a, b)
	if err != nil {
		return 0, err
	}
	if len(there) >= maxLines || slices.ContainsFunc(there, func(l MapLine) bool { return l.APort == aPort && l.BPort == bPort }) {
		return 0, fail(ErrConflict, "this line is drawn already")
	}
	res, err := s.DB.ExecContext(ctx, "INSERT INTO map_lines (a_id, b_id, a_port, b_port, note, created_at) VALUES (?,?,?,?,?,?)", a, b, aPort, bPort, note, now().UnixMilli())
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// EraseLine deletes a line; u must see both its devices.
func (s *Store) EraseLine(ctx context.Context, u *auth.User, id int64) (a, b *Device, err error) {
	list, err := s.mapLines(ctx, "id = ?", id)
	if err != nil {
		return nil, nil, err
	}
	if len(list) == 0 {
		return nil, nil, fail(ErrNotFound, "not found")
	}
	ends := [2]*Device{}
	for i, key := range []string{list[0].A, list[0].B} {
		d, _ := devOf(key)
		if ends[i], err = s.GetDevice(ctx, u, d); err != nil {
			return nil, nil, err
		}
	}
	_, err = s.DB.ExecContext(ctx, "DELETE FROM map_lines WHERE id = ?", id)
	return ends[0], ends[1], err
}
