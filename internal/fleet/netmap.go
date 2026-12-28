package fleet

// The network map's store (SPEC M12): what the reads of the switch tables
// say (internal/mapread reads, internal/netmap compares), and what of it a
// user sees. Things are kept for map.keep_days after they were last seen.

import (
	"context"
	"database/sql"
	"encoding/json"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"mayak/internal/auth"
	"mayak/internal/locate"
	"mayak/internal/netmap"
)

// NoMapTag: the tables of a device with this tag are not read for the map.
const NoMapTag = "no-map"

// maxMapHosts kept of one device: a flood of made-up addresses must not fill
// the database.
const maxMapHosts = 5000

// switchForgets: an address not heard any more leaves the tables of the
// switches after five minutes (ms).
const switchForgets = 5 * 60 * 1000

// placeHolds: how long a thing stays at the port of its switch while only the
// switches above still tell of it (ms). A quiet computer is forgotten by them
// at different moments; one that is plugged in elsewhere is not back in a day.
const placeHolds = 24 * 3600 * 1000

// MapDevices: every device with what the polls know of it, by site (0: the
// devices without one), and the MAC addresses that are of devices here.
func (s *Store) MapDevices(ctx context.Context) (map[int64][]netmap.Device, map[string]int64, error) {
	idx := newDevIndex()
	devs := map[int64]*netmap.Device{}
	var order []int64
	rows, err := s.DB.QueryContext(ctx, "SELECT id, name, COALESCE(method, 'ssh'), host, host2, board, role, site_id, COALESCE(wifi, ''), COALESCE(tags, ''), COALESCE(identity, '') FROM devices ORDER BY id")
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	caps := map[int64][]WiFiCAPSnap{}
	points := map[string][]int64{} // the access points here by the name they give themselves
	for rows.Next() {
		var d netmap.Device
		var method, host, wifi, tags, identity string
		var host2, board, role *string
		var site *int64
		if err := rows.Scan(&d.ID, &d.Name, &method, &host, &host2, &board, &role, &site, &wifi, &tags, &identity); err != nil {
			return nil, nil, err
		}
		d.Left = method == "snmp" || slices.Contains(parseTags(tags), NoMapTag)
		kind := RoleOfModel(board)
		if role != nil && *role != "" {
			kind = *role
		}
		if kind == "ap" && identity != "" {
			points[identity] = append(points[identity], d.ID)
		}
		d.AP, d.Ports = kind == "ap", map[string]netmap.Port{}
		var w WiFiSnap
		if wifi != "" && json.Unmarshal([]byte(wifi), &w) == nil {
			for _, c := range w.Clients {
				d.Stations = append(d.Stations, netmap.Station{Interface: c.Interface, MAC: c.MAC, Address: c.IP, Name: c.Host, SSID: c.SSID, Signal: c.Signal})
			}
			caps[d.ID] = w.CAPs
		}
		idx.device(d.ID, site, d.Name, &host, host2)
		devs[d.ID] = &d
		order = append(order, d.ID)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	irows, err := s.DB.QueryContext(ctx, "SELECT device_id, name, COALESCE(type,''), COALESCE(mac,''), COALESCE(comment,''), running, uplink, COALESCE(addresses,'[]') FROM interfaces")
	if err != nil {
		return nil, nil, err
	}
	defer irows.Close()
	owner := map[string]int64{}
	own := func(id int64, mac string) {
		m := strings.ToUpper(normMAC(mac))
		if m == "" || m == "00:00:00:00:00:00" {
			return
		}
		if other, seen := owner[m]; seen && other != id {
			id = 0
		}
		owner[m] = id
	}
	for irows.Next() {
		var id int64
		var name, mac, addrs string
		var p netmap.Port
		if err := irows.Scan(&id, &name, &p.Type, &mac, &p.Comment, &p.Running, &p.Uplink, &addrs); err != nil {
			return nil, nil, err
		}
		if d := devs[id]; d != nil {
			d.Ports[name] = p
			idx.mac(id, mac)
			own(id, mac)
			var list []string
			if json.Unmarshal([]byte(addrs), &list) == nil {
				for _, a := range list {
					idx.addr(id, a)
				}
			}
		}
	}
	if err := irows.Err(); err != nil {
		return nil, nil, err
	}
	nrows, err := s.DB.QueryContext(ctx, `SELECT device_id, COALESCE(interface,''), COALESCE(mac,''), COALESCE(address,''), COALESCE(identity,''), COALESCE(caps,''), COALESCE(platform,'') FROM device_neighbors`)
	if err != nil {
		return nil, nil, err
	}
	defer nrows.Close()
	for nrows.Next() {
		var id int64
		var n netmap.Neighbor
		var platform string
		if err := nrows.Scan(&id, &n.Port, &n.MAC, &n.Address, &n.Name, &n.Caps, &platform); err != nil {
			return nil, nil, err
		}
		if d := devs[id]; d != nil {
			n.DeviceID = idx.find(id, n.MAC, n.Address, n.Name)
			if n.Caps == "" && strings.Contains(platform, "MikroTik") {
				n.Caps = "router"
			} else if !netmap.Gear(n.Caps, platform, n.Name) &&
				(!strings.Contains(n.Caps, "telephone") || platform == "" && n.Name == "") { // Windows says "telephone", too
				n.Caps = "" // says nothing of what it is
			}
			d.Neighbors = append(d.Neighbors, n)
		}
	}
	if err := nrows.Err(); err != nil {
		return nil, nil, err
	}
	for id, list := range caps {
		d := devs[id]
		d.CAPs = map[string]int64{}
		for _, c := range list {
			host, _, _ := strings.Cut(c.Address, "/")
			mac := c.BaseMAC
			if mac == "" && strings.Contains(host, ":") { // joined over layer 2; "" for an IPv6 address
				mac = locate.MAC(host)
			}
			if c.Identity != "" {
				d.CAPs[c.Identity] = idx.find(id, mac, host, c.Identity)
			}
		}
		if len(list) == 0 {
			d.CAPs = nil
			continue
		}
		// /caps-man remote-cap has no identities, the names of its interfaces do
		for name, ids := range points {
			if v := idx.one(ids, idx.site[id]); v != 0 && idx.site[v] == idx.site[id] && d.CAPs[name] == 0 {
				d.CAPs[name] = v
			}
		}
	}
	out := map[int64][]netmap.Device{}
	for _, id := range order {
		out[idx.site[id]] = append(out[idx.site[id]], *devs[id])
	}
	return out, owner, nil
}

// SaveMap stores what one round found in one site. since: a thing not seen
// from then on is not connected now (epoch ms).
func (s *Store) SaveMap(ctx context.Context, devs []netmap.Device, hosts []netmap.Host, sees netmap.Sees, since int64) error {
	if len(devs) == 0 {
		return nil
	}
	plain, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer plain.Rollback()
	tx := hotTx{plain, s}
	exec := func(q string, args ...any) {
		if err == nil {
			_, err = tx.ExecContext(ctx, q, args...)
		}
	}
	ids, marks := make([]any, len(devs)), strings.TrimSuffix(strings.Repeat("?,", len(devs)), ",")
	for i, d := range devs {
		ids[i] = d.ID
	}
	unread := map[int64]bool{}
	for _, d := range devs {
		if d.Left { // what was read before the tag is of the past
			for _, tb := range []string{"map_ports", "map_sees", "map_reads"} {
				exec("DELETE FROM "+tb+" WHERE device_id=?", d.ID)
			}
		}
		if d.Read == nil {
			unread[d.ID] = !d.Left
			continue
		}
		if d.Read.Old { // stored when it was read
			continue
		}
		macs := map[string]map[string]bool{}
		for _, r := range d.Read.Hosts {
			if r["local"] != "true" {
				p := netmap.BridgePort(r)
				if macs[p] == nil {
					macs[p] = map[string]bool{}
				}
				macs[p][r["mac-address"]] = true
			}
		}
		fcs := map[string]int64{}
		for _, r := range d.Read.Ethernet {
			for _, k := range []string{"rx-fcs-error", "rx-fcs-errors"} {
				if n, e := strconv.ParseInt(r[k], 10, 64); e == nil {
					fcs[r["name"]] = n
				}
			}
		}
		role, names := map[string]string{}, map[string]bool{}
		for _, r := range d.Read.Ports {
			role[r["interface"]] = r["role"]
			names[r["interface"]] = true
		}
		for n := range fcs {
			names[n] = true
		}
		old := map[string][]any{}
		rows, qerr := tx.QueryContext(ctx, "SELECT iface FROM map_ports WHERE device_id=?", d.ID)
		if qerr != nil {
			return qerr
		}
		for rows.Next() {
			var n string
			if err := rows.Scan(&n); err != nil {
				rows.Close()
				return err
			}
			old[n] = nil
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for n := range old {
			if !names[n] && !d.Read.NoRoles {
				exec("DELETE FROM map_ports WHERE device_id=? AND iface=?", d.ID, n)
			}
		}
		for n := range names {
			var errs *int64
			if v, ok := fcs[n]; ok {
				errs = &v
			}
			exec(`INSERT INTO map_ports (device_id, iface, role, macs, fcs, fcs_base, fcs_next, fcs_at) VALUES (?1,?2,?3,?4,?5,?5,?5,?6)
				ON CONFLICT (device_id, iface) DO UPDATE SET role=CASE WHEN ?8 THEN COALESCE(excluded.role, role) ELSE excluded.role END, macs=excluded.macs, fcs=excluded.fcs,
				fcs_base = CASE WHEN fcs_next IS NULL OR excluded.fcs < fcs_next THEN excluded.fcs WHEN fcs_at <= ?7 THEN fcs_next ELSE fcs_base END,
				fcs_next = CASE WHEN fcs_next IS NULL OR excluded.fcs < fcs_next OR fcs_at <= ?7 THEN excluded.fcs ELSE fcs_next END,
				fcs_at   = CASE WHEN fcs_next IS NULL OR excluded.fcs < fcs_next OR fcs_at <= ?7 THEN excluded.fcs_at ELSE fcs_at END`,
				d.ID, n, nullStr(role[n]), len(macs[n]), errs, d.Read.At, d.Read.At-24*3600*1000, d.Read.NoRoles)
		}
		exec("DELETE FROM map_sees WHERE device_id=?", d.ID)
		for other, ports := range sees[d.ID] {
			for _, p := range ports {
				exec("INSERT OR IGNORE INTO map_sees (device_id, iface, other_id) SELECT ?, ?, id FROM devices WHERE id=?", d.ID, p, other)
			}
		}
	}
	if err != nil {
		return err
	}
	type place struct {
		dev, seen int64
		at        int64 // when it was last seen on the port itself
		port      string
		wifi      bool
	}
	before := map[string][]place{} // where each thing of this site was
	for _, d := range devs {
		rows, qerr := tx.QueryContext(ctx, "SELECT mac, iface, wifi, last_seen, COALESCE(place_at, last_seen) FROM map_hosts WHERE device_id=?", d.ID)
		if qerr != nil {
			return qerr
		}
		for rows.Next() {
			var mac string
			p := place{dev: d.ID}
			if err := rows.Scan(&mac, &p.port, &p.wifi, &p.seen, &p.at); err != nil {
				rows.Close()
				return err
			}
			before[mac] = append(before[mac], p)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
	}
	for _, h := range hosts {
		gone, there := false, &h.At // there: nil = not seen on the port it is kept at
		for _, p := range before[h.MAC] {
			switch {
			case h.Wifi:
			case p.wifi && h.NearAP && p.seen >= since-switchForgets:
				gone = true // off the radio; the switches have not forgotten it yet
			case unread[p.dev] && slices.Contains(h.Behind, p.dev):
				// the switch it was at gave no table: nothing says it was moved
				h.DeviceID, h.Port, h.Wifi, there = p.dev, p.port, p.wifi, nil
			case !p.wifi && p.at >= h.At-placeHolds && slices.Contains(h.Behind, p.dev):
				h.DeviceID, h.Port, there = p.dev, p.port, nil // its switch forgot it first
			}
		}
		if gone {
			continue
		}
		for _, p := range before[h.MAC] { // one place a site: where it was before goes
			if p.dev != h.DeviceID {
				exec("DELETE FROM map_hosts WHERE device_id=? AND mac=?", p.dev, h.MAC)
			}
		}
		var signal *int64
		if h.Signal != nil {
			v := int64(*h.Signal)
			signal = &v
		}
		exec(`INSERT INTO map_hosts (device_id, mac, iface, wifi, first_seen, last_seen, addresses, name, comment, class, vlans, ssid, signal, place_at)
			SELECT id, ?2, ?3, ?4, ?5, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13 FROM devices WHERE id=?1
			ON CONFLICT (device_id, mac) DO UPDATE SET
			first_seen = CASE WHEN iface = excluded.iface AND wifi = excluded.wifi THEN first_seen ELSE excluded.first_seen END,
			iface = excluded.iface, wifi = excluded.wifi, last_seen = MAX(last_seen, excluded.last_seen),
			addresses = COALESCE(excluded.addresses, addresses), name = COALESCE(excluded.name, name), comment = COALESCE(excluded.comment, comment),
			class = COALESCE(excluded.class, class), vlans = COALESCE(excluded.vlans, vlans), ssid = excluded.ssid, signal = excluded.signal,
			place_at = COALESCE(excluded.place_at, place_at, last_seen)`,
			h.DeviceID, h.MAC, h.Port, h.Wifi, h.At, nullStr(strings.Join(h.Addresses, ",")), nullStr(h.Name), nullStr(h.Comment), nullStr(h.Class),
			nullStr(strings.Join(h.VLANs, ",")), nullStr(h.SSID), signal, there)
	}
	exec("UPDATE map_hosts SET online = last_seen >= ? WHERE online <> (last_seen >= ?) AND device_id IN ("+marks+")", append([]any{since, since}, ids...)...)
	for _, d := range devs {
		exec(`DELETE FROM map_hosts WHERE device_id=?1 AND mac IN (SELECT mac FROM map_hosts WHERE device_id=?1 ORDER BY last_seen DESC, mac LIMIT -1 OFFSET ?2)`, d.ID, maxMapHosts)
	}
	if err != nil {
		return err
	}
	return plain.Commit()
}

// MapRead: how a read of a device went: OK = its bridge table was read;
// Problem: what was not.
type MapRead struct {
	Device, At int64
	OK         bool
	Problem    string
}

// MapReads records the reads of a round, all at once: a write of its own for
// each of a thousand devices cost more than the reading (PERF-4).
func (s *Store) MapReads(ctx context.Context, list []MapRead) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	st, err := tx.PrepareContext(ctx, `INSERT INTO map_reads (device_id, read_at, tried_at, error) SELECT id, CASE WHEN ?4 THEN ?2 END, ?2, NULLIF(?3, '') FROM devices WHERE id=?1
		ON CONFLICT (device_id) DO UPDATE SET read_at = COALESCE(excluded.read_at, read_at), tried_at = excluded.tried_at, error = excluded.error`)
	if err != nil {
		return err
	}
	defer st.Close()
	for _, r := range list {
		if _, err := st.ExecContext(ctx, r.Device, r.At, r.Problem, r.OK); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// PruneMap forgets what was last seen before that time (epoch ms).
func (s *Store) PruneMap(ctx context.Context, before int64) error {
	_, err := s.DB.ExecContext(ctx, "DELETE FROM map_hosts WHERE last_seen < ?", before)
	return err
}

// MapOff: nothing is read any more, so nothing is known to be connected now
// and the roles of the ports are of the past.
func (s *Store) MapOff(ctx context.Context) error {
	for _, q := range []string{"UPDATE map_hosts SET online = 0 WHERE online = 1", "DELETE FROM map_sees", "DELETE FROM map_ports", "DELETE FROM map_reads"} {
		if _, err := s.DB.ExecContext(ctx, q); err != nil {
			return err
		}
	}
	return nil
}

// MapThing is one connected thing as the map shows it.
type MapThing struct {
	MAC       string   `json:"mac"`
	Name      string   `json:"name"` // the best one there is; "" = none
	Kind      string   `json:"kind"`
	ByHand    bool     `json:"byHand,omitempty"` // the name or the type is
	Given     *MapName `json:"given,omitempty"`
	Host      string   `json:"host,omitempty"` // the name it tells itself
	Comment   string   `json:"comment,omitempty"`
	Addresses []string `json:"addresses"`
	VLANs     string   `json:"vlans,omitempty"`
	Wifi      bool     `json:"wifi,omitempty"`
	SSID      string   `json:"ssid,omitempty"`
	Signal    *int64   `json:"signal,omitempty"`
	Random    bool     `json:"random,omitempty"` // an address made up by the thing
	Online    bool     `json:"online"`
	Lost      bool     `json:"lost,omitempty"` // was there when its device stopped answering
	FirstSeen int64    `json:"firstSeen"`      // at this place, epoch ms
	LastSeen  int64    `json:"lastSeen"`
	// the department (queue 109): 0 = none; why (netmap.Placed)
	Group       int64  `json:"group,omitempty"`
	GroupBy     string `json:"groupBy,omitempty"`
	GroupUnsure bool   `json:"groupUnsure,omitempty"`
}

// MapPort: a port and what is on it.
type MapPort struct {
	Port    string     `json:"port"`
	Comment string     `json:"comment"`
	Running bool       `json:"running"`
	Speed   string     `json:"speed,omitempty"`
	Role    string     `json:"role,omitempty"` // STP
	Wifi    bool       `json:"wifi,omitempty"`
	Uplink  bool       `json:"uplink,omitempty"`
	Leads   string     `json:"leads,omitempty"` // to more than one thing: switch | ap | vms | phone | one
	Sure    bool       `json:"sure,omitempty"`  // said by hand or by the comment, not guessed
	FCS     int64      `json:"fcs,omitempty"`   // errors in the last day or two
	Hints   []MapHint  `json:"hints,omitempty"`
	Things  []MapThing `json:"things"`
	Group   int64      `json:"group,omitempty"` // said by hand of all that is on it

	gigabit bool // both ends are devices here with ports faster than 100M
}

// MapHint: something about a port worth a look. Text: what was found.
type MapHint struct {
	Kind string `json:"kind"` // no-label | free-used | other-address | other-name | slow | errors
	Said string `json:"said,omitempty"`
	Seen string `json:"seen,omitempty"`
}

type MapDevice struct {
	DeviceID int64     `json:"deviceId"`
	Name     string    `json:"name"`
	Site     int64     `json:"site"` // 0: none
	Status   string    `json:"status"`
	ReadAt   *int64    `json:"readAt"`
	Error    string    `json:"error,omitempty"` // of the last read
	Ports    []MapPort `json:"ports"`
}

type MapName struct {
	Name string `json:"name"`
	Kind string `json:"kind"`
}

// MapThings: the ports of the devices of a view and what is on them.
func (s *Store) MapThings(ctx context.Context, u *auth.User, siteID *int64, none bool) ([]MapDevice, error) {
	where, args := u.DeviceFilter("d")
	switch {
	case none:
		where += " AND d.site_id IS NULL"
	case siteID != nil:
		where, args = where+" AND d.site_id = ?", append(args, *siteID)
	}
	devs := map[int64]*MapDevice{}
	rows, err := s.DB.QueryContext(ctx, `SELECT d.id, d.name, COALESCE(d.site_id, 0), COALESCE(d.status, 'unknown'), r.read_at, COALESCE(r.error, '')
		FROM devices d LEFT JOIN map_reads r ON r.device_id = d.id WHERE `+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		d := MapDevice{Ports: []MapPort{}}
		if err := rows.Scan(&d.DeviceID, &d.Name, &d.Site, &d.Status, &d.ReadAt, &d.Error); err != nil {
			return nil, err
		}
		devs[d.DeviceID] = &d
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	type at struct {
		dev  int64
		port string
	}
	ports := map[at]*MapPort{}
	prows, err := s.DB.QueryContext(ctx, `SELECT i.device_id, i.name, COALESCE(i.type,''), COALESCE(i.comment,''), i.running, COALESCE(i.speed,''), i.uplink,
		COALESCE(p.role,''), COALESCE(MAX(p.fcs - p.fcs_base, 0), 0), COALESCE(k.kind,'')
		FROM interfaces i JOIN devices d ON d.id = i.device_id LEFT JOIN map_ports p ON p.device_id = i.device_id AND p.iface = i.name
		LEFT JOIN map_port_kinds k ON k.device_id = i.device_id AND k.iface = i.name WHERE `+where, args...)
	if err != nil {
		return nil, err
	}
	defer prows.Close()
	for prows.Next() {
		var id int64
		var typ, kind string
		p := MapPort{Things: []MapThing{}}
		if err := prows.Scan(&id, &p.Port, &typ, &p.Comment, &p.Running, &p.Speed, &p.Uplink, &p.Role, &p.FCS, &kind); err != nil {
			return nil, err
		}
		typ = strings.ToLower(typ)
		p.Wifi = wirelessTypes[typ]
		if typ == "ether" || strings.HasPrefix(typ, "sfp") || p.Wifi || p.Role != "" {
			p.Leads, p.Sure = kind, kind != ""
			ports[at{id, p.Port}] = &p
		}
	}
	if err := prows.Err(); err != nil {
		return nil, err
	}
	names := map[string]MapName{} // "<site> <mac>"
	nrows, err := s.DB.QueryContext(ctx, "SELECT site_id, mac, COALESCE(name,''), COALESCE(kind,'') FROM map_names")
	if err != nil {
		return nil, err
	}
	defer nrows.Close()
	for nrows.Next() {
		var site int64
		var mac string
		var n MapName
		if err := nrows.Scan(&site, &mac, &n.Name, &n.Kind); err != nil {
			return nil, err
		}
		names[strconv.FormatInt(site, 10)+" "+mac] = n
	}
	if err := nrows.Err(); err != nil {
		return nil, err
	}
	hrows, err := s.DB.QueryContext(ctx, `SELECT h.device_id, h.mac, h.iface, h.wifi, h.first_seen, h.last_seen, h.online, COALESCE(h.addresses,''), COALESCE(h.name,''),
		COALESCE(h.comment,''), COALESCE(h.class,''), COALESCE(h.vlans,''), COALESCE(h.ssid,''), h.signal
		FROM map_hosts h JOIN devices d ON d.id = h.device_id WHERE `+where+` ORDER BY h.mac`, args...)
	if err != nil {
		return nil, err
	}
	defer hrows.Close()
	classes := map[string]string{}
	for hrows.Next() {
		var id int64
		var iface, addrs, class string
		t := MapThing{Addresses: []string{}}
		if err := hrows.Scan(&id, &t.MAC, &iface, &t.Wifi, &t.FirstSeen, &t.LastSeen, &t.Online, &addrs, &t.Host, &t.Comment, &class, &t.VLANs, &t.SSID, &t.Signal); err != nil {
			return nil, err
		}
		d := devs[id]
		if d == nil {
			continue
		}
		if addrs != "" {
			t.Addresses = strings.Split(addrs, ",")
		}
		t.Random = netmap.Random(t.MAC)
		if n, ok := names[strconv.FormatInt(d.Site, 10)+" "+t.MAC]; ok {
			t.Given, t.ByHand = &n, true
		}
		k := at{id, iface}
		if ports[k] == nil { // a port renamed or gone since, a CAPsMAN interface of its manager
			ports[k] = &MapPort{Port: iface, Wifi: t.Wifi, Running: true, Things: []MapThing{}}
		}
		classes[t.MAC] = class
		ports[k].Things = append(ports[k].Things, t)
	}
	if err := hrows.Err(); err != nil {
		return nil, err
	}
	leads, err := s.portsToDevices(ctx, u)
	if err != nil {
		return nil, err
	}
	faster, err := s.gigabitDevices(ctx, u)
	if err != nil {
		return nil, err
	}
	// of a device that does not answer: what was in its tables when they were
	// last read - as remember counts it, however many rounds have passed since
	last := map[int64]int64{}
	for k, p := range ports {
		for _, t := range p.Things {
			last[k.dev] = max(last[k.dev], t.LastSeen)
		}
	}
	for k, p := range ports {
		if devs[k.dev].Status == "offline" {
			for i := range p.Things {
				p.Things[i].Lost = p.Things[i].LastSeen >= last[k.dev]-goneAfter.Milliseconds()
			}
		}
	}
	labelled := map[int64][2]int{} // of the ports with things on them: with a comment, all
	for k, p := range ports {
		sort.SliceStable(p.Things, func(i, j int) bool { return p.Things[i].Online && !p.Things[j].Online })
		p.judge(classes, len(leads[k.dev][k.port]) > 0)
		if p.busy() || len(leads[k.dev][k.port]) > 0 {
			n := labelled[k.dev]
			if p.Comment != "" {
				n[0]++
			}
			n[1]++
			labelled[k.dev] = n
		}
	}
	for k, p := range ports {
		n := labelled[k.dev]
		p.gigabit = faster[strings.ToLower(devs[k.dev].Name)] && slices.ContainsFunc(leads[k.dev][k.port], func(name string) bool { return faster[strings.ToLower(name)] })
		p.hint(leads[k.dev][k.port], n[0]*2 > n[1])
		devs[k.dev].Ports = append(devs[k.dev].Ports, *p)
	}
	out := make([]MapDevice, 0, len(devs))
	for _, d := range devs {
		sort.Slice(d.Ports, func(i, j int) bool { return natural(d.Ports[i].Port, d.Ports[j].Port) })
		out = append(out, *d)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].DeviceID < out[j].DeviceID })
	_, _, err = s.placeInGroups(ctx, out)
	return out, err
}

// portsToDevices: the names of the devices here heard or seen on each port.
func (s *Store) portsToDevices(ctx context.Context, u *auth.User) (map[int64]map[string][]string, error) {
	where, args := u.DeviceFilter("d")
	owhere, oargs := u.DeviceFilter("o")
	rows, err := s.DB.QueryContext(ctx, `SELECT m.device_id, m.iface, o.name FROM map_sees m JOIN devices d ON d.id = m.device_id JOIN devices o ON o.id = m.other_id
		WHERE `+where+` AND `+owhere+` UNION SELECT n.device_id, COALESCE(n.interface,''), n.identity FROM device_neighbors n JOIN devices d ON d.id = n.device_id
		WHERE COALESCE(n.identity,'') <> '' AND (COALESCE(n.platform,'') LIKE '%MikroTik%' OR n.caps LIKE '%bridge%') AND `+where, slices.Concat(args, oargs, args)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]map[string][]string{}
	for rows.Next() {
		var id int64
		var port, name string
		if err := rows.Scan(&id, &port, &name); err != nil {
			return nil, err
		}
		if out[id] == nil {
			out[id] = map[string][]string{}
		}
		out[id][port] = append(out[id][port], name)
	}
	return out, rows.Err()
}

// fastBoard: MikroTik models whose Ethernet ports are 100M ones: 100M there is
// no sign of a bad cable.
var fastBoard = regexp.MustCompile(`(?i)^(hap( lite| mini| ac lite)?( tc)?|hex( poe)? lite|[cm]ap( lite)?|wap|powerbox)$|^rb(750(r2|up|p-|$)|931|941|951ui|952ui|mapl|map2nd|capl|cap2nd|wap2nd)`)

// gigabitDevices: the names (lower case) of the devices here with faster ones.
// A telephone or a printer that says its name is none of them: 100M is all it
// has.
func (s *Store) gigabitDevices(ctx context.Context, u *auth.User) (map[string]bool, error) {
	where, args := u.DeviceFilter("d")
	rows, err := s.DB.QueryContext(ctx, "SELECT d.name, d.board FROM devices d WHERE d.board IS NOT NULL AND "+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var name, board string
		if err := rows.Scan(&name, &board); err != nil {
			return nil, err
		}
		if !fastBoard.MatchString(board) {
			out[strings.ToLower(name)] = true
		}
	}
	return out, rows.Err()
}

func (p *MapPort) busy() bool {
	return slices.ContainsFunc(p.Things, func(t MapThing) bool { return t.Online && !t.Wifi })
}

// saysSwitch: a "NET: ..." comment that names a switch.
var saysSwitch = regexp.MustCompile(`(?i)\b(unmanaged|switch|sw|hub)\b|свитч|світч|коммутатор|комутатор`)

// judge says what each thing is and what the port leads to. here: a device
// known here is on the port - a comment "SW: ..." or "AP: ..." means it, not
// a thing the next switch did not tell of.
func (p *MapPort) judge(classes map[string]string, here bool) {
	label := netmap.ParseLabel(p.Comment)
	now, kinds := []netmap.Thing{}, []string{}
	labelled, unknown := p.only(), []*MapThing{}
	device := here && (label.Kind == "switch" || label.Kind == "ap")
	if device {
		labelled = -1
	}
	for i := range p.Things {
		t := &p.Things[i]
		th := netmap.Thing{MAC: t.MAC, Name: t.Host, Comment: t.Comment, Class: classes[t.MAC], Wifi: t.Wifi}
		t.Kind, t.Name = netmap.KindOf(th), t.Host
		if i == labelled { // the only thing on a labelled port is what the label says
			if slices.Contains(netmap.Kinds, label.Kind) && label.Kind != "switch" && label.Kind != "ap" {
				t.Kind = label.Kind
			}
			if t.Name == "" && len(label.Names) > 0 {
				t.Name = strings.Join(label.Names, " + ")
			}
		}
		if t.Name == "" {
			t.Name = t.Comment
		}
		if t.Given != nil {
			if t.Given.Name != "" {
				t.Name = t.Given.Name
			}
			if t.Given.Kind != "" {
				t.Kind = t.Given.Kind
			}
		}
		if t.Online && !t.Wifi {
			now, kinds = append(now, th), append(kinds, t.Kind)
			if t.Kind == "" {
				unknown = append(unknown, t)
			}
		}
	}
	if label.Kind == "phone" && len(now) == 2 && len(unknown) == 1 { // "TEL: reception + pc": the one that is no computer
		t := unknown[0]
		t.Kind = "phone"
		if t.Name == "" && len(label.Names) > 0 {
			t.Name = label.Names[0]
		}
	}
	switch {
	case p.Leads != "" || p.Wifi || device:
	case label.Kind == "switch", label.Kind == "ap", label.Kind == "net" && saysSwitch.MatchString(p.Comment):
		if len(now) > 0 {
			p.Leads, p.Sure = map[string]string{"ap": "ap"}[label.Kind], true
			if p.Leads == "" {
				p.Leads = "switch"
			}
		}
	case label.Kind == "phone" && len(now) == 2:
		p.Leads, p.Sure = "phone", true
	default:
		p.Leads = netmap.PortKind(now, kinds)
	}
}

func (p *MapPort) online() (n int) {
	for _, t := range p.Things {
		if t.Online && !t.Wifi {
			n++
		}
	}
	return n
}

// only: the one thing on the port, connected now or, with nothing connected,
// the one that was; -1: none or several.
func (p *MapPort) only() int {
	on := p.online()
	at, n := -1, 0
	for i, t := range p.Things {
		if !t.Wifi && (t.Online || on == 0) {
			at, n = i, n+1
		}
	}
	if n != 1 {
		return -1
	}
	return at
}

// fcsWorth: fewer errors in a day or two are a plug pulled out.
const fcsWorth = 20

// hint finds what about a port is worth a look. devices: the devices here on
// it; labels: most busy ports of the switch have a comment.
func (p *MapPort) hint(devices []string, labels bool) {
	add := func(kind, said, seen string) { p.Hints = append(p.Hints, MapHint{kind, said, seen}) }
	if p.FCS >= fcsWorth {
		add("errors", "", strconv.FormatInt(p.FCS, 10))
	}
	if p.Wifi {
		return
	}
	label := netmap.ParseLabel(p.Comment)
	busy := p.busy()
	mbps := RateMbps(p.Speed)
	if p.Running && p.gigabit && !p.Uplink && mbps > 0 && mbps <= 100 {
		add("slow", "", p.Speed)
	} else if p.Running && busy && mbps > 0 && mbps <= 10 {
		add("slow", "", p.Speed)
	}
	if p.Comment == "" {
		if labels && p.Running && (busy || len(devices) > 0) {
			add("no-label", "", "")
		}
		return
	}
	if label.Kind == "free" && (busy || len(devices) > 0) {
		add("free-used", p.Comment, "")
		return
	}
	// the label names an address or a name; what is there now has others
	var addrs, told []string
	for _, t := range p.Things {
		if t.Online {
			addrs = append(addrs, t.Addresses...)
			if t.Host != "" {
				told = append(told, t.Host)
			}
		}
	}
	if len(devices) > 0 || !busy { // a device here: Port labels (portlabels.go) compares them
		return
	}
	if len(label.Addrs) > 0 && len(addrs) > 0 {
		if !slices.ContainsFunc(label.Addrs, func(a string) bool { return slices.Contains(addrs, a) }) {
			add("other-address", strings.Join(label.Addrs, ", "), strings.Join(addrs, ", "))
		}
		return
	}
	if i := p.only(); i >= 0 && len(label.Names) > 0 && len(told) == 1 && p.Things[i].Given == nil && slices.Contains([]string{"pc", "server", "printer"}, label.Kind) {
		if !slices.ContainsFunc(label.Names, func(n string) bool { return alike(n, told[0]) }) {
			add("other-name", strings.Join(label.Names, " + "), told[0])
		}
	}
}

// alike: one name holds the other, signs and capitals aside.
func alike(a, b string) bool {
	plain := func(s string) string {
		return strings.Map(func(r rune) rune {
			if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r > 127 {
				return r
			}
			return -1
		}, strings.ToLower(s))
	}
	a, b = plain(a), plain(b)
	return a == "" || b == "" || strings.Contains(a, b) || strings.Contains(b, a)
}

// natural: ether2 before ether10.
func natural(a, b string) bool {
	split := func(s string) (string, int) {
		i := len(s)
		for i > 0 && s[i-1] >= '0' && s[i-1] <= '9' {
			i--
		}
		n, _ := strconv.Atoi(s[i:])
		return s[:i], n
	}
	x, n := split(a)
	y, m := split(b)
	if x != y {
		return x < y
	}
	return n < m
}

// SetMapName keeps a name and a type given by hand to a MAC address in the
// site of a device; both empty: forget them.
func (s *Store) SetMapName(ctx context.Context, site int64, mac string, n MapName) error {
	if n == (MapName{}) {
		_, err := s.DB.ExecContext(ctx, "DELETE FROM map_names WHERE site_id=? AND mac=?", site, mac)
		return err
	}
	_, err := s.DB.ExecContext(ctx, `INSERT INTO map_names (site_id, mac, name, kind) VALUES (?,?,?,?)
		ON CONFLICT (site_id, mac) DO UPDATE SET name=excluded.name, kind=excluded.kind`, site, mac, nullStr(n.Name), nullStr(n.Kind))
	return err
}

// MapHasThing: the device has that MAC address on the map.
func (s *Store) MapHasThing(ctx context.Context, device int64, mac string) (bool, error) {
	var one int
	err := s.DB.QueryRowContext(ctx, "SELECT 1 FROM map_hosts WHERE device_id=? AND mac=?", device, mac).Scan(&one)
	if err == sql.ErrNoRows {
		return false, nil
	}
	return err == nil, err
}

// SetMapPort keeps what a port leads to, said by hand; "": forget it.
func (s *Store) SetMapPort(ctx context.Context, device int64, port, kind string) error {
	if kind == "" {
		_, err := s.DB.ExecContext(ctx, "DELETE FROM map_port_kinds WHERE device_id=? AND iface=?", device, port)
		return err
	}
	_, err := s.DB.ExecContext(ctx, `INSERT INTO map_port_kinds (device_id, iface, kind) VALUES (?,?,?)
		ON CONFLICT (device_id, iface) DO UPDATE SET kind=excluded.kind`, device, port, kind)
	return err
}
