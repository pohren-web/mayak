package fleet

// Login attacks from the routers' syslog (SPEC M9.4): offenders and the
// whitelist. The counting itself lives in internal/ids.

import (
	"context"
	"encoding/json"
	"strings"
	"time"
)

// Offender: a source address listed for failing to log in too often.
type Offender struct {
	IP        string   `json:"ip"`
	FirstSeen int64    `json:"firstSeen"`
	LastSeen  int64    `json:"lastSeen"`
	Failures  int      `json:"failures"`
	Devices   []int64  `json:"devices"`
	Users     []string `json:"users"`
	Vias      []string `json:"vias"`
	State     string   `json:"state"`
	Until     int64    `json:"until"`
	// Confirmed: the threshold was reached in trusted messages (ADR-0008
	// "Trust"); false: listed from messages whose sender can be forged
	Confirmed bool `json:"confirmed"`
	// InLogs: the routers' own logs were found to hold the failures, too
	// (queue 82); since then it counts as confirmed in the numbers an hour
	InLogs bool `json:"inLogs"`
	// Reported: counted once as reported by trusted messages since it was
	// listed (internal/ids; not stored)
	Reported bool `json:"-"`
}

// CountOffender adds to the numbers of the hour of at (epoch ms): addresses
// newly listed, addresses that trusted messages reported, and those of them
// that the routers' own logs bear out - what auto mode writes a block for
// (attack review A14, queue 82: measured in audit mode before auto is
// switched on).
func (s *Store) CountOffender(ctx context.Context, at int64, listed, reported, inLogs int) error {
	// an hour begun before 0.7.53 stays without in_logs (NULL + n)
	_, err := s.DB.ExecContext(ctx, `INSERT INTO ids_hourly (hour, listed, confirmed, in_logs) VALUES (?,?,?,?)
		ON CONFLICT (hour) DO UPDATE SET listed = listed + excluded.listed, confirmed = confirmed + excluded.confirmed, in_logs = in_logs + excluded.in_logs`,
		at/3600000, listed, reported, inLogs)
	return err
}

// OffenderHour: the new offenders of one clock hour (At: its start, epoch ms).
type OffenderHour struct {
	At       int64
	Listed   int
	Reported int  // by trusted messages
	InLogs   int  // of these, found in the routers' own logs
	Asked    bool // false: counted before the routers' logs were asked (0.7.53)
}

// OffenderHours: the hours since (epoch ms) that had new offenders, oldest first.
func (s *Store) OffenderHours(ctx context.Context, since int64) ([]OffenderHour, error) {
	rows, err := s.DB.QueryContext(ctx, "SELECT hour, listed, confirmed, COALESCE(in_logs, 0), in_logs IS NOT NULL FROM ids_hourly WHERE hour >= ? ORDER BY hour", since/3600000)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []OffenderHour{}
	for rows.Next() {
		var h OffenderHour
		if err := rows.Scan(&h.At, &h.Listed, &h.Reported, &h.InLogs, &h.Asked); err != nil {
			return nil, err
		}
		h.At *= 3600000
		out = append(out, h)
	}
	return out, rows.Err()
}

func (s *Store) PruneOffenderHours(ctx context.Context, before int64) error {
	_, err := s.DB.ExecContext(ctx, "DELETE FROM ids_hourly WHERE hour < ?", before/3600000)
	return err
}

// SaveOffender writes an offender as it is now.
func (s *Store) SaveOffender(ctx context.Context, o Offender) error {
	devices, _ := json.Marshal(o.Devices)
	users, _ := json.Marshal(o.Users)
	vias, _ := json.Marshal(o.Vias)
	_, err := s.DB.ExecContext(ctx, `INSERT INTO ids_offenders (ip, first_seen, last_seen, failures, devices, users, vias, state, until, confirmed, in_logs)
		VALUES (?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT (ip) DO UPDATE SET first_seen=excluded.first_seen, last_seen=excluded.last_seen,
		failures=excluded.failures, devices=excluded.devices, users=excluded.users, vias=excluded.vias, state=excluded.state, until=excluded.until,
		confirmed=excluded.confirmed, in_logs=excluded.in_logs`,
		o.IP, o.FirstSeen, o.LastSeen, o.Failures, string(devices), string(users), string(vias), o.State, o.Until, o.Confirmed, o.InLogs)
	return err
}

// Offenders listed until since or later, the latest first.
func (s *Store) Offenders(ctx context.Context, since int64) ([]Offender, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT ip, first_seen, last_seen, failures, devices, users, vias, state, until, confirmed, in_logs
		FROM ids_offenders WHERE until >= ? ORDER BY last_seen DESC`, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Offender{}
	for rows.Next() {
		var o Offender
		var devices, users, vias string
		if err := rows.Scan(&o.IP, &o.FirstSeen, &o.LastSeen, &o.Failures, &devices, &users, &vias, &o.State, &o.Until, &o.Confirmed, &o.InLogs); err != nil {
			return nil, err
		}
		o.Devices, o.Users, o.Vias = []int64{}, []string{}, []string{}
		_ = json.Unmarshal([]byte(devices), &o.Devices)
		_ = json.Unmarshal([]byte(users), &o.Users)
		_ = json.Unmarshal([]byte(vias), &o.Vias)
		out = append(out, o)
	}
	return out, rows.Err()
}

// DeleteOffender forgets one address.
func (s *Store) DeleteOffender(ctx context.Context, ip string) error {
	_, err := s.DB.ExecContext(ctx, "DELETE FROM ids_offenders WHERE ip=?", ip)
	return err
}

// PruneOffenders drops the ones listed until before, with their block
// results. A result without its offender stays as long as a router may still
// hold the address - blocked before (epoch ms) or later: an address that came
// on the whitelist is forgotten at once, and its release waits for a router
// that is off (queue 85, V1).
func (s *Store) PruneOffenders(ctx context.Context, before int64) error {
	if _, err := s.DB.ExecContext(ctx, "DELETE FROM ids_offenders WHERE until < ?", before); err != nil {
		return err
	}
	_, err := s.DB.ExecContext(ctx, "DELETE FROM ids_blocks AS b WHERE ip NOT IN (SELECT ip FROM ids_offenders) AND (b.at < ? OR NOT ("+held+"))", before)
	return err
}

// WhitelistEntry: an address or network never counted.
type WhitelistEntry struct {
	ID        int64  `json:"id"`
	CIDR      string `json:"cidr"`
	Note      string `json:"note"`
	CreatedAt int64  `json:"createdAt"`
}

func (s *Store) Whitelist(ctx context.Context) ([]WhitelistEntry, error) {
	rows, err := s.DB.QueryContext(ctx, "SELECT id, cidr, note, created_at FROM ids_whitelist ORDER BY cidr")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []WhitelistEntry{}
	for rows.Next() {
		var e WhitelistEntry
		if err := rows.Scan(&e.ID, &e.CIDR, &e.Note, &e.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// AddWhitelist stores a normalised entry; the same one twice is a conflict.
func (s *Store) AddWhitelist(ctx context.Context, cidr, note string) (WhitelistEntry, error) {
	e := WhitelistEntry{CIDR: cidr, Note: note, CreatedAt: time.Now().UnixMilli()}
	res, err := s.DB.ExecContext(ctx, "INSERT INTO ids_whitelist (cidr, note, created_at) VALUES (?,?,?)", e.CIDR, e.Note, e.CreatedAt)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return e, fail(ErrConflict, cidr+" is on the whitelist already")
		}
		return e, err
	}
	e.ID, _ = res.LastInsertId()
	return e, nil
}

// DeleteWhitelist removes an entry; returns it.
func (s *Store) DeleteWhitelist(ctx context.Context, id int64) (WhitelistEntry, error) {
	var e WhitelistEntry
	err := s.DB.QueryRowContext(ctx, "DELETE FROM ids_whitelist WHERE id=? RETURNING id, cidr, note, created_at", id).Scan(&e.ID, &e.CIDR, &e.Note, &e.CreatedAt)
	if err != nil {
		return e, fail(ErrNotFound, "whitelist entry not found")
	}
	return e, nil
}

// IDSBlockDevices: the enabled routers that put login attackers on their
// address-list (SPEC M9.4), in a fixed order.
func (s *Store) IDSBlockDevices(ctx context.Context) ([]Device, error) {
	rows, err := s.DB.QueryContext(ctx, "SELECT "+deviceCols+" FROM devices d WHERE d.ids_block=1 AND d.enabled=1 ORDER BY d.id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Device{}
	for rows.Next() {
		d, err := scanDevice(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *d)
	}
	return out, rows.Err()
}

// SetIDSSource: whether what these devices report may lead to a block on the
// whole fleet (queue 85, V5).
func (s *Store) SetIDSSource(ctx context.Context, ids []int64, on bool) error {
	list, _ := json.Marshal(ids)
	_, err := s.DB.ExecContext(ctx, "UPDATE devices SET ids_source=? WHERE id IN (SELECT value FROM json_each(?))", on, string(list))
	return err
}

// SetIDSBlock switches blocking on or off for the given routers.
func (s *Store) SetIDSBlock(ctx context.Context, ids []int64, on bool) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, id := range ids {
		if _, err := tx.ExecContext(ctx, "UPDATE devices SET ids_block=? WHERE id=?", on, id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// BlockRow: how blocking or releasing an address went on one router.
type BlockRow struct {
	IP       string `json:"-"`
	DeviceID int64  `json:"deviceId"`
	Action   string `json:"action"` // block or release
	Error    string `json:"error"`  // "" = done
	At       int64  `json:"at"`
}

// SaveBlockRows keeps the latest result per address and router.
func (s *Store) SaveBlockRows(ctx context.Context, rows []BlockRow) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, r := range rows {
		if _, err := tx.ExecContext(ctx, `INSERT INTO ids_blocks (ip, device_id, action, error, at) VALUES (?,?,?,?,?)
			ON CONFLICT (ip, device_id) DO UPDATE SET action=excluded.action, error=excluded.error, at=excluded.at`,
			r.IP, r.DeviceID, r.Action, r.Error, r.At); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// BlockRows: the latest results, by address.
func (s *Store) BlockRows(ctx context.Context) (map[string][]BlockRow, error) {
	rows, err := s.DB.QueryContext(ctx, "SELECT ip, device_id, action, error, at FROM ids_blocks ORDER BY ip, device_id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]BlockRow{}
	for rows.Next() {
		var r BlockRow
		if err := rows.Scan(&r.IP, &r.DeviceID, &r.Action, &r.Error, &r.At); err != nil {
			return nil, err
		}
		out[r.IP] = append(out[r.IP], r)
	}
	return out, rows.Err()
}

// LoginAccount: how Mayak logs in to one router — what the attack
// watch must never count against (SPEC M9.4): its polling account and its
// account for changes, over its method, and the router's own host.
type LoginAccount struct {
	DeviceID int64
	Host     string
	Host2    string   // the second address, if any
	Addrs    []string // the addresses of its interfaces, as last polled
	Method   string   // ssh, rest or snmp
	Users    []string // lower case
	Source   bool     // its word counts for a block (Device.IDSSource)
}

func (s *Store) LoginAccounts(ctx context.Context) ([]LoginAccount, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id, host, COALESCE(host2, ''), method, COALESCE(username, ''), COALESCE(write_username, ''), ids_source,
		COALESCE((SELECT group_concat(address) FROM device_addresses a WHERE a.device_id=devices.id), '') FROM devices`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []LoginAccount{}
	for rows.Next() {
		var a LoginAccount
		var u, w, addrs string
		if err := rows.Scan(&a.DeviceID, &a.Host, &a.Host2, &a.Method, &u, &w, &a.Source, &addrs); err != nil {
			return nil, err
		}
		if addrs != "" {
			a.Addrs = strings.Split(addrs, ",")
		}
		for _, name := range []string{u, w} {
			if name != "" {
				a.Users = append(a.Users, strings.ToLower(name))
			}
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// DeviceHost: the host a device is reached at (the attack watch checks a
// "logged in" message against Mayak's own logins there, REVIEW R2).
func (s *Store) DeviceHost(ctx context.Context, id int64) (string, error) {
	var host string
	if err := s.DB.QueryRowContext(ctx, "SELECT host FROM devices WHERE id=?", id).Scan(&host); err != nil {
		return "", err
	}
	return host, nil
}

// held: the router may still hold the address — blocked, or a release that
// did not go through (REVIEW R4).
const held = "NOT (b.action='release' AND b.error='')"

// MarkRelease: ip is to go off every router that may still hold it. Until a
// release went through, PendingReleaseDevices names them. How many there are.
func (s *Store) MarkRelease(ctx context.Context, ip string) (int64, error) {
	res, err := s.DB.ExecContext(ctx, "UPDATE ids_blocks AS b SET action='release', error='deferred: to be released' WHERE ip=? AND "+held, ip)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// BlockedOn: every router that may still hold ip on its list — opted in or
// not, paused or not (a release must reach them all, REVIEW R4).
func (s *Store) BlockedOn(ctx context.Context, ip string) ([]Device, error) {
	rows, err := s.DB.QueryContext(ctx, "SELECT "+deviceCols+" FROM devices d JOIN ids_blocks b ON b.device_id=d.id WHERE b.ip=? AND "+held+" ORDER BY d.id", ip)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Device{}
	for rows.Next() {
		d, err := scanDevice(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *d)
	}
	return out, rows.Err()
}

// HeldOn: the addresses router id may still hold. pendingOnly: only those
// that should be gone from it — a release that did not go through, or a
// block while the router no longer blocks (REVIEW R4).
func (s *Store) HeldOn(ctx context.Context, id int64, pendingOnly bool) ([]string, error) {
	q := "SELECT b.ip FROM ids_blocks b JOIN devices d ON d.id=b.device_id WHERE b.device_id=? AND " + held
	if pendingOnly {
		q += " AND (b.action='release' OR d.ids_block=0)"
	}
	rows, err := s.DB.QueryContext(ctx, q+" ORDER BY b.ip", id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var ip string
		if err := rows.Scan(&ip); err != nil {
			return nil, err
		}
		out = append(out, ip)
	}
	return out, rows.Err()
}

// PendingReleaseDevices: the enabled routers, seen online at their last
// poll, that hold an address they should not (see HeldOn) — retried now and
// then (REVIEW R4).
func (s *Store) PendingReleaseDevices(ctx context.Context) ([]int64, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT DISTINCT d.id FROM ids_blocks b JOIN devices d ON d.id=b.device_id
		WHERE d.enabled=1 AND d.status='online' AND `+held+` AND (b.action='release' OR d.ids_block=0) ORDER BY d.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// SaveLearned keeps Mayak's own address as a router saw it (REVIEW R5).
func (s *Store) SaveLearned(ctx context.Context, ip string, at int64) error {
	_, err := s.DB.ExecContext(ctx, `INSERT INTO ids_learned (ip, at) VALUES (?, ?) ON CONFLICT (ip) DO UPDATE SET at=max(at, excluded.at)`, ip, at)
	return err
}

// Learned: Mayak's own addresses seen since then, with when - and the one
// seen last however long ago: without any, a block after a restart would find
// Mayak's address unknown and end auto mode for good (queue 85, V10).
func (s *Store) Learned(ctx context.Context, since int64) (map[string]int64, error) {
	rows, err := s.DB.QueryContext(ctx, "SELECT ip, at FROM ids_learned WHERE at >= ? OR at = (SELECT max(at) FROM ids_learned)", since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int64{}
	for rows.Next() {
		var ip string
		var at int64
		if err := rows.Scan(&ip, &at); err != nil {
			return nil, err
		}
		out[ip] = at
	}
	return out, rows.Err()
}

// PruneLearned forgets addresses not seen since before, but the last one.
func (s *Store) PruneLearned(ctx context.Context, before int64) error {
	_, err := s.DB.ExecContext(ctx, "DELETE FROM ids_learned WHERE at < ? AND at < (SELECT max(at) FROM ids_learned)", before)
	return err
}

// WaitingBlock: a block that did not go through on one router while the
// address is still listed (audit D1).
type WaitingBlock struct {
	IP       string
	DeviceID int64
	Error    string // what came of the last try
	Until    int64  // the address is listed until then (epoch ms)
	Blocks   bool   // the router still blocks and is not paused
}

// WaitingBlocks: the blocks not written yet, by router, the addresses seen
// last first.
func (s *Store) WaitingBlocks(ctx context.Context, now int64) ([]WaitingBlock, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT b.ip, b.device_id, b.error, o.until, d.ids_block=1 AND d.enabled=1
		FROM ids_blocks b JOIN ids_offenders o ON o.ip=b.ip JOIN devices d ON d.id=b.device_id
		WHERE b.action='block' AND b.error<>'' AND o.until>? ORDER BY b.device_id, o.last_seen DESC, b.ip`, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []WaitingBlock
	for rows.Next() {
		var w WaitingBlock
		if err := rows.Scan(&w.IP, &w.DeviceID, &w.Error, &w.Until, &w.Blocks); err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

// NewBlocksSince: when each address listed since then (epoch ms) was first
// written to a router, oldest first: the new blocks the safety stop counts.
func (s *Store) NewBlocksSince(ctx context.Context, since int64) ([]int64, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT min(b.at) FROM ids_blocks b JOIN ids_offenders o ON o.ip=b.ip
		WHERE b.action='block' AND b.at>=? AND o.first_seen>=? GROUP BY b.ip ORDER BY 1`, since, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var at int64
		if err := rows.Scan(&at); err != nil {
			return nil, err
		}
		out = append(out, at)
	}
	return out, rows.Err()
}

// BlockedSince: the routers with a result of blocking ip, written or not,
// since then (epoch ms).
func (s *Store) BlockedSince(ctx context.Context, ip string, since int64) (map[int64]bool, error) {
	rows, err := s.DB.QueryContext(ctx, "SELECT device_id FROM ids_blocks WHERE ip=? AND action='block' AND at>=?", ip, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]bool{}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, rows.Err()
}
