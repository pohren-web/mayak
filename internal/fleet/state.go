package fleet

// The state of the router itself (queue 63-66, SPEC M3.4, M4.4, M4.6, M4.7,
// M9): flash memory, clock, accounts, DHCP pools, tunnels, as the poller
// last read them. A part not read this time keeps what it was.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	"mayak/internal/auth"
)

// StorageSnap is the router's flash memory (queue 63).
type StorageSnap struct {
	Free      int64    `json:"free"` // bytes
	Total     int64    `json:"total"`
	BadBlocks *float64 `json:"badBlocks"` // percent; nil: the router does not say (a CHR)
}

// ClockSnap: how far the router's clock is from Mayak's, and its NTP client.
type ClockSnap struct {
	Offset     *int64        `json:"offset"` // seconds, + = ahead; nil: not read
	NTPEnabled *bool         `json:"ntpEnabled"`
	NTPStatus  string        `json:"ntpStatus"`
	GMT        time.Duration `json:"-"` // how far its local time is from UTC; not stored
}

// AccountSnap is an account on the router (queue 64); never a password.
type AccountSnap struct {
	Name      string   `json:"name"`
	Group     string   `json:"group"`
	Rights    string   `json:"rights"` // full | write | read | "" (its group is not known)
	Addresses []string `json:"addresses"`
	Disabled  bool     `json:"disabled"`
	Expired   bool     `json:"expired"`
	Comment   string   `json:"comment"`
	LastLogin string   `json:"lastLogin"` // "" where RouterOS does not say
}

// PoolSnap is an address pool the router's DHCP servers use (queue 65), with
// the pools it goes on to when full counted in.
type PoolSnap struct {
	Name    string   `json:"name"`
	Servers []string `json:"servers"`
	Total   int      `json:"total"`
	Used    int      `json:"used"`
}

// Percent of the pool in use, rounded down: 100 is really full.
func (p PoolSnap) Percent() int {
	if p.Total <= 0 {
		return 0
	}
	return p.Used * 100 / p.Total
}

// TunnelSnap is a WireGuard peer or an IPsec policy (queue 66).
type TunnelSnap struct {
	ID         string `json:"id"`
	Kind       string `json:"kind"` // wireguard | ipsec
	Name       string `json:"name"`
	Detail     string `json:"detail"`
	Up         bool   `json:"up"`
	HandshakeS *int64 `json:"handshakeS"` // WireGuard: seconds since the last one when read; nil = never
	Phase      string `json:"phase"`      // IPsec: ph2-state
	// epoch ms, set when stored (keepTimes): since when it is up or down, and
	// when it last went down; nil: not seen to change
	Since    *int64 `json:"since"`
	LastDown *int64 `json:"lastDown"`
}

// RouterState is what is stored; a nil part was never read.
type RouterState struct {
	Storage    *StorageSnap  `json:"storage"`
	StorageAt  *int64        `json:"storageAt"` // epoch ms
	Clock      *ClockSnap    `json:"clock"`
	ClockAt    *int64        `json:"clockAt"`
	Pools      []PoolSnap    `json:"pools"`
	PoolsAt    *int64        `json:"poolsAt"`
	Tunnels    []TunnelSnap  `json:"tunnels"`
	TunnelsAt  *int64        `json:"tunnelsAt"`
	Watched    []string      `json:"watched"`            // ids of the tunnels watched
	Accounts   []AccountSnap `json:"accounts,omitempty"` // for admins only: left out by the API else
	AccountsAt *int64        `json:"accountsAt,omitempty"`
}

func recordState(ctx context.Context, tx querier, id int64, snap Snapshot) error {
	if snap.Storage == nil && snap.Clock == nil && snap.Accounts == nil && snap.Pools == nil && snap.Tunnels == nil && snap.VPNUsers == nil {
		return nil
	}
	if _, err := tx.ExecContext(ctx, "INSERT OR IGNORE INTO router_state (device_id) VALUES (?)", id); err != nil {
		return err
	}
	at := now().UnixMilli()
	set := func(cols string, args ...any) error {
		_, err := tx.ExecContext(ctx, "UPDATE router_state SET "+cols+" WHERE device_id=?", append(args, at, id)...)
		return err
	}
	list := func(col string, v any) error {
		b, _ := json.Marshal(v)
		return set(col+"=?, "+col+"_at=?", string(b))
	}
	var errs []error
	if s := snap.Storage; s != nil {
		errs = append(errs, set("storage_free=?, storage_total=?, bad_blocks=?, storage_at=?", s.Free, s.Total, s.BadBlocks))
	}
	if c := snap.Clock; c != nil {
		errs = append(errs, set("clock_offset=?, ntp_enabled=?, ntp_status=?, clock_at=?", c.Offset, c.NTPEnabled, nullStr(c.NTPStatus)))
	}
	if snap.Accounts != nil {
		errs = append(errs, list("accounts", snap.Accounts))
	}
	if snap.Pools != nil {
		errs = append(errs, list("pools", snap.Pools))
	}
	if snap.VPNUsers != nil {
		errs = append(errs, recordVPNUsers(ctx, tx, id, snap.VPNUsers))
	}
	if snap.Tunnels != nil {
		tunnels, err := keepTimes(ctx, tx, id, snap.Tunnels, at)
		if err == nil {
			err = list("tunnels", tunnels)
		}
		errs = append(errs, err)
	}
	return errors.Join(append(errs, recordFilling(ctx, tx, id, snap))...)
}

// RouterState of a device u sees.
func (s *Store) RouterState(ctx context.Context, u *auth.User, id int64) (*RouterState, error) {
	if _, err := s.GetDevice(ctx, u, id); err != nil {
		return nil, err
	}
	return s.routerState(ctx, id)
}

func (s *Store) routerState(ctx context.Context, id int64) (*RouterState, error) {
	var free, total, offset sql.NullInt64
	var bad sql.NullFloat64
	var ntp sql.NullBool
	var status, accounts, pools, tunnels, watched sql.NullString
	out := &RouterState{}
	err := s.DB.QueryRowContext(ctx, `SELECT r.storage_free, r.storage_total, r.bad_blocks, r.storage_at, r.clock_offset, r.ntp_enabled, r.ntp_status, r.clock_at,
		r.accounts, r.accounts_at, r.pools, r.pools_at, r.tunnels, r.tunnels_at, d.watched_tunnels
		FROM devices d LEFT JOIN router_state r ON r.device_id = d.id WHERE d.id=?`, id).Scan(&free, &total, &bad, &out.StorageAt, &offset, &ntp, &status, &out.ClockAt,
		&accounts, &out.AccountsAt, &pools, &out.PoolsAt, &tunnels, &out.TunnelsAt, &watched)
	if err != nil {
		return nil, err
	}
	if out.StorageAt != nil {
		out.Storage = &StorageSnap{Free: free.Int64, Total: total.Int64}
		if bad.Valid {
			out.Storage.BadBlocks = &bad.Float64
		}
	}
	if out.ClockAt != nil {
		out.Clock = &ClockSnap{NTPStatus: status.String}
		if offset.Valid {
			out.Clock.Offset = &offset.Int64
		}
		if ntp.Valid {
			out.Clock.NTPEnabled = &ntp.Bool
		}
	}
	for _, x := range []struct {
		raw sql.NullString
		dst any
	}{{accounts, &out.Accounts}, {pools, &out.Pools}, {tunnels, &out.Tunnels}} {
		if x.raw.Valid {
			if err := json.Unmarshal([]byte(x.raw.String), x.dst); err != nil {
				return nil, err
			}
		}
	}
	out.Watched = parseWatched(watched)
	return out, nil
}

func parseWatched(v sql.NullString) []string {
	out := []string{}
	if v.Valid {
		json.Unmarshal([]byte(v.String), &out)
	}
	return out
}

// MaxWatchedTunnels on one device.
const MaxWatchedTunnels = 32

// WatchTunnels chooses the tunnels whose going down and coming up is told.
// Only ones the router has, or that were watched before.
func (s *Store) WatchTunnels(ctx context.Context, u *auth.User, id int64, ids []string) ([]string, error) {
	st, err := s.RouterState(ctx, u, id)
	if err != nil {
		return nil, err
	}
	clean, names, err := pickWatched(st, ids)
	if err != nil {
		return nil, err
	}
	return names, saveWatched(ctx, s.DB, id, clean)
}

// pickWatched checks the ids chosen; names: what they are called.
func pickWatched(st *RouterState, ids []string) (clean, names []string, err error) {
	clean, names = []string{}, []string{}
	for _, x := range ids {
		i := slices.IndexFunc(st.Tunnels, func(t TunnelSnap) bool { return t.ID == x })
		if i < 0 && !slices.Contains(st.Watched, x) {
			return nil, nil, fail(ErrInvalid, "tunnels: the router has no tunnel with the id "+strconv.Quote(x))
		}
		if slices.Contains(clean, x) {
			continue
		}
		clean = append(clean, x)
		if i >= 0 {
			names = append(names, st.Tunnels[i].Name)
		} else {
			names = append(names, x)
		}
	}
	if len(clean) > MaxWatchedTunnels {
		return nil, nil, fail(ErrInvalid, "tunnels: at most 32 watched on a device")
	}
	return clean, names, nil
}

func saveWatched(ctx context.Context, db interface {
	ExecContext(ctx context.Context, q string, args ...any) (sql.Result, error)
}, id int64, clean []string) error {
	var v any
	if len(clean) > 0 {
		b, _ := json.Marshal(clean)
		v = string(b)
	}
	_, err := db.ExecContext(ctx, "UPDATE devices SET watched_tunnels=?, updated_at="+nowMs+" WHERE id=?", v, id)
	return err
}

// TunnelUp: whether a watched tunnel was up when last read; known is false
// when it is gone or no longer watched.
func (s *Store) TunnelUp(ctx context.Context, deviceID int64, tunnel string) (up, known bool) {
	st, err := s.routerState(ctx, deviceID)
	if err != nil || !slices.Contains(st.Watched, tunnel) {
		return false, false
	}
	for _, t := range st.Tunnels {
		if t.ID == tunnel {
			return t.Up, true
		}
	}
	return false, false
}

// DeviceAccounts: the accounts on a router and the ones Mayak itself uses.
type DeviceAccounts struct {
	DeviceID int64
	Accounts []AccountSnap
	Own      []string
}

// RouterAccounts of the devices u sees that are not switched off (queue 64).
func (s *Store) RouterAccounts(ctx context.Context, u *auth.User) ([]DeviceAccounts, error) {
	where, args := u.DeviceFilter("d")
	rows, err := s.DB.QueryContext(ctx, `SELECT d.id, r.accounts, COALESCE(d.username,''), COALESCE(d.write_username,'') FROM router_state r
		JOIN devices d ON d.id = r.device_id WHERE d.enabled=1 AND r.accounts IS NOT NULL AND `+where+` ORDER BY d.name`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DeviceAccounts
	for rows.Next() {
		var a DeviceAccounts
		var raw, poll, write string
		if err := rows.Scan(&a.DeviceID, &raw, &poll, &write); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(raw), &a.Accounts); err != nil {
			return nil, err
		}
		for _, n := range []string{poll, write} {
			if n != "" {
				a.Own = append(a.Own, n)
			}
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// AccountsOf: the accounts on a router as last read, one that is switched off
// or gone silent too: they are asked for when it has to be set up again.
func (s *Store) AccountsOf(ctx context.Context, id int64) ([]AccountSnap, error) {
	out := []AccountSnap{}
	var raw sql.NullString
	err := s.DB.QueryRowContext(ctx, "SELECT accounts FROM router_state WHERE device_id=?", id).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) || err == nil && !raw.Valid {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	return out, json.Unmarshal([]byte(raw.String), &out)
}

// AccountIssue: an account on a router worth a look, and why.
type AccountIssue struct {
	Account  AccountSnap `json:"account"`
	Problems []string    `json:"problems"` // default-name | unexpected | unlimited
	AckRef   string      `json:"ackRef"`   // another problem raises it again
}

// AccountIssues: enabled accounts named admin (the name every attack tries),
// ones not expected (expected empty: not checked; Mayak's own always are)
// and ones with full rights that may sign in from any address.
func AccountIssues(a DeviceAccounts, expected []string) []AccountIssue {
	var out []AccountIssue
	for _, x := range a.Accounts {
		if x.Disabled {
			continue
		}
		var why []string
		if strings.EqualFold(x.Name, "admin") {
			why = append(why, "default-name")
		}
		if len(expected) > 0 && !slices.Contains(expected, x.Name) && !slices.Contains(a.Own, x.Name) {
			why = append(why, "unexpected")
		}
		if x.Rights == "full" && len(x.Addresses) == 0 {
			why = append(why, "unlimited")
		}
		if len(why) > 0 {
			out = append(out, AccountIssue{Account: x, Problems: why, AckRef: x.Name + ": " + strings.Join(why, ", ")})
		}
	}
	return out
}
