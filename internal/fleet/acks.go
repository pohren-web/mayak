package fleet

// Acknowledged issues (SPEC M17.3): an operator says an item is known and
// why, for a time or - a patch gap - until MikroTik releases something newer;
// the item leaves the dashboard and the Security page for an "acknowledged"
// list and comes back by itself.

import (
	"context"
	"database/sql"
	"slices"
	"strings"
	"time"

	"mayak/internal/auth"
)

// AckKinds: the items that can be acknowledged. "upgrade": a router behind
// the latest of its channel (the Upgrades page); "status": a device in a
// status that needs attention (ref: the status; another status raises it again).
// "uplink-speed": an uplink below its usual speed (ref: PortSpeed.AckRef;
// another speed raises it again). "log-silent": a router that stopped sending
// its log (ref: LogSource.AckRef; the next silence raises it again).
var AckKinds = []string{"flagged", "cve", "patch-gap", "open-service", "certificate", "alert", "digest", "upgrade", "status", "uplink-speed", "log-silent", RouterAccountKind, ConfigRuleKind, HardeningKind}

// RouterAccountKind: an account on a router worth a look (queue 64; ref:
// AccountIssue.AckRef). Account names are for admins only, so are these.
const RouterAccountKind = "router-account"

// ConfigRuleKind: a device that differs from a rule of the reference
// configuration (queue 67; ref: the rule's name). For admins only as well.
const ConfigRuleKind = "config-rule"

// HardeningKind: something to improve on a router that is wanted as it is
// (queue 166; ref: the id of the advice). For admins only as well.
const HardeningKind = "hardening"

// AdminAckKinds: the kinds only admins see, add and remove.
var AdminAckKinds = []string{RouterAccountKind, ConfigRuleKind, HardeningKind}

// UntilReleaseKinds: the kinds that can be acknowledged until a newer release.
var UntilReleaseKinds = []string{"patch-gap", "upgrade"}

// Ack is one acknowledged item.
type Ack struct {
	Kind       string  `json:"kind"`
	DeviceID   int64   `json:"deviceId"`
	DeviceName string  `json:"deviceName"`
	Ref        string  `json:"ref"`
	Reason     string  `json:"reason"`
	By         string  `json:"by"`
	At         string  `json:"at"`      // "YYYY-MM-DD HH:MM:SS" UTC
	Until      *string `json:"until"`   // nil: until a newer release
	Release    string  `json:"release"` // the newest fix when acknowledged (patch gap)
}

// AckKey: kind, device and ref.
type AckKey struct {
	Kind     string
	DeviceID int64
	Ref      string
}

// AckSet: the active acknowledgements by key.
type AckSet map[AckKey]Ack

// Has: is the item acknowledged now.
func (a AckSet) Has(kind string, deviceID int64, ref string) bool {
	_, ok := a[AckKey{kind, deviceID, ref}]
	return ok
}

// AnyFor: is any item of this kind acknowledged on the device.
func (a AckSet) AnyFor(kind string, deviceID int64) bool {
	for k := range a {
		if k.Kind == kind && k.DeviceID == deviceID {
			return true
		}
	}
	return false
}

// HasRelease: is the item (patch-gap: the newest fix the device misses;
// upgrade: the latest of its channel) acknowledged for this release - until
// a newer one, or for a time whatever the release.
func (a AckSet) HasRelease(kind string, deviceID int64, release string) bool {
	x, ok := a[AckKey{kind, deviceID, ""}]
	return ok && (x.Until != nil || x.Release == release)
}

func fmtMs(ms int64) string { return time.UnixMilli(ms).UTC().Format(time.DateTime) }

// Acks returns the active acknowledgements of the devices u sees (u nil:
// all); expired ones are left out (and removed now and then by AddAcks).
func (s *Store) Acks(ctx context.Context, u *auth.User) ([]Ack, error) {
	where, args := "1=1", []any(nil)
	if u != nil {
		where, args = u.DeviceFilter("d")
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT a.kind, a.device_id, d.name, a.ref, a.reason, a.by_user, a.at, a.until, COALESCE(a.release, '')
		FROM acks a JOIN devices d ON d.id = a.device_id WHERE (a.until IS NULL OR a.until > ?) AND `+where+`
		ORDER BY a.at DESC, d.name, a.kind, a.ref`, append([]any{now().UnixMilli()}, args...)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Ack{}
	for rows.Next() {
		var a Ack
		var at int64
		var until sql.NullInt64
		if err := rows.Scan(&a.Kind, &a.DeviceID, &a.DeviceName, &a.Ref, &a.Reason, &a.By, &at, &until, &a.Release); err != nil {
			return nil, err
		}
		a.At = fmtMs(at)
		if until.Valid {
			t := fmtMs(until.Int64)
			a.Until = &t
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// AckSetOf: Acks by key.
func (s *Store) AckSetOf(ctx context.Context, u *auth.User) (AckSet, error) {
	list, err := s.Acks(ctx, u)
	if err != nil {
		return nil, err
	}
	set := AckSet{}
	for _, a := range list {
		set[AckKey{a.Kind, a.DeviceID, a.Ref}] = a
	}
	return set, nil
}

// AckInput: what is acknowledged, why and for how long.
type AckInput struct {
	Kind      string
	DeviceIDs []int64
	Ref       string
	Reason    string
	By        string
	Until     *time.Time // nil: until a newer release (Release)
	Release   string
}

// AddAcks stores (or renews) one acknowledgement per device, in one write.
// The caller checked who may and that each device is seen.
func (s *Store) AddAcks(ctx context.Context, in AckInput) error {
	if !slices.Contains(AckKinds, in.Kind) {
		return fail(ErrInvalid, "kind: one of "+strings.Join(AckKinds, ", "))
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	at := now().UnixMilli()
	if _, err := tx.ExecContext(ctx, "DELETE FROM acks WHERE until IS NOT NULL AND until <= ?", at); err != nil {
		return err
	}
	var until, release any
	if in.Until != nil {
		until = in.Until.UnixMilli()
	} else {
		release = in.Release
	}
	for _, id := range in.DeviceIDs {
		if _, err := tx.ExecContext(ctx, `INSERT INTO acks (kind, device_id, ref, reason, by_user, at, until, release) VALUES (?,?,?,?,?,?,?,?)
			ON CONFLICT (kind, device_id, ref) DO UPDATE SET reason=excluded.reason, by_user=excluded.by_user, at=excluded.at,
			until=excluded.until, release=excluded.release`, in.Kind, id, in.Ref, in.Reason, in.By, at, until, release); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// DeleteAck brings an item back at once; false: it was not acknowledged.
func (s *Store) DeleteAck(ctx context.Context, kind string, deviceID int64, ref string) (bool, error) {
	res, err := s.DB.ExecContext(ctx, "DELETE FROM acks WHERE kind=? AND device_id=? AND ref=?", kind, deviceID, ref)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}
