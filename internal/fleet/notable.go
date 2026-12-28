package fleet

// Changes of a router's configuration that matter for its protection (queue
// 165): found by internal/backup between two copies and by the poll among the
// accounts, listed until an admin has seen them. Names of rules, users and
// accounts are for admins only, as backups are.

import (
	"context"
	"encoding/json"
	"slices"
	"time"

	"mayak/internal/auth"
)

// Notable: one such change (the kinds: internal/backup/notable.go and below).
type Notable struct {
	Kind string `json:"kind"`
	Name string `json:"name"` // which one: a service, the comment of a rule, a user name
	Line int    `json:"line"` // in the newer copy, from 1; 0: it is gone from there, or an account
}

const (
	NotableAccount = "account-new"    // an account on the router that was not there, or was off
	NotableRights  = "account-rights" // an account got full rights
)

// NewAccounts: what became of the accounts of a router between two reads that
// matters; own: the accounts Mayak itself uses.
func NewAccounts(before, after []AccountSnap, own ...string) []Notable {
	out := []Notable{}
	if len(before) == 0 { // never read: everything would be new
		return out
	}
	for _, a := range after {
		if a.Disabled || slices.Contains(own, a.Name) {
			continue
		}
		i := slices.IndexFunc(before, func(b AccountSnap) bool { return b.Name == a.Name })
		switch {
		case i < 0 || before[i].Disabled:
			out = append(out, Notable{Kind: NotableAccount, Name: a.Name})
		case a.Rights == "full" && before[i].Rights != "full" && before[i].Rights != "":
			out = append(out, Notable{Kind: NotableRights, Name: a.Name})
		}
	}
	return out
}

// notableKept: how long they are kept, seen or not; notableMost: of one change.
const (
	notableKept = 90 * 24 * time.Hour
	notableMost = 100
)

// AddNotable keeps the changes of one device; backup, previous: 0 = none.
func (s *Store) AddNotable(ctx context.Context, device, backup, previous int64, items []Notable) error {
	if len(items) == 0 {
		return nil
	}
	b, err := json.Marshal(items[:min(len(items), notableMost)])
	if err != nil {
		return err
	}
	ref := func(id int64) any {
		if id == 0 {
			return nil
		}
		return id
	}
	at := now()
	if _, err := s.DB.ExecContext(ctx, "DELETE FROM notable_changes WHERE at < ?", at.Add(-notableKept).UnixMilli()); err != nil {
		return err
	}
	_, err = s.DB.ExecContext(ctx, `INSERT INTO notable_changes (device_id, at, backup_id, previous_id, items) SELECT id, ?, ?, ?, ? FROM devices WHERE id=?`,
		at.UnixMilli(), ref(backup), ref(previous), string(b), device)
	return err
}

// NotableChange: the changes noticed at one time.
type NotableChange struct {
	ID         int64     `json:"id"`
	DeviceID   int64     `json:"deviceId"`
	Device     string    `json:"device"`
	Site       *string   `json:"site"`
	At         int64     `json:"at"`
	BackupID   *int64    `json:"backupId"` // both there: the copies can be compared
	PreviousID *int64    `json:"previousId"`
	Items      []Notable `json:"items"`
	SeenBy     *string   `json:"seenBy"`
	SeenAt     *int64    `json:"seenAt"`
}

// NotableChanges of the devices u sees, the newest first; seen: the ones an
// admin has seen as well.
func (s *Store) NotableChanges(ctx context.Context, u *auth.User, seen bool) ([]NotableChange, error) {
	where, args := u.DeviceFilter("d")
	if !seen {
		where = "(" + where + ") AND c.seen_at IS NULL"
	}
	out := []NotableChange{}
	err := s.eachRow(ctx, func(scan func(...any) error) error {
		var c NotableChange
		var items string
		if err := scan(&c.ID, &c.DeviceID, &c.Device, &c.Site, &c.At, &c.BackupID, &c.PreviousID, &items, &c.SeenBy, &c.SeenAt); err != nil {
			return err
		}
		out = append(out, c)
		return json.Unmarshal([]byte(items), &out[len(out)-1].Items)
	}, `SELECT c.id, d.id, d.name, s.name, c.at, c.backup_id, c.previous_id, c.items, c.seen_by, c.seen_at
		FROM notable_changes c JOIN devices d ON d.id = c.device_id LEFT JOIN sites s ON s.id = d.site_id
		WHERE `+where+` ORDER BY c.at DESC, c.id DESC LIMIT 500`, args...)
	return out, err
}

// SeeNotable marks one as seen; ErrNotFound: not there, or not u's.
func (s *Store) SeeNotable(ctx context.Context, u *auth.User, id int64) (NotableChange, error) {
	list, err := s.NotableChanges(ctx, u, true)
	if err != nil {
		return NotableChange{}, err
	}
	i := slices.IndexFunc(list, func(c NotableChange) bool { return c.ID == id })
	if i < 0 {
		return NotableChange{}, &Error{Kind: ErrNotFound, Msg: "change not found"}
	}
	_, err = s.DB.ExecContext(ctx, "UPDATE notable_changes SET seen_by=?, seen_at=? WHERE id=? AND seen_at IS NULL", u.Username, now().UnixMilli(), id)
	return list[i], err
}
