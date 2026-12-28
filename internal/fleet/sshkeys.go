package fleet

// SSH keys Mayak signs in to routers with (queue 118). The private part is
// read only by the poller, through Target.

import (
	"context"
	"database/sql"
	"errors"
	"strings"

	"mayak/internal/routeros"
)

// SSHKey as admins of every site see it: never the private part.
type SSHKey struct {
	ID          int64  `json:"id"`
	Name        string `json:"name"`
	Public      string `json:"public"`
	Fingerprint string `json:"fingerprint"`
	CreatedAt   int64  `json:"createdAt"` // epoch ms
	By          string `json:"by"`
	Devices     int    `json:"devices"` // that sign in with it
}

const maxSSHKeys = 20

func (s *Store) SSHKeys(ctx context.Context) ([]SSHKey, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT k.id, k.name, k.public, k.fingerprint, k.created_at, k.by_user,
		(SELECT COUNT(*) FROM devices d WHERE d.ssh_key_id = k.id) FROM ssh_keys k ORDER BY k.name COLLATE NOCASE`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SSHKey{}
	for rows.Next() {
		var k SSHKey
		if err := rows.Scan(&k.ID, &k.Name, &k.Public, &k.Fingerprint, &k.CreatedAt, &k.By, &k.Devices); err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// CreateSSHKey makes a new pair under a name of its own.
func (s *Store) CreateSSHKey(ctx context.Context, name, by string) (*SSHKey, error) {
	name = strings.TrimSpace(name)
	list, err := s.SSHKeys(ctx)
	if err != nil {
		return nil, err
	}
	if len(list) >= maxSSHKeys {
		return nil, fail(ErrConflict, "at most 20 SSH keys: delete one that no device uses")
	}
	for _, k := range list {
		if strings.EqualFold(k.Name, name) {
			return nil, fail(ErrConflict, "an SSH key with this name exists")
		}
	}
	private, public, fp, err := routeros.NewKey()
	if err != nil {
		return nil, err
	}
	enc, err := s.Box.Encrypt(private)
	if err != nil {
		return nil, err
	}
	k := &SSHKey{Name: name, Public: public, Fingerprint: fp, CreatedAt: now().UnixMilli(), By: by}
	res, err := s.DB.ExecContext(ctx, "INSERT INTO ssh_keys (name, public, fingerprint, private_enc, created_at, by_user) VALUES (?,?,?,?,?,?)",
		k.Name, k.Public, k.Fingerprint, enc, k.CreatedAt, k.By)
	if err != nil {
		return nil, err
	}
	k.ID, err = res.LastInsertId()
	return k, err
}

// DeleteSSHKey removes a key no device uses; its name for the activity log.
func (s *Store) DeleteSSHKey(ctx context.Context, id int64) (string, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	var name string
	var used int
	if err := tx.QueryRowContext(ctx, "SELECT name, (SELECT COUNT(*) FROM devices WHERE ssh_key_id = ssh_keys.id) FROM ssh_keys WHERE id = ?", id).Scan(&name, &used); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", fail(ErrNotFound, "not found")
		}
		return "", err
	}
	if used > 0 {
		return "", fail(ErrConflict, "devices sign in with this key: give them another one, or a password, first")
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM ssh_keys WHERE id = ?", id); err != nil {
		return "", err
	}
	return name, tx.Commit()
}

// keyRules checks an edit of cur (nil: a new device) for the rules of SSH
// keys. A key is worth a login on every router that has its public part, and
// nobody types it in: so only a signed-in admin of all sites (in.Source) says
// where it goes. An admin of one site would reach another site's routers with
// it. who prefixes an error.
func keyRules(cur *Device, in DeviceInput, who string) error {
	var was *int64
	method := "ssh"
	if cur != nil {
		was, method = cur.SSHKeyID, cur.Method
	}
	if in.Method != nil {
		method = *in.Method
	}
	key := was
	if in.SSHKeyID.Set {
		if key = nil; !in.SSHKeyID.Null {
			key = &in.SSHKeyID.V
		}
	}
	if key == nil {
		return nil
	}
	if method != "ssh" {
		return fail(ErrInvalid, who+"sshKeyId: only with method ssh; REST signs in with a password")
	}
	if in.Password != nil && *in.Password != "" {
		return fail(ErrInvalid, who+"an SSH key or a password, not both")
	}
	if in.Source {
		return nil
	}
	if was == nil || *was != *key {
		return fail(ErrForbidden, who+"only a signed-in admin of all sites has a device sign in with an SSH key")
	}
	if movedBy(cur, in) || in.Host2 != nil && !sameHost(*in.Host2, deref(cur.Host2)) ||
		in.Username != nil && strings.TrimSpace(*in.Username) != deref(cur.Username) {
		return fail(ErrForbidden, who+"this device signs in with an SSH key: only a signed-in admin of all sites changes its address or user")
	}
	return nil
}
