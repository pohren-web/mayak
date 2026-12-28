package fleet

// Certificates on the routers (SPEC M16.7): read with the slow part of a
// poll, kept as last read. Only the name, the common name and the end of the
// validity — never a key.

import (
	"context"
	"time"
)

// CertSnap is one certificate of a router.
type CertSnap struct {
	Name       string
	CommonName string
	Expires    time.Time
}

// DeviceCert is a certificate as the API shows it.
type DeviceCert struct {
	DeviceID   int64  `json:"-"`
	Name       string `json:"name"`
	CommonName string `json:"commonName"`
	Expires    string `json:"expires"`  // UTC, "2027-08-13 10:00:00"
	DaysLeft   int    `json:"daysLeft"` // negative: expired that many days ago
	ExpiresMs  int64  `json:"-"`
}

func replaceCerts(ctx context.Context, tx querier, id int64, list []CertSnap) error {
	if _, err := tx.ExecContext(ctx, "DELETE FROM device_certs WHERE device_id=?", id); err != nil {
		return err
	}
	for _, c := range list {
		if _, err := tx.ExecContext(ctx, "INSERT OR REPLACE INTO device_certs (device_id, name, common_name, expires) VALUES (?,?,?,?)",
			id, c.Name, nullStr(c.CommonName), c.Expires.UnixMilli()); err != nil {
			return err
		}
	}
	return nil
}

// Certs lists the certificates of the devices given, the earliest end first.
func (s *Store) Certs(ctx context.Context, ids []int64, now time.Time) ([]DeviceCert, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	in, args := idList(ids)
	rows, err := s.DB.QueryContext(ctx, `SELECT device_id, name, COALESCE(common_name, ''), expires FROM device_certs
		WHERE device_id IN (`+in+`) ORDER BY expires, device_id, name`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DeviceCert
	for rows.Next() {
		var c DeviceCert
		var ms int64
		if err := rows.Scan(&c.DeviceID, &c.Name, &c.CommonName, &ms); err != nil {
			return nil, err
		}
		t := time.UnixMilli(ms)
		c.Expires = t.UTC().Format("2006-01-02 15:04:05")
		c.DaysLeft = daysLeft(t, now)
		out = append(out, c)
	}
	return out, rows.Err()
}

// daysLeft: whole days until t; an end that has passed counts as -1 at once.
func daysLeft(t, now time.Time) int {
	d := t.Sub(now)
	if d < 0 {
		return int(d/(24*time.Hour)) - 1
	}
	return int(d / (24 * time.Hour))
}

// CertsEnding: the certificates of enabled devices that end before t (the
// earliest first), for the webhook warning.
func (s *Store) CertsEnding(ctx context.Context, before, now time.Time) ([]DeviceCert, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT c.device_id, c.name, COALESCE(c.common_name, ''), c.expires FROM device_certs c
		JOIN devices d ON d.id = c.device_id WHERE d.enabled = 1 AND c.expires < ? ORDER BY c.expires, c.device_id, c.name`, before.UnixMilli())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DeviceCert
	for rows.Next() {
		var c DeviceCert
		var ms int64
		if err := rows.Scan(&c.DeviceID, &c.Name, &c.CommonName, &ms); err != nil {
			return nil, err
		}
		t := time.UnixMilli(ms)
		c.Expires = t.UTC().Format("2006-01-02 15:04:05")
		c.ExpiresMs = ms
		c.DaysLeft = daysLeft(t, now)
		out = append(out, c)
	}
	return out, rows.Err()
}

// CertWarned records that a certificate was told at a stage ('soon' or
// 'expired'); false when it had been already.
func (s *Store) CertWarned(ctx context.Context, c DeviceCert, stage string, now time.Time) (bool, error) {
	res, err := s.DB.ExecContext(ctx, `INSERT OR IGNORE INTO cert_warnings (device_id, name, expires, stage, at) VALUES (?,?,?,?,?)`,
		c.DeviceID, c.Name, c.ExpiresMs, stage, now.UnixMilli())
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// PruneCertWarnings forgets the warnings of certificates a router no longer
// has (or has with another end).
func (s *Store) PruneCertWarnings(ctx context.Context) error {
	_, err := s.DB.ExecContext(ctx, `DELETE FROM cert_warnings WHERE NOT EXISTS (SELECT 1 FROM device_certs c
		WHERE c.device_id = cert_warnings.device_id AND c.name = cert_warnings.name AND c.expires = cert_warnings.expires)`)
	return err
}
