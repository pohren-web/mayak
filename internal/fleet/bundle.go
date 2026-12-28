package fleet

// Device bundles (SPEC M2.7): devices carried to another Mayak with their
// credentials. Here only the data: what a device takes with it and how a
// bundle's devices come in. Encryption with the passphrase is the API's
// (internal/secret); a bundle never rests anywhere in plain text.
//
// A device keeps its pinned identity (SSH host key, REST certificate, serial,
// software-id): the new instance checks the router it reaches against what
// the old one knew, from its very first contact (M16.1). It does not take
// its PoE link (ids are the instance's own), its pause, nor the automatic
// blocking switch (ADR-0008: a write to the router, opted in on each
// instance by itself).

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"mayak/internal/auth"
)

// BundleDevice: one device as a bundle carries it.
type BundleDevice struct {
	Name           string         `json:"name"`
	Host           string         `json:"host"`
	Site           string         `json:"site,omitempty"` // by name: ids are the instance's own
	Method         string         `json:"method"`
	SSHPort        int            `json:"sshPort"`
	APIPort        int            `json:"apiPort"`
	SNMPPort       int            `json:"snmpPort"`
	Username       string         `json:"username,omitempty"`
	Password       string         `json:"password,omitempty"`
	SSHKey         string         `json:"sshKey,omitempty"` // the name of the key it signed in with; the key itself stays
	WriteUsername  string         `json:"writeUsername,omitempty"`
	WritePassword  string         `json:"writePassword,omitempty"`
	SNMPCommunity  string         `json:"snmpCommunity,omitempty"`
	PollIntervalMs *int64         `json:"pollIntervalMs,omitempty"`
	Enabled        bool           `json:"enabled"`
	Notes          string         `json:"notes,omitempty"`
	Tags           []string       `json:"tags,omitempty"`
	Role           string         `json:"role,omitempty"`  // set by hand; "": told from the model
	Host2          string         `json:"host2,omitempty"` // the second address (SPEC M17.8)
	Thresholds     map[string]int `json:"thresholds,omitempty"`
	SSHHostKey     string         `json:"sshHostKey,omitempty"`
	TLSFingerprint string         `json:"tlsFingerprint,omitempty"`
	Serial         string         `json:"serial,omitempty"`
	SoftwareID     string         `json:"softwareId,omitempty"`
}

func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// BundleOf reads the devices u sees, by id, with their secrets in plain text
// (for the API to seal at once). An id u does not see is an error, as for
// a single device.
func (s *Store) BundleOf(ctx context.Context, u *auth.User, ids []int64) ([]BundleDevice, error) {
	siteName := map[int64]string{}
	rows, err := s.DB.QueryContext(ctx, "SELECT id, name FROM sites")
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id int64
		var name string
		if err := rows.Scan(&id, &name); err != nil {
			rows.Close()
			return nil, err
		}
		siteName[id] = name
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]BundleDevice, 0, len(ids))
	for _, id := range ids {
		d, err := s.GetDevice(ctx, u, id)
		if err != nil {
			return nil, err
		}
		b := BundleDevice{Name: d.Name, Host: d.Host, Method: d.Method, SSHPort: d.SSHPort, APIPort: d.APIPort, SNMPPort: d.SNMPPort,
			Username: deref(d.Username), WriteUsername: deref(d.WriteUsername), PollIntervalMs: d.PollIntervalMs,
			Enabled: d.Enabled || d.Paused, Notes: deref(d.Notes), Tags: d.Tags, Role: deref(d.RoleSet), Host2: deref(d.Host2), Thresholds: d.Thresholds,
			SSHHostKey: deref(d.SSHHostKey), TLSFingerprint: deref(d.TLSFingerprint), Serial: deref(d.Serial), SoftwareID: deref(d.SoftwareID)}
		if d.SiteID != nil {
			b.Site = siteName[*d.SiteID]
		}
		if d.SSHKeyID != nil { // the password from before the key is not its way in any more
			b.SSHKey, d.PasswordEnc = deref(d.SSHKeyName), ""
		}
		for _, p := range []struct {
			enc string
			to  *string
		}{{d.PasswordEnc, &b.Password}, {d.WritePasswordEnc, &b.WritePassword}, {d.CommunityEnc, &b.SNMPCommunity}} {
			if p.enc == "" {
				continue
			}
			if *p.to, err = s.Box.Decrypt(p.enc); err != nil {
				return nil, fmt.Errorf("%s: a stored secret cannot be decrypted", d.Name)
			}
		}
		out = append(out, b)
	}
	return out, nil
}

// SiteIDByName: the id of the site called name (case-insensitive), or nil.
func (s *Store) SiteIDByName(ctx context.Context, name string) (*int64, error) {
	var id int64
	err := s.DB.QueryRowContext(ctx, "SELECT id FROM sites WHERE name = ? COLLATE NOCASE ORDER BY id LIMIT 1", strings.TrimSpace(name)).Scan(&id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	return &id, nil
}

// SameDevice: a device here with this host, method and port (that of its
// method), or "": the one a bundle's device would duplicate. A user who does
// not see it learns that it is there, not its name (S5).
func (s *Store) SameDevice(ctx context.Context, u *auth.User, host, method string, port int) (string, error) {
	col := map[string]string{"ssh": "ssh_port", "rest": "api_port", "snmp": "snmp_port"}[method]
	if col == "" {
		return "", nil
	}
	var name string
	var site *int64
	err := s.DB.QueryRowContext(ctx, "SELECT name, site_id FROM devices WHERE host = ? COLLATE NOCASE AND method = ? AND "+col+" = ? ORDER BY id LIMIT 1",
		strings.TrimSpace(host), method, port).Scan(&name, &site)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if u != nil && !u.CanAccessSite(site) {
		return "already here, at a site you do not see", nil
	}
	return "already here as " + name, nil
}

// Pins: the identity a bundle's device brings.
type Pins struct{ SSHHostKey, TLSFingerprint, Serial, SoftwareID string }

// ImportDevices adds the devices in one transaction: all or none. Each input
// was validated as a new device; pins become its pinned identity.
func (s *Store) ImportDevices(ctx context.Context, ins []DeviceInput, pins []Pins) ([]int64, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	ids := make([]int64, 0, len(ins))
	for i, in := range ins {
		id, err := s.createDevice(ctx, tx, in)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", strings.TrimSpace(*in.Name), err)
		}
		p := pins[i]
		if _, err := tx.ExecContext(ctx, "UPDATE devices SET ssh_host_key=?, tls_fingerprint=?, serial=?, software_id=? WHERE id=?",
			emptyToNil(&p.SSHHostKey), emptyToNil(&p.TLSFingerprint), emptyToNil(&p.Serial), emptyToNil(&p.SoftwareID), id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, tx.Commit()
}
