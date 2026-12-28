package fleet

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"time"

	"mayak/internal/auth"
	"mayak/internal/secret"
)

func looksEncrypted(s string) bool { return secret.LooksEncrypted(s) }

// ---- poll targets and results ---------------------------------------------------

// Target is what the poller needs to reach a device (secrets still encrypted).
type Target struct {
	ID          int64
	Name, Host  string
	SiteID      *int64
	Method      string
	SSHPort     int
	APIPort     int
	SNMPPort    int
	Username    string
	PasswordEnc string
	KeyEnc      string // the SSH key used instead of the password; "" = none (queue 118)
	// the account for changes (optional): writes use it instead of Username
	WriteUsername, WritePasswordEnc string
	CommunityEnc                    string
	Tags                            []string
	Status                          string
	SSHHostKey                      string
	TLSCert                         string // pinned REST certificate fingerprint
	Serial                          string // stored identity: a different answer is 'other-device'
	SoftwareID                      string
	PollInterval                    time.Duration // 0 = the global interval
	// as the last poll left them: a lower uptime is a restart, another
	// version an upgrade (SPEC M10)
	RouterOS, Uptime string
	Thresholds       map[string]int // the device's own alert limits (SPEC M3.7)
	Flagged          bool           // device-mode flagged as last read (SPEC M9.3)
	Uplinks          []string       // uplinks picked by hand (SPEC M17.2); nil = by comment
	Tunnels          []string       // tunnels watched (queue 66): their ids
	Ports            []string       // interfaces watched (queue 90): their names
	// the second address (SPEC M17.8). Host is where the device is reached
	// now: First, or Second while OnSecond.
	First, Second string
	OnSecond      bool
	SecondOK      *bool // the last check of Second; nil: not checked yet
	SecondChecked time.Time
}

// At: t reached at host (its first or its second address).
func (t Target) At(host string) Target {
	t.Host = host
	t.OnSecond = host == t.Second && host != ""
	return t
}

// withSecond fills the second-address fields and points Host at the address
// the device is polled at now.
func (t *Target) withSecond(host2 *string, active bool, ok *bool, checked *string) {
	t.First = t.Host
	if host2 == nil || *host2 == "" || t.Method == "snmp" {
		return
	}
	t.Second, t.SecondOK = *host2, ok
	if checked != nil {
		t.SecondChecked, _ = time.ParseInLocation(time.DateTime, *checked, time.UTC)
	}
	if active {
		t.Host, t.OnSecond = t.Second, true
	}
}

func (s *Store) PollTargets(ctx context.Context) ([]Target, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id, name, host, site_id, method, ssh_port, api_port, snmp_port, COALESCE(username,''),
		COALESCE(password_enc,''), COALESCE(snmp_community,''), tags, status, COALESCE(ssh_host_key,''), COALESCE(tls_fingerprint,''),
		COALESCE(serial,''), COALESCE(software_id,''), COALESCE(poll_interval_ms, 0), COALESCE(routeros,''), COALESCE(uptime,''),
		COALESCE(thresholds, '{}'), COALESCE(device_flagged, 0), uplinks, watched_tunnels, watched_ports, host2, host2_active, host2_ok, `+utcText("host2_checked_at")+`,
		COALESCE((SELECT k.private_enc FROM ssh_keys k WHERE k.id = ssh_key_id), '')
		FROM devices WHERE enabled=1 ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Target
	for rows.Next() {
		var t Target
		var tags, thresholds string
		var uplinks, tunnels, ports sql.NullString
		var pollMs int64
		var host2, checked *string
		var active bool
		var ok *bool
		if err := rows.Scan(&t.ID, &t.Name, &t.Host, &t.SiteID, &t.Method, &t.SSHPort, &t.APIPort, &t.SNMPPort, &t.Username,
			&t.PasswordEnc, &t.CommunityEnc, &tags, &t.Status, &t.SSHHostKey, &t.TLSCert, &t.Serial, &t.SoftwareID, &pollMs,
			&t.RouterOS, &t.Uptime, &thresholds, &t.Flagged, &uplinks, &tunnels, &ports, &host2, &active, &ok, &checked, &t.KeyEnc); err != nil {
			return nil, err
		}
		t.withSecond(host2, active, ok, checked)
		t.Uplinks = parseUplinks(uplinks)
		t.Tunnels, t.Ports = parseWatched(tunnels), parseWatched(ports)
		t.Tags = parseTags(tags)
		t.Thresholds = parseThresholds(thresholds)
		t.PollInterval = time.Duration(pollMs) * time.Millisecond
		out = append(out, t)
	}
	return out, rows.Err()
}

// TargetOf builds a poll target from a device row (Test Connection).
func TargetOf(d *Device) Target {
	t := Target{ID: d.ID, Name: d.Name, Host: d.Host, SiteID: d.SiteID, Method: d.Method, SSHPort: d.SSHPort, APIPort: d.APIPort, SNMPPort: d.SNMPPort,
		PasswordEnc: d.PasswordEnc, KeyEnc: d.KeyEnc, CommunityEnc: d.CommunityEnc, Tags: d.Tags, Status: d.Status, Thresholds: d.Thresholds}
	if d.Username != nil {
		t.Username = *d.Username
	}
	if d.HasWriteAccount {
		t.WriteUsername, t.WritePasswordEnc = *d.WriteUsername, d.WritePasswordEnc
	}
	for dst, src := range map[*string]*string{&t.SSHHostKey: d.SSHHostKey, &t.TLSCert: d.TLSFingerprint, &t.Serial: d.Serial, &t.SoftwareID: d.SoftwareID} {
		if src != nil {
			*dst = *src
		}
	}
	if d.PollIntervalMs != nil {
		t.PollInterval = time.Duration(*d.PollIntervalMs) * time.Millisecond
	}
	t.withSecond(d.Host2, d.Host2Active, d.Host2OK, d.Host2CheckedAt)
	return t
}

// Identity is what tells one router from another behind an address. A device
// that presents something else than what is stored is refused — 'key-changed'
// (SSH host key, REST certificate: REVIEW SEC-5) or 'other-device' (serial
// number, software ID: BUG-4) — and what it presented is kept until an admin
// accepts exactly that (AcceptIdentity).
type Identity struct {
	SSHHostKey     string `json:"sshHostKey,omitempty"`
	TLSFingerprint string `json:"tlsFingerprint,omitempty"`
	Serial         string `json:"serial,omitempty"`
	SoftwareID     string `json:"softwareId,omitempty"`
}

// CheckIdentity turns an answer from a router with another serial number or
// software ID than the stored one into 'other-device': the address now leads
// to a different router (a reassigned IP, swapped hardware), so nothing it
// reported is stored until an admin accepts it.
func CheckIdentity(t Target, snap Snapshot) Snapshot {
	if snap.Status != "online" {
		return snap
	}
	var got Identity
	if snap.Serial != nil {
		got.Serial = *snap.Serial
	}
	if snap.SoftwareID != nil {
		got.SoftwareID = *snap.SoftwareID
	}
	serial := t.Serial != "" && got.Serial != "" && got.Serial != t.Serial
	software := t.SoftwareID != "" && got.SoftwareID != "" && got.SoftwareID != t.SoftwareID
	if !serial && !software {
		return snap
	}
	return Snapshot{Status: "other-device", Presented: &got, Error: fmt.Sprintf(
		"another router answers at this address: serial %s, software ID %s (stored: %s, %s) — accept it only if the router was replaced",
		orDash(got.Serial), orDash(got.SoftwareID), orDash(t.Serial), orDash(t.SoftwareID))}
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// IfaceSnap is one interface as seen by a poll.
type IfaceSnap struct {
	Name, Type, Speed, MAC, VlanRole, Neighbor string
	Comment                                    string
	Addresses                                  []string // address/prefix as the router has it (nil = not read)
	Running, Disabled                          bool
	RxBps, TxBps, PoeWatts                     *float64
	VlanIDs                                    []int
	// RxBytes, TxBytes: bytes since the previous poll, over Secs seconds
	// (nil: no previous counters, or they went back)
	RxBytes, TxBytes *uint64
	Secs             float64
	Uplink           bool     // SPEC M17.2: set by the poller (MarkUplinks)
	Lists            []string // the interface lists it is a member of (read every few minutes; nil = not read)
	// StateUnread: the router's answer lacks this row's state (running,
	// disabled); RestUnread: a column of type, MAC or speed broke off. What
	// was not read stays as last stored (audit D3): the poller fills it in
	// (KnownInterfaces) before anything reads the row.
	StateUnread, RestUnread bool
}

// KnownInterfaces: the interfaces of a device as last stored, by name - what
// an answer that broke off is completed with, and a watched port compared with.
func (s *Store) KnownInterfaces(ctx context.Context, deviceID int64) (map[string]IfaceSnap, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT name, COALESCE(type, ''), COALESCE(mac, ''), COALESCE(speed, ''), running, disabled,
		COALESCE(comment, ''), uplink FROM interfaces WHERE device_id=?`, deviceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]IfaceSnap{}
	for rows.Next() {
		var i IfaceSnap
		if err := rows.Scan(&i.Name, &i.Type, &i.MAC, &i.Speed, &i.Running, &i.Disabled, &i.Comment, &i.Uplink); err != nil {
			return nil, err
		}
		out[i.Name] = i
	}
	return out, rows.Err()
}

// SNMPFirstTag: a device with this tag is polled over SNMP between its full
// polls even when the setting monitor.snmp_first is off (SPEC M3.6).
const SNMPFirstTag = "snmp-first"

// Snapshot is the result of one poll.
type Snapshot struct {
	Status                                                      string // online, offline, not-accessible, auth-failed, key-changed, other-device, credentials-unreadable, unknown
	Error                                                       string
	Presented                                                   *Identity // key-changed, other-device: what the device presented
	RouterOS, Channel, Board, Arch, Serial, SoftwareID, DevMode *string
	Identity                                                    *string        // /system identity name (SPEC M3.4); nil = not read this time
	Health                                                      []HealthSensor // /system health as read (SPEC M3.4); nil = not read this time
	FirmwareCurrent, FirmwareUpgrade                            *string        // RouterBOARD firmware (SPEC M6.6); nil on a CHR
	UpdateChannel                                               *string        // /system package update channel (SPEC M6.9); nil = not read this time
	Started                                                     time.Time      // when the poll began; zero = unknown (an older channel read is then stored)
	ReadOnly                                                    *bool
	DevFlagged                                                  *bool // device-mode flagged (SPEC M9.3); nil = not read
	CPU, Memory, Temperature, Voltage                           *float64
	Uptime                                                      *string
	Interfaces                                                  []IfaceSnap    // nil = not collected
	Addresses                                                   []string       // interface IP addresses, for syslog attribution (nil = not collected)
	Services                                                    []ServiceSnap  // IP services (nil = not read this time)
	Certs                                                       []CertSnap     // certificates (nil = not read this time; SPEC M16.7)
	Neighbors                                                   []NeighborSnap // discovery neighbours (nil = not read this time)
	BGP                                                         []BGPSnap      // BGP sessions (nil = not read this time)
	SFP                                                         []SFPSnap      // SFP modules (nil = not read this time; SPEC M3.5)
	LTE                                                         []LTESnap      // LTE interfaces (nil = not read this time; SPEC M4.8)
	WiFi                                                        *WiFiSnap      // Wi-Fi (nil = not read this time; SPEC M4.5)
	Via                                                         *string        // how this poll read the device: ssh, rest or snmp (SPEC M3.6); nil = keep
	Routing                                                     *RoutingSnap   // route counts, IPv6 and OSPF neighbours (nil = not read this time; SPEC M4.11)
	// AddressLists: list -> dynamic entries (all entries when it has no
	// dynamic one) of the lists counted (SPEC M17.6); nil = not read this time
	AddressLists map[string]int
	// the state of the router itself (queue 63-66); nil = not read this time
	Storage  *StorageSnap
	Clock    *ClockSnap
	Accounts []AccountSnap
	Pools    []PoolSnap
	Tunnels  []TunnelSnap
	VPNUsers []VPNUserSnap // who may dial in over PPP (queue 183); empty: nobody
}

// HealthSensor is one /system health row (SPEC M3.4): temperature, voltage,
// fan speed, power-supply state; Type is the unit ("C", "V", "RPM"; "" for
// a state).
type HealthSensor struct {
	Name  string `json:"name"`
	Value string `json:"value"`
	Type  string `json:"type"`
}

// BGPSnap is one entry of /routing/bgp/session (SPEC M4.9).
type BGPSnap struct {
	Name          string `json:"name"`
	Instance      string `json:"instance"`
	RemoteAddress string `json:"remoteAddress"`
	RemoteAS      string `json:"remoteAs"`
	LocalAS       string `json:"localAs"`
	Established   bool   `json:"established"`
	Uptime        string `json:"uptime"` // "" when not established
	LastStarted   string `json:"lastStarted"`
	Prefixes      *int   `json:"prefixes"`
}

// ServiceSnap is one IP service of the router (SPEC M4.3).
type ServiceSnap struct {
	Name     string `json:"name"`
	Port     int    `json:"port"`
	Disabled bool   `json:"disabled"`
	Allowed  string `json:"allowed"` // available-from; "" = anyone
}

// NeighborSnap is one discovery neighbour (SPEC M4.1).
type NeighborSnap struct {
	Interface string `json:"interface"`
	Address   string `json:"address"`
	MAC       string `json:"mac"`
	Identity  string `json:"identity"`
	Platform  string `json:"platform"`
	Board     string `json:"board"`
	Version   string `json:"version"`
	FromARP   bool   `json:"fromArp,omitempty"` // the address is the router's ARP entry for the MAC
	FoundBy   string `json:"foundBy,omitempty"` // the protocols it was heard with: lldp, cdp, mndp
	Port      string `json:"port,omitempty"`    // the port at its end
	Caps      string `json:"caps,omitempty"`    // what it says it is: bridge, router, telephone
}

// RecordPoll stores a poll result: status snapshot on the device row, metric
// samples and the interface snapshot when online — in one transaction.
// Nothing is stored (false) when the device was disabled or deleted while
// the probe ran.
func (s *Store) RecordPoll(ctx context.Context, t Target, snap Snapshot) (bool, error) {
	plain, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer plain.Rollback()
	tx := hotTx{plain, s}
	// a channel changed here while this poll was under way: what it read is the old one
	if v, ok := s.channelSet.Load(t.ID); ok && snap.UpdateChannel != nil && !snap.Started.IsZero() && snap.Started.Before(v.(time.Time)) {
		snap.UpdateChannel = nil
	}
	var readOnly, pending, health, sfp, lte, wifi, routing any
	if snap.Health != nil {
		b, _ := json.Marshal(snap.Health)
		health = string(b)
	}
	if snap.SFP != nil {
		b, _ := json.Marshal(snap.SFP)
		sfp = string(b)
	}
	if snap.LTE != nil {
		b, _ := json.Marshal(snap.LTE)
		lte = string(b)
	}
	if snap.WiFi != nil {
		b, _ := json.Marshal(snap.WiFi)
		wifi = string(b)
	}
	if snap.Routing != nil {
		b, _ := json.Marshal(snap.Routing)
		routing = string(b)
	}
	if snap.ReadOnly != nil {
		readOnly = *snap.ReadOnly
	}
	if snap.Presented != nil {
		b, _ := json.Marshal(snap.Presented)
		pending = string(b)
	}
	var before, version string
	var lastCheck sql.NullInt64
	if err := tx.QueryRowContext(ctx, "SELECT status, last_check, COALESCE(routeros, '') FROM devices WHERE id=?", t.ID).Scan(&before, &lastCheck, &version); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	res, err := tx.ExecContext(ctx, `UPDATE devices SET status=?, routeros=COALESCE(?, routeros), channel=COALESCE(?, channel),
		board=COALESCE(?, board), architecture=COALESCE(?, architecture), serial=COALESCE(?, serial),
		software_id=COALESCE(?, software_id), device_mode=COALESCE(?, device_mode), read_only=COALESCE(?, read_only),
		firmware_current=COALESCE(?, firmware_current), firmware_upgrade=COALESCE(?, firmware_upgrade),
		update_channel=COALESCE(?, update_channel), device_flagged=COALESCE(?, device_flagged),
		identity=COALESCE(?, identity), health=COALESCE(?, health), sfp=COALESCE(?, sfp), lte=COALESCE(?, lte), wifi=COALESCE(?, wifi), routing=COALESCE(?, routing), poll_via=COALESCE(?, poll_via),
		cpu=?, memory=?, temperature=?, voltage=?, uptime=?, last_error=?, last_check=`+nowMs+`,
		last_seen=CASE WHEN ?='online' THEN `+nowMs+` ELSE last_seen END,
		pending_identity=CASE WHEN ? IS NOT NULL THEN ? WHEN ?='online' THEN NULL ELSE pending_identity END,
		updated_at=`+nowMs+` WHERE id=? AND enabled=1`,
		snap.Status, snap.RouterOS, snap.Channel, snap.Board, snap.Arch, snap.Serial, snap.SoftwareID, snap.DevMode, readOnly,
		snap.FirmwareCurrent, snap.FirmwareUpgrade, snap.UpdateChannel, snap.DevFlagged,
		snap.Identity, health, sfp, lte, wifi, routing, snap.Via,
		snap.CPU, snap.Memory, snap.Temperature, snap.Voltage, snap.Uptime, nullStr(snap.Error), snap.Status,
		pending, pending, snap.Status, t.ID)
	if err != nil {
		return false, err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return false, err
	}
	// queue 55
	at := now()
	if v := snap.RouterOS; v != nil && *v != "" && version != "" && *v != version { // queue 76
		if _, err := tx.ExecContext(ctx, "INSERT INTO routeros_changes (device_id, at, from_version, to_version) VALUES (?,?,?,?)", t.ID, at.UnixMilli(), version, *v); err != nil {
			return false, err
		}
	}
	if err := recordAvailability(ctx, tx, t, snap, s.sincePoll(t, before, lastCheck, at), at); err != nil {
		return false, err
	}
	if snap.Status == "online" {
		if err := recordSample(ctx, tx, t.ID, snap); err != nil {
			return false, err
		}
		if err := recordState(ctx, tx, t.ID, snap); err != nil {
			return false, err
		}
		if snap.Services != nil {
			if err := replaceServices(ctx, tx, t.ID, snap.Services); err != nil {
				return false, err
			}
		}
		if snap.Certs != nil {
			if err := replaceCerts(ctx, tx, t.ID, snap.Certs); err != nil {
				return false, err
			}
		}
		if snap.Neighbors != nil {
			if _, err := tx.ExecContext(ctx, "DELETE FROM device_neighbors WHERE device_id=?", t.ID); err != nil {
				return false, err
			}
			for _, n := range snap.Neighbors {
				if _, err := tx.ExecContext(ctx, `INSERT INTO device_neighbors (device_id, interface, address, mac, identity, platform, board, version, address_from_arp, found_by, remote_port, caps)
					VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`, t.ID, nullStr(n.Interface), nullStr(n.Address), nullStr(n.MAC), nullStr(n.Identity),
					nullStr(n.Platform), nullStr(n.Board), nullStr(n.Version), n.FromARP, nullStr(n.FoundBy), nullStr(n.Port), nullStr(n.Caps)); err != nil {
					return false, err
				}
			}
		}
		if snap.BGP != nil {
			if _, err := tx.ExecContext(ctx, "DELETE FROM bgp_sessions WHERE device_id=?", t.ID); err != nil {
				return false, err
			}
			for _, b := range snap.BGP {
				if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO bgp_sessions (device_id, name, instance, remote_address, remote_as, local_as,
					established, uptime, last_started, prefixes) VALUES (?,?,?,?,?,?,?,?,?,?)`, t.ID, b.Name, nullStr(b.Instance), nullStr(b.RemoteAddress),
					nullStr(b.RemoteAS), nullStr(b.LocalAS), b.Established, nullStr(b.Uptime), nullStr(b.LastStarted), b.Prefixes); err != nil {
					return false, err
				}
			}
		}
		if snap.Addresses != nil {
			if _, err := tx.ExecContext(ctx, "DELETE FROM device_addresses WHERE device_id=?", t.ID); err != nil {
				return false, err
			}
			for _, a := range snap.Addresses {
				if _, err := tx.ExecContext(ctx, "INSERT OR IGNORE INTO device_addresses (device_id, address) VALUES (?,?)", t.ID, a); err != nil {
					return false, err
				}
			}
		}
		if snap.Interfaces != nil {
			// only what changed is written (PERF-4): most ports of most polls
			// are as they were, and a row deleted and put back costs its two
			// indexes as well
			names := make([]string, 0, len(snap.Interfaces))
			for _, i := range snap.Interfaces {
				names = append(names, i.Name)
			}
			keep, _ := json.Marshal(names)
			if _, err := tx.ExecContext(ctx, "DELETE FROM interfaces WHERE device_id=? AND name NOT IN (SELECT value FROM json_each(?))", t.ID, string(keep)); err != nil {
				return false, err
			}
			for _, i := range snap.Interfaces {
				vl, _ := json.Marshal(nonNilInts(i.VlanIDs))
				var addrs any
				if i.Addresses != nil {
					b, _ := json.Marshal(i.Addresses)
					addrs = string(b)
				}
				if _, err := tx.ExecContext(ctx, `INSERT INTO interfaces (device_id, name, type, running, disabled, speed, mac,
					rx_bps, tx_bps, poe_watts, vlan_role, vlan_ids, neighbor, comment, addresses, uplink) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
					ON CONFLICT(device_id, name) DO UPDATE SET type=excluded.type, running=excluded.running, disabled=excluded.disabled,
						speed=excluded.speed, mac=excluded.mac, rx_bps=excluded.rx_bps, tx_bps=excluded.tx_bps, poe_watts=excluded.poe_watts,
						vlan_role=excluded.vlan_role, vlan_ids=excluded.vlan_ids, neighbor=excluded.neighbor, comment=excluded.comment,
						addresses=excluded.addresses, uplink=excluded.uplink
					WHERE (type, running, disabled, speed, mac, rx_bps, tx_bps, poe_watts, vlan_role, vlan_ids, neighbor, comment, addresses, uplink)
						IS NOT (excluded.type, excluded.running, excluded.disabled, excluded.speed, excluded.mac, excluded.rx_bps, excluded.tx_bps,
							excluded.poe_watts, excluded.vlan_role, excluded.vlan_ids, excluded.neighbor, excluded.comment, excluded.addresses, excluded.uplink)`,
					t.ID, i.Name, nullStr(i.Type), i.Running, i.Disabled, nullStr(i.Speed), nullStr(i.MAC),
					i.RxBps, i.TxBps, i.PoeWatts, nullStr(i.VlanRole), string(vl), nullStr(i.Neighbor),
					nullStr(i.Comment), addrs, i.Uplink); err != nil {
					return false, err
				}
			}
			if err := recordUplinkTraffic(ctx, tx, t.ID, snap.Interfaces, now()); err != nil {
				return false, err
			}
			if err := recordUplinkSpeeds(ctx, tx, t.ID, snap.Interfaces, now()); err != nil {
				return false, err
			}
		}
	}
	return true, plain.Commit()
}

func nonNilInts(v []int) []int {
	if v == nil {
		return []int{}
	}
	return v
}

// PinHostKey stores the SSH host key seen on first use (never overwrites).
func (s *Store) PinHostKey(ctx context.Context, id int64, fingerprint string) {
	s.DB.ExecContext(ctx, "UPDATE devices SET ssh_host_key=? WHERE id=? AND ssh_host_key IS NULL", fingerprint, id)
}

// PinCertificate stores the REST certificate seen on first use (never overwrites).
func (s *Store) PinCertificate(ctx context.Context, id int64, fingerprint string) {
	s.DB.ExecContext(ctx, "UPDATE devices SET tls_fingerprint=? WHERE id=? AND tls_fingerprint IS NULL", fingerprint, id)
}

// AcceptIdentity makes what the device presented when it was refused its new
// pinned identity. seen must be exactly the pending identity the admin was
// shown: if the device has presented something else since, nothing changes.
// source: an admin of all sites does it; accepted by another one, what the
// device reports blocks nobody (DeviceInput.Source).
func (s *Store) AcceptIdentity(ctx context.Context, id int64, seen Identity, source bool) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var raw sql.NullString
	var byKey bool
	if err := tx.QueryRowContext(ctx, "SELECT pending_identity, ssh_key_id IS NOT NULL FROM devices WHERE id=?", id).Scan(&raw, &byKey); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return fail(ErrNotFound, "not found")
		}
		return err
	}
	// the key opens every router that has it: whoever holds a site's network
	// could lead its address to another site's router (keyRules)
	if byKey && !source {
		return fail(ErrForbidden, "this device signs in with an SSH key: only a signed-in admin of all sites accepts its new identity")
	}
	var pending Identity
	if !raw.Valid || json.Unmarshal([]byte(raw.String), &pending) != nil || pending == (Identity{}) {
		return fail(ErrConflict, "the device has presented nothing new to accept")
	}
	if pending != seen {
		return fail(ErrConflict, "the device now presents a different identity: reload the page and check it again")
	}
	_, err = tx.ExecContext(ctx, `UPDATE devices SET ssh_host_key=COALESCE(NULLIF(?,''), ssh_host_key),
		tls_fingerprint=COALESCE(NULLIF(?,''), tls_fingerprint), serial=COALESCE(NULLIF(?,''), serial),
		software_id=COALESCE(NULLIF(?,''), software_id), pending_identity=NULL, last_error=NULL, ids_source=ids_source AND ?,
		write_allowed=0, -- it may be another router than the one that was marked: an admin marks it again (queue 138, write-path audit A5)
		status=CASE WHEN enabled=1 THEN 'unknown' ELSE 'disabled' END, updated_at=`+nowMs+` WHERE id=?`,
		pending.SSHHostKey, pending.TLSFingerprint, pending.Serial, pending.SoftwareID, source, id)
	if err != nil {
		return err
	}
	// another router has other accounts: they are not new on it (queue 165)
	if _, err := tx.ExecContext(ctx, "UPDATE router_state SET accounts=NULL, accounts_at=NULL WHERE device_id=?", id); err != nil {
		return err
	}
	return tx.Commit()
}

// Transition is a status change made outside a poll.
type Transition struct {
	ID     int64
	SiteID *int64
	From   string
}

// MarkStale flags enabled devices whose last check is older than 2.5 poll
// intervals, and at least 90 s, as 'stale' (REVIEW BUG-4): the poller is
// behind or was stopped, so the status shown is no longer current. The next
// recorded poll replaces it.
func (s *Store) MarkStale(ctx context.Context, defaultInterval time.Duration) ([]Transition, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `SELECT id, site_id, status FROM devices WHERE enabled=1 AND last_check IS NOT NULL
		AND status NOT IN ('stale', 'unknown', 'disabled')
		AND last_check < `+nowMs+` - 1000 * MAX(90, CAST(COALESCE(poll_interval_ms, ?) * 2.5 / 1000 AS INTEGER))`,
		defaultInterval.Milliseconds())
	if err != nil {
		return nil, err
	}
	var out []Transition
	for rows.Next() {
		var t Transition
		if err := rows.Scan(&t.ID, &t.SiteID, &t.From); err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, t)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, t := range out {
		if _, err := tx.ExecContext(ctx, "UPDATE devices SET status='stale' WHERE id=?", t.ID); err != nil {
			return nil, err
		}
	}
	return out, tx.Commit()
}

// ---- dashboard ---------------------------------------------------------------------

type DashDevice struct {
	ID          int64    `json:"id"`
	Name        string   `json:"name"`
	Host        string   `json:"host"`
	Status      string   `json:"status"`
	Method      string   `json:"method"`
	RouterOS    *string  `json:"routeros"`
	Channel     *string  `json:"channel"`
	Board       *string  `json:"board"`
	CPU         *float64 `json:"cpu"`
	Memory      *float64 `json:"memory"`
	Temperature *float64 `json:"temperature"`
	Voltage     *float64 `json:"voltage"`
	Uptime      *string  `json:"uptime"`
	ReadOnly    bool     `json:"read_only"`
	Flagged     bool     `json:"device_flagged"`
	LastSeen    *string  `json:"last_seen"`
	CVEs        int      `json:"cves"`                 // known CVEs of its RouterOS (SPEC M9.1; set by the API)
	CVEMax      string   `json:"cve_max,omitempty"`    // the worst severity among them
	CVERaised   bool     `json:"cve_raised,omitempty"` // a High or Critical one not acknowledged
}

type DashGroup struct {
	Site    string       `json:"site"`
	Devices []DashDevice `json:"devices"`
}

type Dashboard struct {
	Summary map[string]int `json:"summary"`
	Grouped []DashGroup    `json:"grouped"`
	// SlowUplinks: uplinks below their usual speed, not acknowledged (queue 45)
	SlowUplinks []PortSpeed `json:"slowUplinks"`
	// SilentLogs: routers that stopped sending their log, not acknowledged (queue 61)
	SilentLogs []LogSource `json:"silentLogs"`
}

// AttentionStatuses: the statuses that need someone to look (the dashboard's
// "Needs attention"; each can be acknowledged, SPEC M17.3).
var AttentionStatuses = []string{"auth-failed", "key-changed", "other-device", "not-accessible", "credentials-unreadable"}

// NeedsAttention: is the status one of AttentionStatuses.
func NeedsAttention(status string) bool { return slices.Contains(AttentionStatuses, status) }

func (s *Store) Dashboard(ctx context.Context, u *auth.User) (*Dashboard, error) {
	devices, err := s.ListDevices(ctx, u, DeviceQuery{})
	if err != nil {
		return nil, err
	}
	sites, err := s.ListSites(ctx, u)
	if err != nil {
		return nil, err
	}
	name := map[int64]string{}
	for _, st := range sites {
		name[st.ID] = st.Name
	}
	sum := map[string]int{"total": len(devices), "online": 0, "offline": 0, "unknown": 0, "stale": 0, "disabled": 0, "attention": 0, "sites": len(sites), "flagged": 0}
	groups := map[string][]DashDevice{}
	for _, d := range devices {
		switch {
		case NeedsAttention(d.Status):
			sum["attention"]++
		case d.Status == "online", d.Status == "offline", d.Status == "stale", d.Status == "disabled":
			sum[d.Status]++
		default:
			sum["unknown"]++
		}
		if d.DeviceFlagged != nil && *d.DeviceFlagged {
			sum["flagged"]++
		}
		key := "No site"
		if d.SiteID != nil {
			if key = name[*d.SiteID]; key == "" {
				key = "Unknown site"
			}
		}
		groups[key] = append(groups[key], DashDevice{ID: d.ID, Name: d.Name, Host: d.Host, Status: d.Status, Method: d.Method,
			RouterOS: d.RouterOS, Channel: d.Channel, Board: d.Board, CPU: d.CPU, Memory: d.Memory, Temperature: d.Temperature,
			Voltage: d.Voltage, Uptime: d.Uptime, ReadOnly: d.ReadOnly, LastSeen: d.LastSeen, Flagged: d.DeviceFlagged != nil && *d.DeviceFlagged})
	}
	out := &Dashboard{Summary: sum, Grouped: []DashGroup{}}
	for site, list := range groups {
		sort.SliceStable(list, func(i, j int) bool { return list[i].Host < list[j].Host })
		out.Grouped = append(out.Grouped, DashGroup{Site: site, Devices: list})
	}
	sort.Slice(out.Grouped, func(i, j int) bool { return out.Grouped[i].Site < out.Grouped[j].Site })
	return out, nil
}
