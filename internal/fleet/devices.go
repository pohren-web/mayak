package fleet

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"time"

	"mayak/internal/auth"
)

// Device is the API view of a device: never a password or a community.
type Device struct {
	ID               int64          `json:"id"`
	Name             string         `json:"name"`
	Host             string         `json:"host"`
	SiteID           *int64         `json:"site_id"`
	Method           string         `json:"method"`
	SSHPort          int            `json:"ssh_port"`
	APIPort          int            `json:"api_port"`
	SNMPPort         int            `json:"snmp_port"`
	Username         *string        `json:"username"`
	PollIntervalMs   *int64         `json:"poll_interval_ms"`
	Enabled          bool           `json:"enabled"`
	Role             string         `json:"role"`         // router, switch or ap: set by hand, else told from the model (SPEC M16.9)
	RoleSet          *string        `json:"role_set"`     // the role set by hand; null: told from the model
	Paused           bool           `json:"paused"`       // disabled by a pause (SPEC M16.2)
	PausedUntil      *string        `json:"paused_until"` // when it resumes by itself (UTC); null: by hand, or not paused
	Notes            *string        `json:"notes"`
	Tags             []string       `json:"tags"`
	Status           string         `json:"status"`
	RouterOS         *string        `json:"routeros"`
	Channel          *string        `json:"channel"`
	Board            *string        `json:"board"`
	Architecture     *string        `json:"architecture"`
	Serial           *string        `json:"serial"`
	SoftwareID       *string        `json:"software_id"`
	Identity         *string        `json:"identity"`    // /system identity (SPEC M3.4); null = not read yet
	Health           []HealthSensor `json:"health"`      // /system health as last read (SPEC M3.4); [] = none or not read
	SFP              []SFPSnap      `json:"sfp"`         // SFP modules as last read (SPEC M3.5); [] = none or not read
	LTE              []LTESnap      `json:"lte"`         // LTE interfaces as last read (SPEC M4.8); [] = none or not read
	LTELimitMB       *int           `json:"lteLimitMb"`  // the month's LTE data limit (SPEC M4.8); null = none
	LTEWarnPct       int            `json:"lteWarnPct"`  // warn first at this share of it
	WiFi             *WiFiSnap      `json:"wifi"`        // Wi-Fi as last read (SPEC M4.5); null = none or not read (and in lists)
	WiFiClients      *int           `json:"wifiClients"` // its number of clients (SPEC M4.5); null = no Wi-Fi
	PoEBudgetW       *float64       `json:"poeBudgetW"`  // the device's own PoE budget, W (SPEC M4.2); null = the model's
	PoEPSU           *string        `json:"poePsu"`      // the MikroTik supply it runs on (queue 22); null = none chosen
	PollVia          *string        `json:"pollVia"`     // how the last poll read it: ssh, rest or snmp (SPEC M3.6); null = not polled yet
	Routing          *RoutingSnap   `json:"routing"`     // route counts, IPv6 and OSPF neighbours (SPEC M4.11); null = not read (and in lists)
	DeviceMode       *string        `json:"device_mode"`
	DeviceFlagged    *bool          `json:"device_flagged"` // RouterOS found its configuration suspicious (SPEC M9.3); null = not read
	ReadOnly         bool           `json:"read_only"`
	CPU              *float64       `json:"cpu"`
	Memory           *float64       `json:"memory"`
	Temperature      *float64       `json:"temperature"`
	Voltage          *float64       `json:"voltage"`
	Uptime           *string        `json:"uptime"`
	LastCheck        *string        `json:"last_check"`
	LastSeen         *string        `json:"last_seen"`
	CreatedAt        string         `json:"created_at"`
	UpdatedAt        string         `json:"updated_at"`
	SSHHostKey       *string        `json:"ssh_host_key"`
	TLSFingerprint   *string        `json:"tls_fingerprint"`
	PendingIdentity  *Identity      `json:"pending_identity"` // key-changed / other-device: what an admin may accept
	LastError        *string        `json:"last_error"`
	UpdateLatest     *string        `json:"update_latest"` // last update check started from the device page
	UpdateStatus     *string        `json:"update_status"`
	UpdateCheckedAt  *string        `json:"update_checked_at"`
	FirmwareCurrent  *string        `json:"firmware_current"` // RouterBOARD firmware; nil: not a RouterBOARD or not read yet
	FirmwareUpgrade  *string        `json:"firmware_upgrade"` // the firmware the installed RouterOS brings
	UpdateChannel    *string        `json:"update_channel"`   // what the router installs from (SPEC M6.9)
	WriteUsername    *string        `json:"write_username"`   // the account for changes (optional)
	PreviousChannel  *string        `json:"previous_channel"` // before the last change made here
	PoweredBy        *int64         `json:"poweredBy"`        // the device powering this one over PoE (SPEC M6.8)
	Thresholds       map[string]int `json:"thresholds"`       // its own alert limits (SPEC M3.7): 0 = off; missing = the global one
	HasCredentials   bool           `json:"hasCredentials"`
	HasSNMPCommunity bool           `json:"hasSnmpCommunity"`
	HasWriteAccount  bool           `json:"hasWriteAccount"`
	CVEs             int            `json:"cves"`              // known CVEs of its RouterOS (SPEC M9.1; set by the API)
	IDSSource        bool           `json:"ids_source"`        // what it reports may lead to a block on the whole fleet (queue 85)
	IDSBlock         bool           `json:"ids_block"`         // puts login attackers on its address-list mayak-blocklist (SPEC M9.4)
	WriteAllowed     bool           `json:"write_allowed"`     // Mayak may write to it: an admin marked it (queue 138)
	CertExpires      *string        `json:"cert_expires"`      // the earliest end of its certificates, UTC (SPEC M16.7; set by the API)
	CertDaysLeft     *int           `json:"cert_days_left"`    // days until then; negative: expired
	CVEMax           string         `json:"cve_max,omitempty"` // the worst severity among them

	// the second address (SPEC M17.8)
	Host2          *string `json:"host2"`
	Host2Active    bool    `json:"host2_active"`     // polled at host2 now
	Host2Since     *string `json:"host2_since"`      // when the last switch was made (UTC)
	Host2OK        *bool   `json:"host2_ok"`         // the last check of host2; null: not checked yet
	Host2CheckedAt *string `json:"host2_checked_at"` // UTC
	Host2Error     *string `json:"host2_error"`

	// the SSH key it signs in with instead of the password (queue 118)
	SSHKeyID   *int64  `json:"ssh_key_id"`
	SSHKeyName *string `json:"ssh_key_name"`

	KeyEnc           string `json:"-"`
	PasswordEnc      string `json:"-"`
	CommunityEnc     string `json:"-"`
	WritePasswordEnc string `json:"-"`
}

type Interface struct {
	ID       int64    `json:"id"`
	DeviceID int64    `json:"device_id"`
	Name     string   `json:"name"`
	Type     *string  `json:"type"`
	Running  bool     `json:"running"`
	Disabled bool     `json:"disabled"`
	Speed    *string  `json:"speed"`
	MAC      *string  `json:"mac"`
	RxBps    *float64 `json:"rx_bps"`
	TxBps    *float64 `json:"tx_bps"`
	PoeWatts *float64 `json:"poe_watts"`
	VlanRole *string  `json:"vlan_role"`
	VlanIDs  []int    `json:"vlan_ids"`
	Neighbor *string  `json:"neighbor"`
	// SPEC M17.2
	Comment   *string  `json:"comment"`
	Addresses []string `json:"addresses"`
	Uplink    bool     `json:"uplink"`
}

type DeviceDetail struct {
	Device
	LatestInChannel string         `json:"latest_in_channel"` // MikroTik feed (SPEC M6.6); "" = unknown
	PoweredByName   *string        `json:"poweredByName"`     // the PSE, when the user sees it
	Powers          []DeviceRef    `json:"powers"`            // the devices it powers over PoE that the user sees
	Interfaces      []Interface    `json:"interfaces"`
	WatchedPorts    []string       `json:"watchedPorts"` // queue 90: interfaces whose going down is told; one may be gone from the router
	Services        []ServiceSnap  `json:"services"`
	Neighbors       []NeighborSnap `json:"neighbors"`
	BGP             []BGPSnap      `json:"bgp"`
	Certificates    []DeviceCert   `json:"certificates"` // as last read, the earliest end first (SPEC M16.7; set by the API)
	ConfigAreas     []string       `json:"configAreas"`  // the configuration tabs worth showing (SPEC M17.1; set by the API)
	PoE             *PoEBudget     `json:"poe"`          // PoE budget (SPEC M4.2; set by the API); null: no PoE
}

// nowMs is the time now in epoch milliseconds, in SQL: the device table's
// time columns hold that since migration 0065 (REVIEW BUG-9).
const nowMs = "CAST(unixepoch('subsec') * 1000 AS INTEGER)"

// utcText gives an epoch-ms column as the UTC text the API has always given
// ("2006-01-02 15:04:05").
func utcText(col string) string {
	return "strftime('%Y-%m-%d %H:%M:%S', " + col + " / 1000, 'unixepoch')"
}

var deviceCols = `d.id, d.name, d.host, d.site_id, d.method, d.ssh_port, d.api_port, d.snmp_port, d.username, d.poll_interval_ms,
	d.enabled, d.notes, d.tags, d.status, d.routeros, d.channel, d.board, d.architecture, d.serial, d.software_id,
	d.device_mode, d.read_only, d.cpu, d.memory, d.temperature, d.voltage, d.uptime, ` + utcText("d.last_check") + `, ` + utcText("d.last_seen") + `,
	` + utcText("d.created_at") + `, ` + utcText("d.updated_at") + `, d.ssh_host_key, d.tls_fingerprint, d.pending_identity, d.last_error,
	d.update_latest, d.update_status, ` + utcText("d.update_checked_at") + `, d.firmware_current, d.firmware_upgrade, d.update_channel, d.previous_channel,
	d.write_username, COALESCE(d.write_password_enc, ''), d.powered_by, COALESCE(d.thresholds, '{}'), d.device_flagged, d.ids_block, d.ids_source, d.write_allowed,
	COALESCE(d.password_enc, ''), COALESCE(d.snmp_community, ''), d.paused_until, d.role,
	d.host2, d.host2_active, ` + utcText("d.host2_since") + `, d.host2_ok, ` + utcText("d.host2_checked_at") + `, d.host2_error, d.identity, COALESCE(d.health, '[]'), COALESCE(d.sfp, '[]'), COALESCE(d.lte, '[]'), d.lte_limit_mb, COALESCE(d.lte_warn_pct, 80), COALESCE(d.wifi, ''), COALESCE(d.routing, ''), d.poll_via, d.poe_budget_w, d.poe_psu,
	d.ssh_key_id, (SELECT k.name FROM ssh_keys k WHERE k.id = d.ssh_key_id), COALESCE((SELECT k.private_enc FROM ssh_keys k WHERE k.id = d.ssh_key_id), '')`

// listCols: for a list, without the neighbours of the routing: only the page of
// one device shows them, and reading them for a thousand was a third of the
// cost of the list (PERF-3).
var listCols = strings.Replace(deviceCols, "COALESCE(d.routing, '')", "''", 1)

type scanner interface{ Scan(...any) error }

func scanDevice(r scanner) (*Device, error) {
	var d Device
	var tags, thresholds, health, sfp, lte, wifi, routing string
	var pending sql.NullString
	var paused sql.NullInt64
	err := r.Scan(&d.ID, &d.Name, &d.Host, &d.SiteID, &d.Method, &d.SSHPort, &d.APIPort, &d.SNMPPort, &d.Username, &d.PollIntervalMs,
		&d.Enabled, &d.Notes, &tags, &d.Status, &d.RouterOS, &d.Channel, &d.Board, &d.Architecture, &d.Serial, &d.SoftwareID,
		&d.DeviceMode, &d.ReadOnly, &d.CPU, &d.Memory, &d.Temperature, &d.Voltage, &d.Uptime, &d.LastCheck, &d.LastSeen,
		&d.CreatedAt, &d.UpdatedAt, &d.SSHHostKey, &d.TLSFingerprint, &pending, &d.LastError,
		&d.UpdateLatest, &d.UpdateStatus, &d.UpdateCheckedAt, &d.FirmwareCurrent, &d.FirmwareUpgrade, &d.UpdateChannel, &d.PreviousChannel,
		&d.WriteUsername, &d.WritePasswordEnc, &d.PoweredBy, &thresholds, &d.DeviceFlagged, &d.IDSBlock, &d.IDSSource, &d.WriteAllowed,
		&d.PasswordEnc, &d.CommunityEnc, &paused, &d.RoleSet,
		&d.Host2, &d.Host2Active, &d.Host2Since, &d.Host2OK, &d.Host2CheckedAt, &d.Host2Error, &d.Identity, &health, &sfp, &lte, &d.LTELimitMB, &d.LTEWarnPct, &wifi, &routing, &d.PollVia, &d.PoEBudgetW, &d.PoEPSU,
		&d.SSHKeyID, &d.SSHKeyName, &d.KeyEnc)
	if err != nil {
		return nil, err
	}
	d.Tags = parseTags(tags)
	d.Thresholds = parseThresholds(thresholds)
	if health == "[]" || json.Unmarshal([]byte(health), &d.Health) != nil || d.Health == nil {
		d.Health = []HealthSensor{}
	}
	if sfp == "[]" || json.Unmarshal([]byte(sfp), &d.SFP) != nil || d.SFP == nil {
		d.SFP = []SFPSnap{}
	}
	if lte == "[]" || json.Unmarshal([]byte(lte), &d.LTE) != nil || d.LTE == nil {
		d.LTE = []LTESnap{}
	}
	if routing != "" {
		var rt RoutingSnap
		if json.Unmarshal([]byte(routing), &rt) == nil {
			d.Routing = &rt
		}
	}
	if wifi != "" {
		var w WiFiSnap
		if json.Unmarshal([]byte(wifi), &w) == nil && !w.Empty() {
			n := len(w.Clients)
			d.WiFi, d.WiFiClients = &w, &n
		}
	}
	if d.Role = RoleOfModel(d.Board); d.RoleSet != nil {
		d.Role = *d.RoleSet
	}
	if d.Paused = paused.Valid; paused.Int64 > 0 {
		t := time.UnixMilli(paused.Int64).UTC().Format("2006-01-02 15:04:05")
		d.PausedUntil = &t
	}
	if pending.Valid {
		var id Identity
		if json.Unmarshal([]byte(pending.String), &id) == nil {
			d.PendingIdentity = &id
		}
	}
	d.HasCredentials = d.PasswordEnc != ""
	d.HasSNMPCommunity = d.CommunityEnc != ""
	d.HasWriteAccount = d.WriteUsername != nil && *d.WriteUsername != "" && d.WritePasswordEnc != ""
	return &d, nil
}

func parseThresholds(s string) map[string]int {
	out := map[string]int{}
	json.Unmarshal([]byte(s), &out)
	return out
}

// thresholdsJSON: nil for none (the global limits).
func thresholdsJSON(m map[string]int) any {
	if len(m) == 0 {
		return nil
	}
	b, _ := json.Marshal(m)
	return string(b)
}

func parseTags(s string) []string {
	var t []string
	if json.Unmarshal([]byte(s), &t) != nil || t == nil {
		return []string{}
	}
	return t
}

type DeviceQuery struct {
	Site     *int64 // nil = any
	SiteNone bool   // only devices without a site
	Status   string
	Tag      string
	Q        string
}

func likeEscape(s string) string {
	return "%" + strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s) + "%"
}

func (s *Store) ListDevices(ctx context.Context, u *auth.User, q DeviceQuery) ([]Device, error) {
	where, args := u.DeviceFilter("d")
	conds := []string{where}
	switch {
	case q.SiteNone:
		conds = append(conds, "d.site_id IS NULL")
	case q.Site != nil:
		conds, args = append(conds, "d.site_id = ?"), append(args, *q.Site)
	}
	if q.Status != "" {
		conds, args = append(conds, "d.status = ?"), append(args, q.Status)
	}
	if q.Tag != "" {
		conds, args = append(conds, "EXISTS (SELECT 1 FROM json_each(d.tags) WHERE json_each.value = ?)"), append(args, q.Tag)
	}
	if q.Q != "" {
		like := likeEscape(q.Q)
		conds = append(conds, `(d.name LIKE ? ESCAPE '\' OR d.host LIKE ? ESCAPE '\' OR d.notes LIKE ? ESCAPE '\' OR d.board LIKE ? ESCAPE '\' OR d.routeros LIKE ? ESCAPE '\')`)
		args = append(args, like, like, like, like, like)
	}
	rows, err := s.DB.QueryContext(ctx, "SELECT "+listCols+" FROM devices d WHERE "+strings.Join(conds, " AND ")+" ORDER BY d.name, d.id", args...)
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

// GetDevice loads a device and checks the user may see it (404 before 403,
// same order as v0.2.0).
func (s *Store) GetDevice(ctx context.Context, u *auth.User, id int64) (*Device, error) {
	d, err := scanDevice(s.DB.QueryRowContext(ctx, "SELECT "+deviceCols+" FROM devices d WHERE d.id=?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fail(ErrNotFound, "not found")
	}
	if err != nil {
		return nil, err
	}
	if u != nil && !u.CanAccessSite(d.SiteID) {
		return nil, fail(ErrForbidden, "forbidden")
	}
	return d, nil
}

func (s *Store) DeviceDetail(ctx context.Context, u *auth.User, id int64) (*DeviceDetail, error) {
	d, err := s.GetDevice(ctx, u, id)
	if err != nil {
		return nil, err
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT id, device_id, name, type, running, disabled, speed, mac, rx_bps, tx_bps,
		poe_watts, vlan_role, COALESCE(vlan_ids, '[]'), neighbor, comment, COALESCE(addresses, '[]'), uplink FROM interfaces WHERE device_id=? ORDER BY name`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := &DeviceDetail{Device: *d, Interfaces: []Interface{}, Services: []ServiceSnap{}, Neighbors: []NeighborSnap{}, Powers: []DeviceRef{}, BGP: []BGPSnap{}}
	if err := s.poeOf(ctx, u, out); err != nil {
		return nil, err
	}
	if out.WatchedPorts, err = s.watchedPorts(ctx, id); err != nil {
		return nil, err
	}
	for rows.Next() {
		var i Interface
		var vlans, addrs string
		if err := rows.Scan(&i.ID, &i.DeviceID, &i.Name, &i.Type, &i.Running, &i.Disabled, &i.Speed, &i.MAC, &i.RxBps, &i.TxBps,
			&i.PoeWatts, &i.VlanRole, &vlans, &i.Neighbor, &i.Comment, &addrs, &i.Uplink); err != nil {
			return nil, err
		}
		if json.Unmarshal([]byte(addrs), &i.Addresses) != nil || i.Addresses == nil {
			i.Addresses = []string{}
		}
		if json.Unmarshal([]byte(vlans), &i.VlanIDs) != nil || i.VlanIDs == nil {
			i.VlanIDs = []int{}
		}
		out.Interfaces = append(out.Interfaces, i)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	srows, err := s.DB.QueryContext(ctx, "SELECT name, COALESCE(port, 0), disabled, COALESCE(allowed, '') FROM device_services WHERE device_id=? ORDER BY name", id)
	if err != nil {
		return nil, err
	}
	for srows.Next() {
		var sv ServiceSnap
		if err := srows.Scan(&sv.Name, &sv.Port, &sv.Disabled, &sv.Allowed); err != nil {
			srows.Close()
			return nil, err
		}
		out.Services = append(out.Services, sv)
	}
	srows.Close()
	nrows, err := s.DB.QueryContext(ctx, `SELECT COALESCE(interface,''), COALESCE(address,''), COALESCE(mac,''), COALESCE(identity,''),
		COALESCE(platform,''), COALESCE(board,''), COALESCE(version,''), address_from_arp, COALESCE(found_by,''), COALESCE(remote_port,''), COALESCE(caps,'') FROM device_neighbors WHERE device_id=? ORDER BY interface, identity`, id)
	if err != nil {
		return nil, err
	}
	defer nrows.Close()
	for nrows.Next() {
		var n NeighborSnap
		if err := nrows.Scan(&n.Interface, &n.Address, &n.MAC, &n.Identity, &n.Platform, &n.Board, &n.Version, &n.FromARP, &n.FoundBy, &n.Port, &n.Caps); err != nil {
			return nil, err
		}
		out.Neighbors = append(out.Neighbors, n)
	}
	if err := nrows.Err(); err != nil {
		return nil, err
	}
	bgp, err := s.bgpSessions(ctx, id)
	if err != nil {
		return nil, err
	}
	out.BGP = append(out.BGP, bgp...)
	return out, nil
}

// DeviceInput: absent fields keep their stored value on update (REVIEW
// BUG-11); secrets are replaced only when a non-empty value is sent.
type DeviceInput struct {
	// Source: a signed-in admin of all sites does it, so what the device
	// reports may lead to a block on the whole fleet (Device.IDSSource). Set
	// by the server (validateDevice), never by what was sent.
	Source bool `json:"-"`
	// Signed: a signed-in person does it, no API key. A key that points the
	// device at another address takes the mark for writing off it (queue 138).
	// Set by the server, too.
	Signed         bool            `json:"-"`
	Name           *string         `json:"name"`
	Host           *string         `json:"host"`
	SiteID         Opt[int64]      `json:"siteId"`
	Method         *string         `json:"method"`
	SSHPort        *int            `json:"sshPort"`
	APIPort        *int            `json:"apiPort"`
	SNMPPort       *int            `json:"snmpPort"`
	SNMPCommunity  *string         `json:"snmpCommunity"`
	Username       *string         `json:"username"`
	Password       *string         `json:"password"`
	SSHKeyID       Opt[int64]      `json:"sshKeyId"`      // null: the password (queue 118)
	WriteUsername  *string         `json:"writeUsername"` // "" removes the account for changes
	WritePassword  *string         `json:"writePassword"` // "" or absent: unchanged
	PoweredBy      Opt[int64]      `json:"poweredBy"`     // null: not powered over PoE by a device here
	Thresholds     *map[string]int `json:"thresholds"`    // replaces them all; {} = the global limits
	PollIntervalMs Opt[int64]      `json:"pollIntervalMs"`
	Enabled        *bool           `json:"enabled"`
	Notes          *string         `json:"notes"`
	Tags           *[]string       `json:"tags"`
	Role           *string         `json:"role"`  // router, switch, ap; "": told from the model
	Host2          *string         `json:"host2"` // the second address (SPEC M17.8); "" removes it
}

// SiteRef returns the site the input assigns (set) or nil for "no site".
func (in *DeviceInput) SiteRef() *int64 {
	if !in.SiteID.Set || in.SiteID.Null {
		return nil
	}
	v := in.SiteID.V
	return &v
}

func emptyToNil(p *string) any {
	if p == nil || strings.TrimSpace(*p) == "" {
		return nil
	}
	return strings.TrimSpace(*p)
}

func (s *Store) encryptOpt(p *string) (any, error) {
	if p == nil || *p == "" {
		return nil, nil
	}
	return s.Box.Encrypt(*p)
}

func (s *Store) CreateDevice(ctx context.Context, in DeviceInput) (int64, error) {
	return s.createDevice(ctx, s.DB, in)
}

type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

func (s *Store) createDevice(ctx context.Context, db execer, in DeviceInput) (int64, error) {
	method, sshPort, apiPort, snmpPort, enabled := "ssh", s.DefaultSSHPort, s.DefaultAPIPort, 161, true
	if s.Defaults != nil {
		sshPort, apiPort = s.Defaults()
	}
	if in.Method != nil {
		method = *in.Method
	}
	if in.SSHPort != nil {
		sshPort = *in.SSHPort
	}
	if in.APIPort != nil {
		apiPort = *in.APIPort
	}
	if in.SNMPPort != nil {
		snmpPort = *in.SNMPPort
	}
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	tags := []string{}
	if in.Tags != nil {
		tags = *in.Tags
	}
	tagsJSON, _ := json.Marshal(tags)
	pw, err := s.encryptOpt(in.Password)
	if err != nil {
		return 0, err
	}
	comm, err := s.encryptOpt(in.SNMPCommunity)
	if err != nil {
		return 0, err
	}
	var poll any
	if in.PollIntervalMs.Set && !in.PollIntervalMs.Null {
		poll = in.PollIntervalMs.V
	}
	status := "unknown"
	if !enabled {
		status = "disabled"
	}
	wpw, err := s.encryptOpt(in.WritePassword)
	if err != nil {
		return 0, err
	}
	if err := keyRules(nil, in, ""); err != nil {
		return 0, err
	}
	var poweredBy, thresholds, key any
	if in.SSHKeyID.Set && !in.SSHKeyID.Null {
		key = in.SSHKeyID.V
	}
	if in.PoweredBy.Set && !in.PoweredBy.Null {
		poweredBy = in.PoweredBy.V
	}
	if in.Thresholds != nil {
		thresholds = thresholdsJSON(*in.Thresholds)
	}
	res, err := db.ExecContext(ctx, `INSERT INTO devices
		(name, host, site_id, method, ssh_port, api_port, snmp_port, snmp_community, username, password_enc, poll_interval_ms, enabled, notes, tags, status,
		 write_username, write_password_enc, powered_by, thresholds, role, host2, ids_source, ssh_key_id)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		strings.TrimSpace(*in.Name), strings.TrimSpace(*in.Host), in.SiteRef(), method, sshPort, apiPort, snmpPort, comm,
		emptyToNil(in.Username), pw, poll, enabled, emptyToNil(in.Notes), string(tagsJSON), status, emptyToNil(in.WriteUsername), wpw, poweredBy, thresholds, emptyToNil(in.Role),
		emptyToNil(in.Host2), in.Source, key)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// secretsMustFollow names the stored secrets an edit has to carry again: a
// new host, port or method may reach another machine, and the pinned key or
// certificate is forgotten below, so the next connection trusts it on first
// use - a stored password must never be what it gets (attack review A1).
// Empty: nothing to type again.
func secretsMustFollow(cur *Device, in DeviceInput) []string {
	if !movedBy(cur, in) {
		return nil
	}
	given := func(p *string) bool { return p != nil && *p != "" }
	var missing []string
	if cur.PasswordEnc != "" && !keyBeforeOrAfter(cur, in) && !given(in.Password) { // with a key: forgotten instead (updateDevice)
		missing = append(missing, "password")
	}
	writeRemoved := in.WriteUsername != nil && strings.TrimSpace(*in.WriteUsername) == ""
	if cur.WritePasswordEnc != "" && !writeRemoved && !given(in.WritePassword) {
		missing = append(missing, "writePassword")
	}
	if cur.CommunityEnc != "" && !given(in.SNMPCommunity) {
		missing = append(missing, "snmpCommunity")
	}
	return missing
}

// keyBeforeOrAfter: the device signs in with an SSH key, or will after the
// edit: a password stored for it is of no use at a new address.
func keyBeforeOrAfter(cur *Device, in DeviceInput) bool {
	return cur.SSHKeyID != nil || in.SSHKeyID.Set && !in.SSHKeyID.Null
}

// movedBy: the edit may have the device reached at another machine.
func movedBy(cur *Device, in DeviceInput) bool {
	return !sameHost(*in.Host, cur.Host) ||
		(in.Method != nil && *in.Method != cur.Method) ||
		(in.SSHPort != nil && *in.SSHPort != cur.SSHPort) ||
		(in.APIPort != nil && *in.APIPort != cur.APIPort) ||
		(in.SNMPPort != nil && *in.SNMPPort != cur.SNMPPort)
}

// sameHost: the same address, whatever the case of its letters. One answer for
// both questions - must the secrets be entered again, is the pinned key
// forgotten: a new spelling once dropped the key without asking for the
// password (audit D31).
func sameHost(a, b string) bool { return strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b)) }

// UpdateDevice applies an edit. The check of secretsMustFollow and the write
// are one transaction, so the row checked is the row changed.
func (s *Store) UpdateDevice(ctx context.Context, id int64, in DeviceInput) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := s.updateDevice(ctx, tx, id, in, ""); err != nil {
		return err
	}
	return tx.Commit()
}

// UpdateDevices applies one input per device in one transaction (SPEC M2.4,
// bulk edit): all of them or none. An error names the device.
func (s *Store) UpdateDevices(ctx context.Context, ins map[int64]DeviceInput) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	ids := make([]int64, 0, len(ins))
	for id := range ins {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	for _, id := range ids {
		if err := s.updateDevice(ctx, tx, id, ins[id], strings.TrimSpace(*ins[id].Name)+": "); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// updateDevice writes in to device id inside tx; who prefixes an error.
func (s *Store) updateDevice(ctx context.Context, tx *sql.Tx, id int64, in DeviceInput, who string) error {
	cur, err := scanDevice(tx.QueryRowContext(ctx, "SELECT "+deviceCols+" FROM devices d WHERE d.id=?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return fail(ErrNotFound, who+"not found")
	}
	if err != nil {
		return err
	}
	if missing := secretsMustFollow(cur, in); len(missing) > 0 {
		return fail(ErrInvalid, who+"new host, port or method: enter "+strings.Join(missing, ", ")+
			" again (stored secrets are never sent to a new address)")
	}
	if err := keyRules(cur, in, who); err != nil {
		return err
	}
	sets := []string{"name=?", "host=?"}
	args := []any{strings.TrimSpace(*in.Name), strings.TrimSpace(*in.Host)}
	add := func(col string, v any) { sets, args = append(sets, col+"=?"), append(args, v) }
	// pointed at another machine by somebody whose word does not reach the
	// whole fleet: what it reports blocks nobody until an admin of all sites
	// says so (queue 85, V5)
	if !in.Source && (movedBy(cur, in) || in.Host2 != nil && !sameHost(*in.Host2, deref(cur.Host2))) {
		add("ids_source", false)
	}
	// an API key never decides where writes go (ADR-0005 §4)
	if !in.Signed && (movedBy(cur, in) || in.Host2 != nil && !sameHost(*in.Host2, deref(cur.Host2))) {
		add("write_allowed", false)
	}
	if in.SiteID.Set {
		add("site_id", in.SiteRef())
	}
	if in.Method != nil {
		add("method", *in.Method)
	}
	if in.SSHPort != nil {
		add("ssh_port", *in.SSHPort)
	}
	if in.APIPort != nil {
		add("api_port", *in.APIPort)
	}
	if in.SNMPPort != nil {
		add("snmp_port", *in.SNMPPort)
	}
	if in.Username != nil {
		add("username", emptyToNil(in.Username))
	}
	if in.Password != nil && *in.Password != "" {
		pw, err := s.Box.Encrypt(*in.Password)
		if err != nil {
			return err
		}
		add("password_enc", pw)
	} else if keyBeforeOrAfter(cur, in) && movedBy(cur, in) { // the password kept from before the key must not go to a new address later
		add("password_enc", nil)
	}
	if in.SSHKeyID.Set {
		if in.SSHKeyID.Null {
			add("ssh_key_id", nil)
		} else {
			add("ssh_key_id", in.SSHKeyID.V)
		}
	}
	if in.WriteUsername != nil && strings.TrimSpace(*in.WriteUsername) == "" { // removed: the password goes too
		add("write_username", nil)
		add("write_password_enc", nil)
	} else {
		if in.WriteUsername != nil {
			add("write_username", strings.TrimSpace(*in.WriteUsername))
		}
		if in.WritePassword != nil && *in.WritePassword != "" {
			wpw, err := s.Box.Encrypt(*in.WritePassword)
			if err != nil {
				return err
			}
			add("write_password_enc", wpw)
		}
	}
	if in.SNMPCommunity != nil && *in.SNMPCommunity != "" {
		c, err := s.Box.Encrypt(*in.SNMPCommunity)
		if err != nil {
			return err
		}
		add("snmp_community", c)
	}
	if in.PollIntervalMs.Set {
		if in.PollIntervalMs.Null {
			add("poll_interval_ms", nil)
		} else {
			add("poll_interval_ms", in.PollIntervalMs.V)
		}
	}
	if in.Enabled != nil {
		add("enabled", *in.Enabled)
		sets = append(sets, "paused_until = NULL") // switched by hand: no pause any more
		// 'disabled' is a status of its own (REVIEW BUG-4); re-enabled = unknown until polled
		sets = append(sets, "status = CASE WHEN ? THEN (CASE WHEN status = 'disabled' THEN 'unknown' ELSE status END) ELSE 'disabled' END")
		args = append(args, *in.Enabled)
	}
	if in.Notes != nil {
		add("notes", emptyToNil(in.Notes))
	}
	if in.Role != nil {
		add("role", emptyToNil(in.Role))
	}
	if in.Host2 != nil { // SPEC M17.8: a new second address starts unchecked, on the first
		add("host2", emptyToNil(in.Host2))
		if strings.TrimSpace(*in.Host2) != deref(cur.Host2) {
			sets = append(sets, "host2_active=0", "host2_since=NULL", "host2_ok=NULL", "host2_checked_at=NULL", "host2_error=NULL")
			if _, err := tx.ExecContext(ctx, "DELETE FROM metric_alerts WHERE device_id=? AND metric=?", id, SecondAddressAlert); err != nil {
				return err
			}
		}
	}
	if in.PoweredBy.Set {
		if in.PoweredBy.Null {
			add("powered_by", nil)
		} else {
			add("powered_by", in.PoweredBy.V)
		}
	}
	if in.Thresholds != nil {
		add("thresholds", thresholdsJSON(*in.Thresholds))
	}
	if in.Tags != nil {
		t, _ := json.Marshal(*in.Tags)
		add("tags", string(t))
	}
	// a new address or port reaches a possibly different service: forget its
	// pinned key or certificate. The serial number and software ID stay, so a
	// different router behind the new address is still 'other-device'.
	same := sameHost(*in.Host, cur.Host)
	sets = append(sets,
		"ssh_host_key = CASE WHEN ? AND ssh_port = COALESCE(?, ssh_port) THEN ssh_host_key ELSE NULL END",
		"tls_fingerprint = CASE WHEN ? AND api_port = COALESCE(?, api_port) THEN tls_fingerprint ELSE NULL END",
		"pending_identity = CASE WHEN ? AND ssh_port = COALESCE(?, ssh_port) AND api_port = COALESCE(?, api_port) THEN pending_identity ELSE NULL END")
	args = append(args, same, in.SSHPort, same, in.APIPort, same, in.SSHPort, in.APIPort)
	// a new first address, or another method: polled there first (SPEC M17.8)
	sets = append(sets, "host2_active = CASE WHEN ? AND method = COALESCE(?, method) THEN host2_active ELSE 0 END")
	args = append(args, same, in.Method)
	_, err = tx.ExecContext(ctx, "UPDATE devices SET "+strings.Join(sets, ", ")+", updated_at="+nowMs+" WHERE id=?", append(args, id)...)
	return err
}

// DuplicateDevice copies a device to a new name and address in the same site:
// settings and user names, never a password or the SNMP community - those
// would go to an address nobody has checked (attack review A1).
func (s *Store) DuplicateDevice(ctx context.Context, id int64, name, host string, source bool) (int64, error) {
	res, err := s.DB.ExecContext(ctx, `INSERT INTO devices
		(name, host, site_id, method, ssh_port, api_port, snmp_port, username, poll_interval_ms, enabled, notes, tags,
		 write_username, ids_source, status)
		SELECT ?, ?, site_id, method, ssh_port, api_port, snmp_port, username, poll_interval_ms,
		-- a paused device counts as enabled: the pause is its own, not the copy's
		-- (a copy in a paused site is paused with the site by the caller)
		CASE WHEN enabled = 1 OR paused_until IS NOT NULL THEN 1 ELSE 0 END, notes, tags,
		write_username, ?,
		CASE WHEN enabled = 1 OR paused_until IS NOT NULL THEN 'unknown' ELSE 'disabled' END
		FROM devices WHERE id=?`, strings.TrimSpace(name), strings.TrimSpace(host), source, id)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// deleteBatchPause: between two batches of a long delete (DeleteDevice,
// PruneLogs; see pauseBetweenBatches).
var deleteBatchPause = 120 * time.Millisecond

// deleteBatchTarget: how long one batch of a long delete may hold the write
// lock. The batch size follows it, so a slow disk, a slow host or the race
// detector get smaller batches instead of longer holds.
var deleteBatchTarget = 150 * time.Millisecond

// DeleteDevice removes a device and everything it owns. One DELETE with the
// cascade held the write lock for seconds on a big log (REVIEW S4: polls,
// logins and schedules wait, past busy_timeout they fail); so the big child
// tables go first in small batches, each its own short write, and the final
// DELETE cascades over what is left, which is small. A delete that stops
// half-way leaves the device in place with part of its history: run it again.
//
// The batches: deleteInBatches.
func (s *Store) DeleteDevice(ctx context.Context, id int64) error {
	batches := []struct {
		q    string
		size batchSize
	}{
		{"DELETE FROM logs WHERE id IN (SELECT id FROM logs WHERE device_id = ?1 ORDER BY id LIMIT ?2)", logBatch},
		{"DELETE FROM metrics_5m WHERE device_id = ?1 AND ts IN (SELECT ts FROM metrics_5m WHERE device_id = ?1 ORDER BY ts LIMIT ?2)", batchSize{1000, 100, 5000}},
		{"DELETE FROM metrics_1h WHERE device_id = ?1 AND ts IN (SELECT ts FROM metrics_1h WHERE device_id = ?1 ORDER BY ts LIMIT ?2)", batchSize{1000, 100, 5000}},
		{"DELETE FROM metrics_1d WHERE device_id = ?1 AND ts IN (SELECT ts FROM metrics_1d WHERE device_id = ?1 ORDER BY ts LIMIT ?2)", batchSize{1000, 100, 5000}},
		{"DELETE FROM sensor_5m WHERE device_id = ?1 AND (sensor, ts) IN (SELECT sensor, ts FROM sensor_5m WHERE device_id = ?1 ORDER BY sensor, ts LIMIT ?2)", batchSize{1000, 100, 5000}},
		{"DELETE FROM sensor_1h WHERE device_id = ?1 AND (sensor, ts) IN (SELECT sensor, ts FROM sensor_1h WHERE device_id = ?1 ORDER BY sensor, ts LIMIT ?2)", batchSize{1000, 100, 5000}},
		{"DELETE FROM sensor_1d WHERE device_id = ?1 AND (sensor, ts) IN (SELECT sensor, ts FROM sensor_1d WHERE device_id = ?1 ORDER BY sensor, ts LIMIT ?2)", batchSize{1000, 100, 5000}},
		{"DELETE FROM traffic_1m WHERE device_id = ?1 AND (iface, ts) IN (SELECT iface, ts FROM traffic_1m WHERE device_id = ?1 ORDER BY iface, ts LIMIT ?2)", batchSize{1000, 100, 5000}},
		{"DELETE FROM traffic_5m WHERE device_id = ?1 AND (iface, ts) IN (SELECT iface, ts FROM traffic_5m WHERE device_id = ?1 ORDER BY iface, ts LIMIT ?2)", batchSize{1000, 100, 5000}},
		{"DELETE FROM traffic_1h WHERE device_id = ?1 AND (iface, ts) IN (SELECT iface, ts FROM traffic_1h WHERE device_id = ?1 ORDER BY iface, ts LIMIT ?2)", batchSize{1000, 100, 5000}},
		{"DELETE FROM traffic_1d WHERE device_id = ?1 AND (iface, ts) IN (SELECT iface, ts FROM traffic_1d WHERE device_id = ?1 ORDER BY iface, ts LIMIT ?2)", batchSize{1000, 100, 5000}},
		{"DELETE FROM uplink_traffic WHERE device_id = ?1 AND (iface, ts) IN (SELECT iface, ts FROM uplink_traffic WHERE device_id = ?1 ORDER BY iface, ts LIMIT ?2)", batchSize{1000, 100, 5000}},
		{"DELETE FROM uplink_quality WHERE device_id = ?1 AND (iface, hourly, ts) IN (SELECT iface, hourly, ts FROM uplink_quality WHERE device_id = ?1 ORDER BY iface, hourly, ts LIMIT ?2)", batchSize{1000, 100, 5000}},
		{"DELETE FROM backups WHERE id IN (SELECT id FROM backups WHERE device_id = ?1 ORDER BY id LIMIT ?2)", batchSize{5, 1, 20}}, // gzip exports: few per write
	}
	for _, b := range batches {
		if _, err := s.deleteInBatches(ctx, nil, b.size, b.q, id); err != nil {
			return err
		}
	}
	_, err := s.DB.ExecContext(ctx, "DELETE FROM devices WHERE id=?", id)
	return err
}

// batchSize: how many rows one batch of a long delete takes - at first, at
// least and at most.
type batchSize struct{ start, min, limit int64 }

// logBatch: batches of log rows (a fixed 20 000 held the write lock ~0.5 s
// on Linux and longer under the race detector).
var logBatch = batchSize{1000, 100, 20000}

// deleteInBatches runs q - a DELETE whose last parameter says how many rows
// it may take - again and again until it takes fewer than that, each batch
// its own short write. A batch starts small and doubles while it takes under
// half of deleteBatchTarget, halves when it takes longer (never under min,
// never over limit). between runs between two batches; nil: a pause of
// deleteBatchPause. It returns the rows removed.
func (s *Store) deleteInBatches(ctx context.Context, between func(context.Context) error, size batchSize, q string, args ...any) (int64, error) {
	if between == nil {
		between = pauseBetweenBatches
	}
	var total int64
	n := size.start
	for {
		t0 := time.Now()
		res, err := s.DB.ExecContext(ctx, q, append(args[:len(args):len(args)], n)...)
		if err != nil {
			return total, err
		}
		got, _ := res.RowsAffected()
		total += got
		if got < n {
			return total, nil
		}
		switch took := time.Since(t0); {
		case took > deleteBatchTarget && n > size.min:
			n = max(n/2, size.min)
		case took < deleteBatchTarget/2 && n < size.limit:
			n = min(n*2, size.limit)
		}
		if err := between(ctx); err != nil {
			return total, err
		}
	}
}

// pauseBetweenBatches: SQLite's busy wait is no queue: a waiting writer
// sleeps up to 100 ms between tries, and a loop that takes the lock again at
// once starves it past busy_timeout. A pause longer than that sleep lets it in.
func pauseBetweenBatches(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(deleteBatchPause):
		return nil
	}
}

// breather is the same pause for a loop of short writes, taken only once the
// loop has worked for a while: the hourly round has one or two writes and never
// waits, 90 days of hours to sum up after a restore lose no poll result (load
// check 2026-12-24: SQLITE_BUSY for minutes).
type breather struct{ since time.Time }

var breatherWork = 250 * time.Millisecond // tests shorten it

func (b *breather) pause(ctx context.Context) error {
	if b.since.IsZero() {
		b.since = time.Now()
	}
	if time.Since(b.since) < breatherWork {
		return ctx.Err()
	}
	err := pauseBetweenBatches(ctx)
	b.since = time.Now()
	return err
}

// Tags lists the tags of devices the user may see (REVIEW SEC-9).
func (s *Store) Tags(ctx context.Context, u *auth.User) ([]string, error) {
	where, args := u.DeviceFilter("d")
	rows, err := s.DB.QueryContext(ctx, "SELECT DISTINCT j.value FROM devices d, json_each(d.tags) j WHERE "+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var t string
		if err := rows.Scan(&t); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	sort.Strings(out)
	return out, rows.Err()
}

// EncryptLegacyCommunities encrypts SNMP communities stored in clear by the
// v0.2.0 server (REVIEW SEC-15). Idempotent; runs at start.
func (s *Store) EncryptLegacyCommunities(ctx context.Context) (int, error) {
	rows, err := s.DB.QueryContext(ctx, "SELECT id, snmp_community FROM devices WHERE snmp_community IS NOT NULL AND snmp_community != ''")
	if err != nil {
		return 0, err
	}
	type pending struct {
		id int64
		v  string
	}
	var todo []pending
	for rows.Next() {
		var p pending
		if err := rows.Scan(&p.id, &p.v); err != nil {
			rows.Close()
			return 0, err
		}
		if !looksEncrypted(p.v) {
			todo = append(todo, p)
		}
	}
	rows.Close()
	for _, p := range todo {
		enc, err := s.Box.Encrypt(p.v)
		if err != nil {
			return 0, err
		}
		if _, err := s.DB.ExecContext(ctx, "UPDATE devices SET snmp_community=? WHERE id=?", enc, p.id); err != nil {
			return 0, err
		}
	}
	return len(todo), nil
}
