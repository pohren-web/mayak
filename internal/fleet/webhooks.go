package fleet

// Webhooks (SPEC M10): stored with the address, the headers and the signing
// secret encrypted; the API shows a hint of the address and the header
// names, never the values.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"
)

// Webhook: what the API shows.
type Webhook struct {
	ID             int64    `json:"id"`
	Name           string   `json:"name"`
	Format         string   `json:"format"`
	URLHint        string   `json:"urlHint"`
	Method         string   `json:"method"`
	HeaderNames    []string `json:"headerNames"`
	BodyTemplate   string   `json:"bodyTemplate"`
	HasSecret      bool     `json:"hasSecret"`
	Events         []string `json:"events"`
	SiteIDs        []int64  `json:"siteIds"` // null: every site
	Tags           []string `json:"tags"`
	ExcludeTags    []string `json:"excludeTags"` // routers with one of these are left out
	HoldOfflineS   int      `json:"holdOfflineS"`
	RemindOfflineH int      `json:"remindOfflineH"` // device.still-offline every this many hours while down
	Retry          bool     `json:"retry"`          // failed deliveries tried again (30 s, 2 min, 10 min), then kept as dead letters
	NoAddresses    bool     `json:"noAddresses"`    // nothing it sends names an IP address or a host (SPEC M16.11)
	Lang           string   `json:"lang"`           // en, ru, uk: the language of its texts (queue 52)
	Enabled        bool     `json:"enabled"`
	CreatedBy      string   `json:"createdBy"`
	CreatedAt      int64    `json:"createdAt"`
	UpdatedAt      int64    `json:"updatedAt"`
	LastAt         *int64   `json:"lastAt"`
	LastStatus     *string  `json:"lastStatus"`
	LastError      *string  `json:"lastError"`
	Failures       int      `json:"failures"` // waiting for a retry or given up

	urlEnc, headersEnc, secretEnc string
}

// WebhookSend: a webhook with its secrets, for a delivery only.
type WebhookSend struct {
	Webhook
	URL     string
	Headers map[string]string
	Secret  string
}

// WebhookInput: on a change, an absent address, headers or secret keep the
// stored one; "secret": null removes it.
type WebhookInput struct {
	Name           string             `json:"name"`
	Format         string             `json:"format"`
	URL            string             `json:"url"`
	Method         string             `json:"method"`
	Headers        *map[string]string `json:"headers"`
	BodyTemplate   string             `json:"bodyTemplate"`
	Secret         Opt[string]        `json:"secret"`
	Events         []string           `json:"events"`
	SiteIDs        []int64            `json:"siteIds"` // null or absent: every site
	Tags           []string           `json:"tags"`
	ExcludeTags    []string           `json:"excludeTags"`
	HoldOfflineS   int                `json:"holdOfflineS"`
	RemindOfflineH int                `json:"remindOfflineH"` // 0: the default, 24
	Retry          bool               `json:"retry"`
	NoAddresses    bool               `json:"noAddresses"`
	Lang           string             `json:"lang"` // "": en for a new webhook, else as it was
	Enabled        *bool              `json:"enabled"`
}

const webhookCols = `id, name, format, url_enc, url_hint, method, COALESCE(headers_enc, ''), header_names, COALESCE(body_template, ''),
	COALESCE(secret_enc, ''), events, site_ids, tags, hold_offline_s, retry, enabled, created_by, created_at, updated_at, last_at, last_status, last_error,
	(SELECT COUNT(*) FROM webhook_failures f WHERE f.webhook_id = webhooks.id), no_addresses, exclude_tags, remind_offline_h, lang`

func scanWebhook(r scanner) (*Webhook, error) {
	var w Webhook
	var names, events, tags, exclude string
	var sites sql.NullString
	if err := r.Scan(&w.ID, &w.Name, &w.Format, &w.urlEnc, &w.URLHint, &w.Method, &w.headersEnc, &names, &w.BodyTemplate,
		&w.secretEnc, &events, &sites, &tags, &w.HoldOfflineS, &w.Retry, &w.Enabled, &w.CreatedBy, &w.CreatedAt, &w.UpdatedAt,
		&w.LastAt, &w.LastStatus, &w.LastError, &w.Failures, &w.NoAddresses, &exclude, &w.RemindOfflineH, &w.Lang); err != nil {
		return nil, err
	}
	w.HasSecret = w.secretEnc != ""
	w.HeaderNames, w.Events, w.Tags, w.ExcludeTags = []string{}, []string{}, []string{}, []string{}
	json.Unmarshal([]byte(exclude), &w.ExcludeTags)
	json.Unmarshal([]byte(names), &w.HeaderNames)
	json.Unmarshal([]byte(events), &w.Events)
	json.Unmarshal([]byte(tags), &w.Tags)
	if sites.Valid {
		w.SiteIDs = []int64{}
		json.Unmarshal([]byte(sites.String), &w.SiteIDs)
	}
	return &w, nil
}

func (s *Store) Webhooks(ctx context.Context) ([]Webhook, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+webhookCols+` FROM webhooks ORDER BY name COLLATE NOCASE, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Webhook{}
	for rows.Next() {
		w, err := scanWebhook(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *w)
	}
	return out, rows.Err()
}

func (s *Store) Webhook(ctx context.Context, id int64) (*Webhook, error) {
	w, err := scanWebhook(s.DB.QueryRowContext(ctx, `SELECT `+webhookCols+` FROM webhooks WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fail(ErrNotFound, "webhook not found")
	}
	return w, err
}

// Unlock: the webhook with its secrets decrypted, for a delivery.
func (s *Store) Unlock(w *Webhook) (*WebhookSend, error) {
	out := &WebhookSend{Webhook: *w, Headers: map[string]string{}}
	var err error
	if out.URL, err = s.Box.Decrypt(w.urlEnc); err != nil {
		return nil, errors.New("the stored address cannot be decrypted (was the encryption key changed?)")
	}
	if w.headersEnc != "" {
		plain, err := s.Box.Decrypt(w.headersEnc)
		if err != nil || json.Unmarshal([]byte(plain), &out.Headers) != nil {
			return nil, errors.New("the stored headers cannot be decrypted (was the encryption key changed?)")
		}
	}
	if w.secretEnc != "" {
		if out.Secret, err = s.Box.Decrypt(w.secretEnc); err != nil {
			return nil, errors.New("the stored secret cannot be decrypted (was the encryption key changed?)")
		}
	}
	return out, nil
}

// SameAddress: url is the stored address of w. An address that cannot be
// decrypted is not the same.
func (s *Store) SameAddress(w *Webhook, url string) bool {
	cur, err := s.Box.Decrypt(w.urlEnc)
	return err == nil && cur == url
}

// SaveWebhook adds (id 0) or changes a webhook; hint is shown in its place.
func (s *Store) SaveWebhook(ctx context.Context, id int64, in WebhookInput, hint, by string) (int64, error) {
	now := time.Now().UnixMilli()
	events, _ := json.Marshal(in.Events)
	tags, _ := json.Marshal(nonNilStrings(in.Tags))
	exclude, _ := json.Marshal(nonNilStrings(in.ExcludeTags))
	remind := in.RemindOfflineH
	if remind == 0 {
		remind = 24
	}
	var sites any
	if in.SiteIDs != nil {
		b, _ := json.Marshal(in.SiteIDs)
		sites = string(b)
	}
	enabled := in.Enabled == nil || *in.Enabled
	if in.Lang == "" {
		in.Lang = "en"
	}
	sets := []string{"name=?", "format=?", "method=?", "body_template=?", "events=?", "site_ids=?", "tags=?", "exclude_tags=?", "hold_offline_s=?", "remind_offline_h=?", "retry=?", "no_addresses=?", "lang=?", "enabled=?", "updated_at=?"}
	args := []any{in.Name, in.Format, in.Method, nullStr(in.BodyTemplate), string(events), sites, string(tags), string(exclude), in.HoldOfflineS, remind, in.Retry, in.NoAddresses, in.Lang, enabled, now}
	if in.URL != "" {
		enc, err := s.Box.Encrypt(in.URL)
		if err != nil {
			return 0, err
		}
		sets, args = append(sets, "url_enc=?", "url_hint=?"), append(args, enc, hint)
	}
	if in.Headers != nil {
		names := []string{}
		var enc any
		if len(*in.Headers) > 0 {
			for k := range *in.Headers {
				names = append(names, k)
			}
			slices.Sort(names)
			b, _ := json.Marshal(*in.Headers)
			e, err := s.Box.Encrypt(string(b))
			if err != nil {
				return 0, err
			}
			enc = e
		}
		n, _ := json.Marshal(names)
		sets, args = append(sets, "headers_enc=?", "header_names=?"), append(args, enc, string(n))
	}
	if in.Secret.Set {
		var enc any
		if !in.Secret.Null && in.Secret.V != "" {
			e, err := s.Box.Encrypt(in.Secret.V)
			if err != nil {
				return 0, err
			}
			enc = e
		}
		sets, args = append(sets, "secret_enc=?"), append(args, enc)
	}
	if id == 0 {
		cols := []string{"created_by", "created_at"}
		vals := []any{by, now}
		for _, x := range sets {
			cols = append(cols, strings.TrimSuffix(x, "=?"))
		}
		vals = append(vals, args...)
		res, err := s.DB.ExecContext(ctx, `INSERT INTO webhooks (`+strings.Join(cols, ", ")+`) VALUES (?`+strings.Repeat(",?", len(cols)-1)+`)`, vals...)
		if err != nil {
			return 0, err
		}
		return res.LastInsertId()
	}
	res, err := s.DB.ExecContext(ctx, `UPDATE webhooks SET `+strings.Join(sets, ", ")+` WHERE id=?`, append(args, id)...)
	if err != nil {
		return 0, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return 0, fail(ErrNotFound, "webhook not found")
	}
	return id, nil
}

func (s *Store) DeleteWebhook(ctx context.Context, id int64) (string, error) {
	var name string
	if err := s.DB.QueryRowContext(ctx, `DELETE FROM webhooks WHERE id=? RETURNING name`, id).Scan(&name); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", fail(ErrNotFound, "webhook not found")
		}
		return "", err
	}
	return name, nil
}

// WebhookDelivered records how the last delivery went ("" = ok).
func (s *Store) WebhookDelivered(ctx context.Context, id int64, errText string) error {
	status := "ok"
	if errText != "" {
		status = "failed"
	}
	_, err := s.DB.ExecContext(ctx, `UPDATE webhooks SET last_at=?, last_status=?, last_error=? WHERE id=?`,
		time.Now().UnixMilli(), status, nullStr(errText), id)
	return err
}

// EventDevice: what an event says about its device.
type EventDevice struct {
	ID       int64    `json:"id"`
	Name     string   `json:"name"`
	Host     string   `json:"host"`
	SiteID   *int64   `json:"siteId"`
	SiteName string   `json:"site"`
	Tags     []string `json:"tags"`
	Status   string   `json:"status"`
	Uptime   string   `json:"uptime"`
}

func (s *Store) EventDevice(ctx context.Context, id int64) (*EventDevice, error) {
	var d EventDevice
	var tags string
	err := s.DB.QueryRowContext(ctx, `SELECT d.id, d.name, d.host, d.site_id, COALESCE(s.name, ''), d.tags, d.status, COALESCE(d.uptime, '')
		FROM devices d LEFT JOIN sites s ON s.id = d.site_id WHERE d.id=?`, id).Scan(&d.ID, &d.Name, &d.Host, &d.SiteID, &d.SiteName, &tags, &d.Status, &d.Uptime)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fail(ErrNotFound, "device not found")
	}
	if err != nil {
		return nil, err
	}
	d.Tags = parseTags(tags)
	return &d, nil
}

func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// WebhookFailure: a delivery that failed — waiting for its next attempt, or
// given up (NextAt nil: a dead letter).
type WebhookFailure struct {
	ID        int64  `json:"id"`
	WebhookID int64  `json:"webhookId"`
	Event     string `json:"-"` // JSON of the event, to send it again
	EventType string `json:"event"`
	Summary   string `json:"summary"`
	Attempts  int    `json:"attempts"`
	NextAt    *int64 `json:"nextAt"`
	LastError string `json:"lastError"`
	CreatedAt int64  `json:"createdAt"`
	UpdatedAt int64  `json:"updatedAt"`
}

const failureCols = `id, webhook_id, event, event_type, summary, attempts, next_at, last_error, created_at, updated_at`

// failuresKept per webhook: the oldest dead letters go first.
const failuresKept = 100

func (s *Store) queryFailures(ctx context.Context, where string, args ...any) ([]WebhookFailure, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+failureCols+` FROM webhook_failures `+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []WebhookFailure{}
	for rows.Next() {
		var f WebhookFailure
		if err := rows.Scan(&f.ID, &f.WebhookID, &f.Event, &f.EventType, &f.Summary, &f.Attempts, &f.NextAt, &f.LastError, &f.CreatedAt, &f.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// AddWebhookFailure keeps a failed delivery (next nil: given up at once).
func (s *Store) AddWebhookFailure(ctx context.Context, webhookID int64, event, eventType, summary, errText string, next *time.Time) error {
	now := time.Now().UnixMilli()
	var nextAt any
	if next != nil {
		nextAt = next.UnixMilli()
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `INSERT INTO webhook_failures (webhook_id, event, event_type, summary, attempts, next_at, last_error, created_at, updated_at)
		VALUES (?,?,?,?,1,?,?,?,?)`, webhookID, event, eventType, summary, nextAt, errText, now, now); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM webhook_failures WHERE webhook_id=? AND next_at IS NULL AND id NOT IN
		(SELECT id FROM webhook_failures WHERE webhook_id=? ORDER BY id DESC LIMIT ?)`, webhookID, webhookID, failuresKept); err != nil {
		return err
	}
	return tx.Commit()
}

// WebhookFailures of one webhook, newest first.
func (s *Store) WebhookFailures(ctx context.Context, webhookID int64) ([]WebhookFailure, error) {
	return s.queryFailures(ctx, `WHERE webhook_id=? ORDER BY id DESC`, webhookID)
}

// DueWebhookFailures: retries whose time has come, oldest first.
func (s *Store) DueWebhookFailures(ctx context.Context, now time.Time) ([]WebhookFailure, error) {
	return s.queryFailures(ctx, `WHERE next_at IS NOT NULL AND next_at <= ? ORDER BY next_at, id LIMIT 100`, now.UnixMilli())
}

func (s *Store) WebhookFailure(ctx context.Context, webhookID, id int64) (*WebhookFailure, error) {
	list, err := s.queryFailures(ctx, `WHERE webhook_id=? AND id=?`, webhookID, id)
	if err != nil {
		return nil, err
	}
	if len(list) == 0 {
		return nil, fail(ErrNotFound, "failed delivery not found")
	}
	return &list[0], nil
}

// RetriedWebhookFailure: another attempt failed; next nil gives up.
func (s *Store) RetriedWebhookFailure(ctx context.Context, id int64, errText string, next *time.Time) error {
	var nextAt any
	if next != nil {
		nextAt = next.UnixMilli()
	}
	_, err := s.DB.ExecContext(ctx, `UPDATE webhook_failures SET attempts=attempts+1, next_at=?, last_error=?, updated_at=? WHERE id=?`,
		nextAt, errText, time.Now().UnixMilli(), id)
	return err
}

func (s *Store) DeleteWebhookFailure(ctx context.Context, id int64) error {
	_, err := s.DB.ExecContext(ctx, `DELETE FROM webhook_failures WHERE id=?`, id)
	return err
}

func (s *Store) ClearWebhookFailures(ctx context.Context, webhookID int64) (int64, error) {
	res, err := s.DB.ExecContext(ctx, `DELETE FROM webhook_failures WHERE webhook_id=?`, webhookID)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// WebhookHeld: an event a webhook holds back until DueAt (SPEC M10, the
// hold time), kept so that a restart does not forget it.
type WebhookHeld struct {
	WebhookID, DeviceID int64
	Iface               string
	Event               string
	DueAt               time.Time
}

// HoldWebhookEvent keeps (or replaces) what a webhook holds for a device.
func (s *Store) HoldWebhookEvent(ctx context.Context, h WebhookHeld) error {
	_, err := s.DB.ExecContext(ctx, `INSERT OR REPLACE INTO webhook_held (webhook_id, device_id, iface, event, due_at) VALUES (?, ?, ?, ?, ?)`,
		h.WebhookID, h.DeviceID, h.Iface, h.Event, h.DueAt.UnixMilli())
	return err
}

// ReleaseWebhookHeld removes it; false: nothing was held (told or
// cancelled already).
func (s *Store) ReleaseWebhookHeld(ctx context.Context, webhookID, deviceID int64, iface string) (bool, error) {
	res, err := s.DB.ExecContext(ctx, `DELETE FROM webhook_held WHERE webhook_id=? AND device_id=? AND iface=?`, webhookID, deviceID, iface)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// WebhookHeldAll: everything held, for the start of the webhook service.
func (s *Store) WebhookHeldAll(ctx context.Context) ([]WebhookHeld, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT webhook_id, device_id, iface, event, due_at FROM webhook_held ORDER BY due_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []WebhookHeld
	for rows.Next() {
		var h WebhookHeld
		var due int64
		if err := rows.Scan(&h.WebhookID, &h.DeviceID, &h.Iface, &h.Event, &due); err != nil {
			return nil, err
		}
		h.DueAt = time.UnixMilli(due)
		out = append(out, h)
	}
	return out, rows.Err()
}

// DownDevice: an enabled router that does not answer or cannot be read,
// and when it last answered.
type DownDevice struct {
	EventDevice
	LastSeen time.Time
}

// DownDevices: the enabled routers that are down now and were seen before
// (a paused router is disabled, so not among them).
func (s *Store) DownDevices(ctx context.Context) ([]DownDevice, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT d.id, d.name, d.host, d.site_id, COALESCE(s.name, ''), d.tags, d.status, COALESCE(d.uptime, ''),
		d.last_seen
		FROM devices d LEFT JOIN sites s ON s.id = d.site_id
		WHERE d.enabled = 1 AND d.last_seen IS NOT NULL AND d.status IN ('offline', 'not-accessible', 'auth-failed', 'key-changed', 'other-device', 'credentials-unreadable')
		ORDER BY d.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DownDevice
	for rows.Next() {
		var d DownDevice
		var tags string
		var seen int64
		if err := rows.Scan(&d.ID, &d.Name, &d.Host, &d.SiteID, &d.SiteName, &tags, &d.Status, &d.Uptime, &seen); err != nil {
			return nil, err
		}
		d.Tags = []string{}
		json.Unmarshal([]byte(tags), &d.Tags)
		d.LastSeen = time.UnixMilli(seen)
		out = append(out, d)
	}
	return out, rows.Err()
}

// WebhookReminded: the reminder slot last told for a router (zero: none).
func (s *Store) WebhookReminded(ctx context.Context, webhookID, deviceID int64) (time.Time, error) {
	var at int64
	err := s.DB.QueryRowContext(ctx, `SELECT last_at FROM webhook_reminded WHERE webhook_id=? AND device_id=?`, webhookID, deviceID).Scan(&at)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, nil
	}
	if err != nil {
		return time.Time{}, err
	}
	return time.UnixMilli(at), nil
}

func (s *Store) SetWebhookReminded(ctx context.Context, webhookID, deviceID int64, slot time.Time) error {
	_, err := s.DB.ExecContext(ctx, `INSERT OR REPLACE INTO webhook_reminded (webhook_id, device_id, last_at) VALUES (?, ?, ?)`, webhookID, deviceID, slot.UnixMilli())
	return err
}

// WebhookHolds: whether the webhook still holds back the router's offline.
func (s *Store) WebhookHolds(ctx context.Context, webhookID, deviceID int64) bool {
	var n int
	s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM webhook_held WHERE webhook_id=? AND device_id=? AND iface=''`, webhookID, deviceID).Scan(&n)
	return n > 0
}
