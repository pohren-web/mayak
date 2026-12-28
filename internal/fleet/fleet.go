// Package fleet is the data layer: sites, devices, interfaces, metrics,
// activity. All SQL lives here; visibility is applied in SQL through the
// auth.User filters, so no handler can forget it (REVIEW SEC-9, PERF-2).
package fleet

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"mayak/internal/auth"
	"mayak/internal/secret"
)

var (
	ErrNotFound  = errors.New("not found")
	ErrForbidden = errors.New("forbidden")
	ErrConflict  = errors.New("conflict")
	ErrInvalid   = errors.New("invalid")
)

// Error carries an HTTP-relevant kind and a message safe to show.
type Error struct {
	Kind error
	Msg  string
}

func (e *Error) Error() string { return e.Msg }
func (e *Error) Unwrap() error { return e.Kind }

func fail(kind error, msg string) error { return &Error{kind, msg} }

type Store struct {
	DB             *sql.DB
	Box            *secret.Box
	DefaultSSHPort int
	DefaultAPIPort int
	Defaults       func() (ssh, api int) // when set, read for every new device (Settings page)
	TrafficDays    func() int            // days of 5-minute traffic history (Settings page); nil = DefaultTrafficDays

	PollEvery func() time.Duration // the poll interval of a device without its own; nil: unknown (availability.go)

	// channelSet: device id -> when its update channel was changed here; a
	// poll that started before it read the old channel and must not store it
	channelSet sync.Map

	hot hotStatements
}

// Opt is a JSON field that may be absent, null, or a value.
type Opt[T any] struct {
	Set, Null bool
	V         T
}

func (o *Opt[T]) UnmarshalJSON(b []byte) error {
	o.Set = true
	if string(b) == "null" {
		o.Null = true
		return nil
	}
	return json.Unmarshal(b, &o.V)
}

func isUnique(err error) bool {
	return err != nil && strings.Contains(err.Error(), "UNIQUE constraint failed")
}

// ---- activity ------------------------------------------------------------------

type Activity struct {
	ID       int64   `json:"id"`
	Ts       string  `json:"ts"`
	UserID   *int64  `json:"user_id"`
	Username *string `json:"username"`
	Action   string  `json:"action"`
	Target   *string `json:"target"`
	Detail   *string `json:"detail"`
	Sites    []int64 `json:"sites"`     // the sites it is about (0: a device without a site); [] = the whole installation
	IP       *string `json:"ip"`        // where it came from (queue 29); null: the CLI, the server, or before 0.7.34
	Agent    *string `json:"userAgent"` // the browser or client, cut to 300 characters
}

type clientKey struct{}

type client struct{ ip, agent string }

// WithClient: the address and the user agent of the request the context
// belongs to; LogAt writes them with the entry (queue 29).
func WithClient(ctx context.Context, ip, agent string) context.Context {
	if r := []rune(agent); len(r) > 300 {
		agent = string(r[:300])
	}
	return context.WithValue(ctx, clientKey{}, client{ip, agent})
}

// ActivityFilter narrows the activity log (queue 24). Empty fields do not
// filter. From and To are UTC "YYYY-MM-DD[ HH:MM[:SS]]", To inclusive.
type ActivityFilter struct {
	User   string // exact user name (an API key: "key:name")
	Action string // the action or its beginning ("device-" takes every device action)
	Site   *int64 // entries about this site (0: devices without a site)
	From   string
	To     string
	Q      string // text in the target, the detail or the user name
	Limit  int
}

// Log records an action about the whole installation (users, settings, the
// IDS whitelist ...): only admins of every site see it, and its author. An
// action about devices or sites goes through LogAt. u may be nil for the
// CLI / system.
func (s *Store) Log(ctx context.Context, u *auth.User, action, target, detail string) {
	s.LogAt(ctx, u, nil, action, target, detail)
}

// At: the sites an entry is about, for LogAt — nil (a device without a site)
// counts as site 0.
func At(sites ...*int64) []int64 {
	out := make([]int64, 0, len(sites))
	for _, p := range sites {
		var id int64
		if p != nil {
			id = *p
		}
		if !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	return out
}

// LogAt records an action about the sites given (At; SPEC M1.4): an admin of
// some sites sees it when it is about those only. It does not depend on the
// caller's context (REVIEW S1): after a write to a router the HTTP request may
// already be gone - a closed tab, a proxy timeout - and the entry must still be
// written. A failure is reported in the server log.
func (s *Store) LogAt(ctx context.Context, u *auth.User, sites []int64, action, target, detail string) {
	s.logEntry(ctx, u, sites, action, target, detail)
}

// LogFirst is LogAt for what must not happen without its entry: an error means
// that there is none.
func (s *Store) LogFirst(ctx context.Context, u *auth.User, sites []int64, action, target, detail string) error {
	_, err := s.logEntry(ctx, u, sites, action, target, detail)
	return err
}

// LogStart records a write to a router before it is sent, so that no end of
// the program and no full disk leaves a changed router without a trace
// (independent audit I6); an error: nothing may be sent. done replaces the
// text with what came of it.
func (s *Store) LogStart(ctx context.Context, u *auth.User, sites []int64, action, target, what string) (done func(detail string), err error) {
	id, err := s.logEntry(ctx, u, sites, action, target, what+": sent, its result is not known")
	if err != nil {
		return nil, err
	}
	return func(detail string) {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		if _, err := s.DB.ExecContext(ctx, "UPDATE activity SET detail=? WHERE id=?", nullStr(detail), id); err != nil {
			slog.Error("activity log: a result not written", "action", action, "target", target, "result", detail, "err", err)
		}
	}, nil
}

func (s *Store) logEntry(ctx context.Context, u *auth.User, sites []int64, action, target, detail string) (int64, error) {
	var uid *int64
	var name *string
	if u != nil {
		name = &u.Username
		if u.APIKeyID == 0 { // an API key is logged by its name ("key:..."), without a user id
			uid = &u.ID
		}
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	var id int64
	err := func() error {
		tx, err := s.DB.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		c, _ := ctx.Value(clientKey{}).(client)
		if err := tx.QueryRowContext(ctx, "INSERT INTO activity (user_id, username, action, target, detail, ip, user_agent) VALUES (?,?,?,?,?,?,?) RETURNING id",
			uid, name, action, nullStr(target), nullStr(detail), nullStr(c.ip), nullStr(c.agent)).Scan(&id); err != nil {
			return err
		}
		for _, site := range sites {
			if _, err := tx.ExecContext(ctx, "INSERT OR IGNORE INTO activity_sites (activity_id, site_id) VALUES (?,?)", id, site); err != nil {
				return err
			}
		}
		return tx.Commit()
	}()
	if err != nil {
		slog.Error("activity log entry not written", "action", action, "target", target, "err", err)
	}
	return id, err
}

// PruneActivity removes entries older than days (queue 29; the setting
// activity.retention_days). It returns how many went.
func (s *Store) PruneActivity(ctx context.Context, days int) (int64, error) {
	res, err := s.DB.ExecContext(ctx, "DELETE FROM activity WHERE ts < datetime('now', ?)", fmt.Sprintf("-%d days", days))
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected() // activity_sites rows go with them (ON DELETE CASCADE)
	return n, nil
}

// ListActivity: the latest entries u may see (nil: all). An admin of every
// site sees all of them; an admin of some sites, the entries about those
// sites only (a device without a site counts as one they see) and their own.
func (s *Store) ListActivity(ctx context.Context, u *auth.User, limit int) ([]Activity, error) {
	return s.FilterActivity(ctx, u, ActivityFilter{Limit: limit})
}

// likeArg: s for a LIKE … ESCAPE '\' pattern, its wildcards taken literally.
func likeArg(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

// FilterActivity: the entries u may see that match f, newest first.
func (s *Store) FilterActivity(ctx context.Context, u *auth.User, f ActivityFilter) ([]Activity, error) {
	limit := f.Limit
	where, args := "1=1", []any{}
	if u != nil && !u.Unrestricted() {
		seen := []any{int64(-1)} // never empty
		for _, id := range u.SiteScope {
			seen = append(seen, id)
		}
		if u.SeesSiteless() {
			seen = append(seen, int64(0))
		}
		own := "a.user_id = ?"
		args = append(args, u.ID)
		if u.APIKeyID != 0 {
			own, args = "(a.user_id IS NULL AND a.username = ?)", []any{u.Username}
		}
		where = own + ` OR (EXISTS (SELECT 1 FROM activity_sites x WHERE x.activity_id = a.id)
			AND NOT EXISTS (SELECT 1 FROM activity_sites x WHERE x.activity_id = a.id AND x.site_id NOT IN (` +
			strings.TrimSuffix(strings.Repeat("?,", len(seen)), ",") + `)))`
		args = append(args, seen...)
	}
	where = "(" + where + ")"
	if f.User != "" {
		where += " AND a.username = ?"
		args = append(args, f.User)
	}
	if f.Action != "" {
		where += ` AND a.action LIKE ? ESCAPE '\'`
		args = append(args, likeArg(f.Action)+"%")
	}
	if f.Site != nil {
		where += " AND EXISTS (SELECT 1 FROM activity_sites x WHERE x.activity_id = a.id AND x.site_id = ?)"
		args = append(args, *f.Site)
	}
	if f.From != "" {
		where += " AND a.ts >= ?"
		args = append(args, f.From)
	}
	if f.To != "" {
		to := f.To
		if len(to) == 10 { // a day: all of it
			to += " 23:59:59"
		} else if len(to) == 16 {
			to += ":59"
		}
		where += " AND a.ts <= ?"
		args = append(args, to)
	}
	if f.Q != "" {
		where += ` AND (a.target LIKE ? ESCAPE '\' OR a.detail LIKE ? ESCAPE '\' OR a.username LIKE ? ESCAPE '\' OR a.ip LIKE ? ESCAPE '\')`
		q := "%" + likeArg(f.Q) + "%"
		args = append(args, q, q, q, q)
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT a.id, a.ts, a.user_id, a.username, a.action, a.target, a.detail, a.ip, a.user_agent,
		COALESCE((SELECT GROUP_CONCAT(x.site_id) FROM activity_sites x WHERE x.activity_id = a.id), '')
		FROM activity a WHERE `+where+" ORDER BY a.ts DESC, a.id DESC LIMIT ?", append(args, limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Activity{}
	for rows.Next() {
		var a Activity
		var sites string
		if err := rows.Scan(&a.ID, &a.Ts, &a.UserID, &a.Username, &a.Action, &a.Target, &a.Detail, &a.IP, &a.Agent, &sites); err != nil {
			return nil, err
		}
		a.Sites = []int64{}
		for _, p := range strings.Split(sites, ",") {
			if id, err := strconv.ParseInt(p, 10, 64); err == nil {
				a.Sites = append(a.Sites, id)
			}
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func nullStr(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// ---- sites ---------------------------------------------------------------------

type Site struct {
	ID          int64   `json:"id"`
	Name        string  `json:"name"`
	Location    *string `json:"location"`
	Description *string `json:"description"`
	CreatedAt   string  `json:"created_at"`
	DeviceCount int     `json:"deviceCount"`
	PausedCount int     `json:"pausedCount"`  // its devices that are paused (SPEC M16.2); only where listed
	Paused      bool    `json:"paused"`       // the site is paused: a device added to it is paused too
	PausedUntil *string `json:"paused_until"` // when its pause ends by itself (UTC); null: by hand, or not paused
}

// pausedSite fills Paused / PausedUntil from sites.paused_until.
func (x *Site) pausedSite(v sql.NullInt64) {
	if x.Paused = v.Valid; v.Int64 > 0 {
		t := time.UnixMilli(v.Int64).UTC().Format("2006-01-02 15:04:05")
		x.PausedUntil = &t
	}
}

type SiteInput struct {
	Name        string       `json:"name"`
	Location    Opt[*string] `json:"location"`
	Description Opt[*string] `json:"description"`
}

func (s *Store) ListSites(ctx context.Context, u *auth.User) ([]Site, error) {
	where, args := u.SiteFilter("s")
	rows, err := s.DB.QueryContext(ctx, `SELECT s.id, s.name, s.location, s.description, s.created_at,
		(SELECT COUNT(*) FROM devices d WHERE d.site_id = s.id),
		(SELECT COUNT(*) FROM devices d WHERE d.site_id = s.id AND d.paused_until IS NOT NULL), s.paused_until
		FROM sites s WHERE `+where+` ORDER BY s.name`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Site{}
	for rows.Next() {
		var x Site
		var paused sql.NullInt64
		if err := rows.Scan(&x.ID, &x.Name, &x.Location, &x.Description, &x.CreatedAt, &x.DeviceCount, &x.PausedCount, &paused); err != nil {
			return nil, err
		}
		x.pausedSite(paused)
		out = append(out, x)
	}
	return out, rows.Err()
}

func (s *Store) GetSite(ctx context.Context, id int64) (*Site, error) {
	var x Site
	var paused sql.NullInt64
	err := s.DB.QueryRowContext(ctx, `SELECT id, name, location, description, created_at,
		(SELECT COUNT(*) FROM devices WHERE site_id = sites.id), paused_until FROM sites WHERE id=?`, id).
		Scan(&x.ID, &x.Name, &x.Location, &x.Description, &x.CreatedAt, &x.DeviceCount, &paused)
	x.pausedSite(paused)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fail(ErrNotFound, "not found")
	}
	return &x, err
}

func optStr(o Opt[*string]) any {
	if !o.Set || o.Null || o.V == nil || strings.TrimSpace(*o.V) == "" {
		return nil
	}
	return strings.TrimSpace(*o.V)
}

func (s *Store) CreateSite(ctx context.Context, in SiteInput) (*Site, error) {
	res, err := s.DB.ExecContext(ctx, "INSERT INTO sites (name, location, description) VALUES (?,?,?)",
		in.Name, optStr(in.Location), optStr(in.Description))
	if isUnique(err) {
		return nil, fail(ErrConflict, "site name already exists")
	}
	if err != nil {
		return nil, err
	}
	id, _ := res.LastInsertId()
	return s.GetSite(ctx, id)
}

func (s *Store) UpdateSite(ctx context.Context, id int64, in SiteInput) (*Site, error) {
	if _, err := s.GetSite(ctx, id); err != nil {
		return nil, err
	}
	sets, args := []string{"name=?"}, []any{in.Name}
	if in.Location.Set {
		sets, args = append(sets, "location=?"), append(args, optStr(in.Location))
	}
	if in.Description.Set {
		sets, args = append(sets, "description=?"), append(args, optStr(in.Description))
	}
	_, err := s.DB.ExecContext(ctx, "UPDATE sites SET "+strings.Join(sets, ", ")+" WHERE id=?", append(args, id)...)
	if isUnique(err) {
		return nil, fail(ErrConflict, "site name already exists")
	}
	if err != nil {
		return nil, err
	}
	return s.GetSite(ctx, id)
}

// DeleteSite refuses while devices belong to the site (REVIEW BUG-1).
func (s *Store) DeleteSite(ctx context.Context, id int64) (*Site, error) {
	site, err := s.GetSite(ctx, id)
	if err != nil {
		return nil, err
	}
	if site.DeviceCount > 0 {
		return nil, fail(ErrConflict, "site still has devices; move or delete them first")
	}
	// its departments and its plan go with it: another site may get its number
	view := TopologyView(&id, false, false)
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	for _, q := range []struct {
		sql string
		arg any
	}{{"DELETE FROM map_groups WHERE site_id=?", id}, {"DELETE FROM map_plans WHERE view=?", view}, {"DELETE FROM topology_layout WHERE view=?", view + ":plan"},
		{"DELETE FROM topology_layout WHERE view IN ('sites', 'sites:down') AND node=?", view}, {"DELETE FROM topology_shown WHERE view = 'sites' AND root=?", view},
		{"DELETE FROM map_notes WHERE view=?", view}, {"DELETE FROM map_notes WHERE view=?", view + ":down"}, {"DELETE FROM map_notes WHERE view=?", view + ":plan"}, {"DELETE FROM sites WHERE id=?", id}} {
		if _, err := tx.ExecContext(ctx, q.sql, q.arg); err != nil {
			return nil, err
		}
	}
	return site, tx.Commit()
}

func (s *Store) SiteExists(ctx context.Context, id int64) bool {
	var n int
	s.DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM sites WHERE id=?", id).Scan(&n)
	return n > 0
}

// SitesOfDevices: the sites of the devices given, for LogAt (0: no site).
// A device gone by now is left out.
func (s *Store) SitesOfDevices(ctx context.Context, ids []int64) []int64 {
	if len(ids) == 0 {
		return nil
	}
	in, args := idList(ids)
	out, err := s.idsOf(ctx, "SELECT DISTINCT COALESCE(site_id, 0) FROM devices WHERE id IN ("+in+")", args...)
	if err != nil {
		slog.Warn("the sites of devices for the activity log", "err", err)
	}
	return out
}

// SignInFailures: failed sign-ins to Mayak itself in the last 24 hours, for
// the Security page (queue 35): how many, from how many addresses, and the
// addresses with the most.
type SignInFailures struct {
	Count     int             `json:"count"`
	Addresses int             `json:"addresses"`
	Top       []SignInAddress `json:"top"`
}

type SignInAddress struct {
	IP      string `json:"ip"`
	Count   int    `json:"count"`
	Last    string `json:"last"`
	Country string `json:"country"`
}

func (s *Store) SignInFailures(ctx context.Context) (SignInFailures, error) {
	out := SignInFailures{Top: []SignInAddress{}}
	const since = "a.action IN ('login-failed', 'login-throttled') AND a.ts >= datetime('now', '-1 day')"
	if err := s.DB.QueryRowContext(ctx, "SELECT COUNT(*), COUNT(DISTINCT a.ip) FROM activity a WHERE "+since).Scan(&out.Count, &out.Addresses); err != nil {
		return out, err
	}
	rows, err := s.DB.QueryContext(ctx, "SELECT a.ip, COUNT(*), MAX(a.ts) FROM activity a WHERE "+since+
		" AND a.ip IS NOT NULL GROUP BY a.ip ORDER BY COUNT(*) DESC, MAX(a.ts) DESC LIMIT 5")
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var a SignInAddress
		if err := rows.Scan(&a.IP, &a.Count, &a.Last); err != nil {
			return out, err
		}
		out.Top = append(out.Top, a)
	}
	return out, rows.Err()
}
