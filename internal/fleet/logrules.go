package fleet

// Log rules (SPEC M17.4): stored rules, what they fired on, and the lines a
// rule is tried on. The rules themselves are applied in internal/logrules.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"mayak/internal/auth"
	"mayak/internal/logrules"
)

const ruleCols = `id, name, pattern, regex, topic, severity, site_id, tag, device_id, count, minutes, quiet, enabled, by_user, created_at`

func scanRule(sc interface{ Scan(...any) error }) (logrules.Rule, error) {
	var r logrules.Rule
	var created int64
	err := sc.Scan(&r.ID, &r.Name, &r.Pattern, &r.Regex, &r.Topic, &r.Severity, &r.SiteID, &r.Tag, &r.DeviceID, &r.Count, &r.Minutes, &r.Quiet, &r.Enabled, &r.By, &created)
	r.Created = fmtMs(created)
	return r, err
}

// LogRules: every rule, oldest first.
func (s *Store) LogRules(ctx context.Context) ([]logrules.Rule, error) {
	rows, err := s.DB.QueryContext(ctx, "SELECT "+ruleCols+" FROM log_rules ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []logrules.Rule{}
	for rows.Next() {
		r, err := scanRule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// LogRulesFor: the rules that watch a device u may see: those of every site,
// of a site or a device of theirs (audit D32).
func (s *Store) LogRulesFor(ctx context.Context, u *auth.User) ([]logrules.Rule, error) {
	all, err := s.LogRules(ctx)
	if err != nil || u.Unrestricted() && u.SeesSiteless() {
		return all, err
	}
	where, args := u.DeviceFilter("d")
	rows, err := s.DB.QueryContext(ctx, "SELECT d.id FROM devices d WHERE "+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	mine := map[int64]bool{}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		mine[id] = true
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := []logrules.Rule{}
	for _, r := range all {
		if (r.SiteID == nil || u.CanAccessSite(r.SiteID)) && (r.DeviceID == nil || mine[*r.DeviceID]) {
			out = append(out, r)
		}
	}
	return out, nil
}

// LogRule: one rule.
func (s *Store) LogRule(ctx context.Context, id int64) (logrules.Rule, error) {
	r, err := scanRule(s.DB.QueryRowContext(ctx, "SELECT "+ruleCols+" FROM log_rules WHERE id=?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return r, fail(ErrNotFound, "no such rule")
	}
	return r, err
}

// SaveLogRule creates (ID 0) or replaces a rule; the caller checked it.
func (s *Store) SaveLogRule(ctx context.Context, r logrules.Rule) (int64, error) {
	if r.ID == 0 {
		res, err := s.DB.ExecContext(ctx, `INSERT INTO log_rules (name, pattern, regex, topic, severity, site_id, tag, device_id, count, minutes, quiet, enabled, by_user, created_at)
			VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, r.Name, r.Pattern, r.Regex, r.Topic, r.Severity, r.SiteID, r.Tag, r.DeviceID, r.Count, r.Minutes, r.Quiet, r.Enabled, r.By, time.Now().UnixMilli())
		if err != nil {
			return 0, err
		}
		return res.LastInsertId()
	}
	res, err := s.DB.ExecContext(ctx, `UPDATE log_rules SET name=?, pattern=?, regex=?, topic=?, severity=?, site_id=?, tag=?, device_id=?, count=?, minutes=?, quiet=?, enabled=?
		WHERE id=?`, r.Name, r.Pattern, r.Regex, r.Topic, r.Severity, r.SiteID, r.Tag, r.DeviceID, r.Count, r.Minutes, r.Quiet, r.Enabled, r.ID)
	if err != nil {
		return 0, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return 0, fail(ErrNotFound, "no such rule")
	}
	return r.ID, nil
}

// DeleteLogRule removes a rule and what it fired on.
func (s *Store) DeleteLogRule(ctx context.Context, id int64) error {
	res, err := s.DB.ExecContext(ctx, "DELETE FROM log_rules WHERE id=?", id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fail(ErrNotFound, "no such rule")
	}
	return nil
}

// DeviceTags: the tags of every device.
func (s *Store) DeviceTags(ctx context.Context) (map[int64][]string, error) {
	rows, err := s.DB.QueryContext(ctx, "SELECT id, tags FROM devices")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64][]string{}
	for rows.Next() {
		var id int64
		var tags string
		if err := rows.Scan(&id, &tags); err != nil {
			return nil, err
		}
		out[id] = parseTags(tags)
	}
	return out, rows.Err()
}

// RuleFired keeps a firing (the newest 1000 are kept).
func (s *Store) RuleFired(ctx context.Context, ruleID, deviceID int64, at time.Time, lines int, sample string) error {
	if _, err := s.DB.ExecContext(ctx, "INSERT INTO log_rule_fires (rule_id, device_id, at, lines, sample) VALUES (?,?,?,?,?)",
		ruleID, deviceID, at.UnixMilli(), lines, sample); err != nil {
		return err
	}
	_, err := s.DB.ExecContext(ctx, "DELETE FROM log_rule_fires WHERE id <= (SELECT id FROM log_rule_fires ORDER BY id DESC LIMIT 1 OFFSET 1000)")
	return err
}

// RuleFire: a firing as the Logs page lists it.
type RuleFire struct {
	RuleID     int64  `json:"ruleId"`
	RuleName   string `json:"ruleName"`
	DeviceID   int64  `json:"deviceId"`
	DeviceName string `json:"deviceName"`
	At         string `json:"at"` // UTC
	Lines      int    `json:"lines"`
	Sample     string `json:"sample"`
}

// RuleFires: the newest firings on the devices u sees.
func (s *Store) RuleFires(ctx context.Context, u *auth.User, limit int) ([]RuleFire, error) {
	where, args := u.DeviceFilter("d")
	rows, err := s.DB.QueryContext(ctx, `SELECT f.rule_id, r.name, f.device_id, d.name, f.at, f.lines, f.sample FROM log_rule_fires f
		JOIN log_rules r ON r.id = f.rule_id JOIN devices d ON d.id = f.device_id WHERE `+where+` ORDER BY f.id DESC LIMIT ?`, append(args, limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RuleFire{}
	for rows.Next() {
		var f RuleFire
		var at int64
		if err := rows.Scan(&f.RuleID, &f.RuleName, &f.DeviceID, &f.DeviceName, &at, &f.Lines, &f.Sample); err != nil {
			return nil, err
		}
		f.At = fmtMs(at)
		out = append(out, f)
	}
	return out, rows.Err()
}

// LastFired: when each rule last fired on a device u sees.
func (s *Store) LastFired(ctx context.Context, u *auth.User) (map[int64]string, error) {
	where, args := u.DeviceFilter("d")
	rows, err := s.DB.QueryContext(ctx, "SELECT f.rule_id, MAX(f.at) FROM log_rule_fires f JOIN devices d ON d.id = f.device_id WHERE "+where+" GROUP BY f.rule_id", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]string{}
	for rows.Next() {
		var id, at int64
		if err := rows.Scan(&id, &at); err != nil {
			return nil, err
		}
		out[id] = fmtMs(at)
	}
	return out, rows.Err()
}

// RuleLines: the stored lines of the devices u sees since a time, oldest
// first, at most limit (the newest ones when there are more; truncated).
func (s *Store) RuleLines(ctx context.Context, u *auth.User, since time.Time, limit int) ([]logrules.Line, bool, error) {
	where, args := u.DeviceFilter("d")
	rows, err := s.DB.QueryContext(ctx, `SELECT l.ts, l.device_id, d.site_id, l.severity, COALESCE(l.topics, ''), l.message FROM logs l
		JOIN devices d ON d.id = l.device_id WHERE l.ts >= ? AND `+where+` ORDER BY l.id DESC LIMIT ?`,
		append(append([]any{since.UnixMilli()}, args...), limit+1)...)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	var out []logrules.Line
	for rows.Next() {
		var l logrules.Line
		if err := rows.Scan(&l.TS, &l.DeviceID, &l.SiteID, &l.Severity, &l.Topics, &l.Message); err != nil {
			return nil, false, err
		}
		out = append(out, l)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	truncated := len(out) > limit
	if truncated {
		out = out[:limit]
	}
	slices.Reverse(out)
	return out, truncated, nil
}

// DeviceLines: the stored lines of one device since a time, oldest first, at
// most limit (the newest ones when there are more; truncated). The caller has
// checked that the user sees the device. Per device, so a noisy router does
// not push the lines of the quiet ones out (audit D16).
func (s *Store) DeviceLines(ctx context.Context, deviceID int64, since time.Time, limit int) ([]logrules.DigestLine, bool, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT ts, severity, COALESCE(topics, ''), message FROM logs WHERE device_id=? ORDER BY id DESC`, deviceID)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	var out []logrules.DigestLine
	truncated := false
	for rows.Next() {
		var l logrules.DigestLine
		if err := rows.Scan(&l.TS, &l.Severity, &l.Topics, &l.Message); err != nil {
			return nil, false, err
		}
		if l.TS < since.Add(-time.Hour).UnixMilli() {
			break // stored in the order they came; the hour is for a clock set back
		}
		if l.TS < since.UnixMilli() {
			continue
		}
		if len(out) == limit {
			truncated = true
			break
		}
		out = append(out, l)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	slices.Reverse(out)
	return out, truncated, nil
}

// ChangedBy (queue 60): who changed the router's configuration between two
// moments, by its own log; logged: whether it sent any line in that time at
// all - nobody named is not the same as no log. Only lines that came from an
// address of the router: anybody can write its name into a message.
func (s *Store) ChangedBy(ctx context.Context, deviceID int64, from, to time.Time) (by []logrules.Changer, logged bool, err error) {
	const where = "device_id=? AND ts >= ? AND ts < ? AND COALESCE(by_name, 0) = 0"
	args := []any{deviceID, from.UnixMilli(), to.UnixMilli()}
	if err := s.DB.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM logs WHERE "+where+")", args...).Scan(&logged); err != nil || !logged {
		return nil, false, err
	}
	rows, err := s.DB.QueryContext(ctx, "SELECT message FROM logs WHERE "+where+" AND message LIKE ?", append(args, logrules.ChangeMark)...)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	var list []string
	for rows.Next() {
		var m string
		if err := rows.Scan(&m); err != nil {
			return nil, false, err
		}
		list = append(list, m)
	}
	return logrules.Changers(list), true, rows.Err()
}

// LinesOf turns stored rows of devices into the lines the rules see.
func LinesOf(rows []LogRow) []logrules.Line {
	var out []logrules.Line
	for _, r := range rows {
		if r.DeviceID == nil {
			continue
		}
		topics := ""
		if r.Topics != nil {
			topics = strings.TrimSpace(*r.Topics)
		}
		out = append(out, logrules.Line{TS: r.TS, DeviceID: *r.DeviceID, SiteID: r.SiteID, Severity: r.Severity, Topics: topics, Message: r.Message})
	}
	return out
}

// Sources an address was looked for in: the newest lines of each router alone,
// where the usual ones are, then the rest of the log for the others at once.
var (
	recentSourceLines = 100
	sourcesByIndex    = 50 // up to so many routers their lines are fetched one by one, above it the log is read through
)

// RecentSources: which of the addresses asked the device was logged in from
// between from and to (SPEC M17.5: "a source not seen on that device before"),
// as far as its newest lines before to tell. OlderSources looks at the rest.
func (s *Store) RecentSources(ctx context.Context, deviceID int64, from, to time.Time, asked map[string]bool) (map[string]bool, error) {
	out := map[string]bool{}
	if len(asked) == 0 {
		return out, nil
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT message FROM (SELECT id, message FROM logs WHERE device_id=? AND ts >= ? AND ts < ? ORDER BY id DESC LIMIT ?)
		WHERE message LIKE 'user % logged in from %' ORDER BY id DESC`, deviceID, from.UnixMilli(), to.UnixMilli(), recentSourceLines)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for len(out) < len(asked) && rows.Next() {
		var m string
		if err := rows.Scan(&m); err != nil {
			return nil, err
		}
		if a := logrules.LoginSource(m); asked[a] {
			out[a] = true
		}
	}
	return out, rows.Err()
}

// OlderSources: the same for many devices at once, in all their lines. An
// address never seen has to be looked for to the end; when it is new on every
// router (Mayak itself moved), router by router took 40 seconds for 1,000 of
// them, once through the log a few (load check 2026-12-24).
func (s *Store) OlderSources(ctx context.Context, from, to time.Time, asked map[int64][]string) (map[int64]map[string]bool, error) {
	out, left, ids := map[int64]map[string]bool{}, 0, make([]int64, 0, len(asked))
	for id, list := range asked {
		ids = append(ids, id)
		left += len(list)
	}
	if left == 0 {
		return out, nil
	}
	list, err := json.Marshal(ids)
	if err != nil {
		return nil, err
	}
	through := ""
	if len(ids) > sourcesByIndex {
		through = " NOT INDEXED"
	}
	rows, err := s.DB.QueryContext(ctx, "SELECT device_id, message FROM logs"+through+` WHERE device_id IN (SELECT value FROM json_each(?)) AND ts >= ? AND ts < ?
		AND message LIKE 'user % logged in from %' ORDER BY id DESC`, string(list), from.UnixMilli(), to.UnixMilli())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for left > 0 && rows.Next() {
		var id int64
		var m string
		if err := rows.Scan(&id, &m); err != nil {
			return nil, err
		}
		for _, a := range asked[id] {
			// the cheap look first: this runs over millions of lines
			if !out[id][a] && strings.Contains(m, a) && logrules.LoginSource(m) == a {
				if out[id] == nil {
					out[id] = map[string]bool{}
				}
				out[id][a] = true
				left--
			}
		}
	}
	return out, rows.Err()
}

// InterfaceNotes: each interface's comment, and whether it is a tunnel, as
// last polled (the log digest names a port by its comment).
func (s *Store) InterfaceNotes(ctx context.Context, deviceID int64) (comments map[string]string, tunnels map[string]bool, err error) {
	rows, err := s.DB.QueryContext(ctx, "SELECT name, COALESCE(comment, ''), COALESCE(type, '') FROM interfaces WHERE device_id=?", deviceID)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	comments, tunnels = map[string]string{}, map[string]bool{}
	for rows.Next() {
		var n, c, t string
		if err := rows.Scan(&n, &c, &t); err != nil {
			return nil, nil, err
		}
		comments[n] = c
		for _, k := range []string{"wg", "wireguard", "l2tp", "sstp", "ovpn", "pptp", "gre", "eoip", "ipip", "vxlan", "6to4", "pppoe"} {
			if strings.HasPrefix(t, k) {
				tunnels[n] = true
			}
		}
	}
	return comments, tunnels, rows.Err()
}
