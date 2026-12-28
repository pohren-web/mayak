package fleet

// Uplinks (SPEC M17.2): the interfaces that lead to a provider. Which ones:
// those picked by hand on the device page, or else those whose comment has
// one of the words of the setting uplinks.words (by default WAN and ISP) as
// a word of its own ("WAN1", "ISP-Kyivstar", "to wan" - not "display"), or,
// on a router where no comment has one, the members of an interface list
// whose name has one (the defconf list "WAN"). Their
// traffic is summed per clock hour from the interface byte counters, so the
// history starts the day this is installed and is never rebuilt afterwards.

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"mayak/internal/auth"
)

// UplinkDays: how long the hourly uplink traffic is kept. Small (a row per
// uplink per hour, about 9 000 a year) and not rebuilt once lost: a year and
// a month, for a comparison with the same month last year.
const UplinkDays = 400

// DefaultUplinkWords: the words of a provider link's comment by default.
const DefaultUplinkWords = "WAN, ISP"

var wordRE = regexp.MustCompile(`^[A-Za-z0-9_-]{1,32}$`)

// NormalizeUplinkWords checks the setting: words of letters, digits, "_" or
// "-", separated by commas; returned as "A, B".
func NormalizeUplinkWords(v string) (string, bool) {
	var out []string
	for _, w := range strings.Split(v, ",") {
		w = strings.TrimSpace(w)
		if w == "" {
			continue
		}
		if !wordRE.MatchString(w) || len(out) >= 20 {
			return "", false
		}
		out = append(out, w)
	}
	if len(out) == 0 {
		return "", false
	}
	return strings.Join(out, ", "), true
}

// UplinkMatcher: does a comment name a provider, by the words of the setting.
// A word counts when no letter stands right before or after it (digits and
// signs may: "WAN1", "ISP-2").
func UplinkMatcher(words string) func(comment string) bool {
	norm, ok := NormalizeUplinkWords(words)
	if !ok {
		norm = DefaultUplinkWords
	}
	var alts []string
	for _, w := range strings.Split(norm, ", ") {
		alts = append(alts, regexp.QuoteMeta(w))
	}
	re := regexp.MustCompile(`(?i)(^|[^\pL])(` + strings.Join(alts, "|") + `)([^\pL]|$)`)
	return func(comment string) bool { return comment != "" && re.MatchString(comment) }
}

// MarkUplinks sets Uplink on the interfaces that are uplinks: those picked
// (picked != nil), or else those whose comment matches, or else - no comment
// matches - those in an interface list whose name matches.
func MarkUplinks(ifaces []IfaceSnap, picked []string, match func(string) bool) {
	found := false
	for i := range ifaces {
		if picked != nil {
			ifaces[i].Uplink = slices.Contains(picked, ifaces[i].Name)
		} else {
			ifaces[i].Uplink = match != nil && match(ifaces[i].Comment)
		}
		found = found || ifaces[i].Uplink
	}
	if picked != nil || found || match == nil {
		return
	}
	for i := range ifaces {
		ifaces[i].Uplink = slices.ContainsFunc(ifaces[i].Lists, match)
	}
}

var (
	providerCut  = regexp.MustCompile(`^(?i:to|uplink|link|port|provider|dhcp|pppoe|l2tp|static|dist|gateway|gw|vlan|lte|backup|main|primary|secondary|reserve)([^\pL]|$)|=|^[0-9.:/]+$`)
	providerMark = regexp.MustCompile(`(?i)^(wan|isp|inet|internet)[0-9]*([^\pL0-9]+|$)`)
	portWord     = regexp.MustCompile(`(?i)^(ether|sfp|sfpplus|combo|qsfp|vlan|lte|wlan|pppoe|out|in)?[0-9]*$`)
)

// ProviderName: the name of a provider as the comment of its port gives it
// ("WAN1: ISP_ACME static 192.0.2.5/30" is "Acme"), or else the name of the
// port ("ether1-isp-acme" is "acme"); "" when neither tells.
func ProviderName(comment, port string) string {
	var words []string
	for _, w := range strings.FieldsFunc(comment, func(r rune) bool { return r == ' ' || r == ',' || r == ';' || r == '|' || r == '(' || r == ')' }) {
		w = strings.Trim(w, ":-–—_.")
		if w == "" {
			continue
		}
		if providerCut.MatchString(w) {
			if len(words) > 0 {
				break
			}
			continue
		}
		for m := providerMark.FindString(w); m != ""; m = providerMark.FindString(w) {
			w = w[len(m):]
		}
		if w == "" {
			continue
		}
		if r := []rune(w); len(r) > 3 && strings.ToUpper(w) == w && strings.ToLower(w) != w {
			w = string(r[:1]) + strings.ToLower(string(r[1:]))
		}
		if words = append(words, w); len(words) == 3 {
			break
		}
	}
	if len(words) == 0 {
		for _, w := range strings.FieldsFunc(port, func(r rune) bool { return r == '-' || r == '_' || r == ' ' || r == '.' }) {
			if !portWord.MatchString(w) && providerMark.FindString(w) != w {
				words = append(words, w)
			}
		}
	}
	return strings.Join(words, " ")
}

func parseUplinks(v sql.NullString) []string {
	if !v.Valid {
		return nil
	}
	var out []string
	if json.Unmarshal([]byte(v.String), &out) != nil {
		return nil
	}
	if out == nil {
		out = []string{}
	}
	return out
}

// hourOf: the start of the clock hour of t, epoch ms.
func hourOf(t time.Time) int64 { return t.UTC().Truncate(time.Hour).UnixMilli() }

// recordUplinkTraffic adds the bytes since the previous poll of each uplink
// to the hour of this poll, with the seconds they cover and the highest rate.
func recordUplinkTraffic(ctx context.Context, tx querier, deviceID int64, ifaces []IfaceSnap, at time.Time) error {
	ts := hourOf(at)
	for _, i := range ifaces {
		if !i.Uplink || i.RxBytes == nil || i.TxBytes == nil || i.Secs <= 0 {
			continue
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO uplink_traffic (device_id, iface, ts, rx_bytes, tx_bytes, secs, rx_peak, tx_peak)
			VALUES (?,?,?,?,?,?,?,?) ON CONFLICT(device_id, iface, ts) DO UPDATE SET
			rx_bytes = rx_bytes + excluded.rx_bytes, tx_bytes = tx_bytes + excluded.tx_bytes, secs = secs + excluded.secs,
			rx_peak = MAX(COALESCE(rx_peak, 0), COALESCE(excluded.rx_peak, 0)), tx_peak = MAX(COALESCE(tx_peak, 0), COALESCE(excluded.tx_peak, 0))`,
			deviceID, i.Name, ts, int64(*i.RxBytes), int64(*i.TxBytes), i.Secs, i.RxBps, i.TxBps); err != nil {
			return err
		}
	}
	return nil
}

// PruneUplinkTraffic drops hours older than UplinkDays, in small writes.
func (s *Store) PruneUplinkTraffic(ctx context.Context) error {
	cutoff := now().Add(-UplinkDays * 24 * time.Hour).UnixMilli()
	var rest breather
	for {
		res, err := s.DB.ExecContext(ctx, `DELETE FROM uplink_traffic WHERE (device_id, iface, ts) IN
			(SELECT device_id, iface, ts FROM uplink_traffic WHERE ts < ? LIMIT 5000)`, cutoff)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n < 5000 {
			return nil
		}
		if err := rest.pause(ctx); err != nil {
			return err
		}
	}
}

// TrafficSum: an uplink's traffic over a span.
type TrafficSum struct {
	RxBytes  int64    `json:"rxBytes"`
	TxBytes  int64    `json:"txBytes"`
	RxAvgBps *float64 `json:"rxAvgBps"` // over the seconds polled; nil = none
	TxAvgBps *float64 `json:"txAvgBps"`
	RxPeak   *float64 `json:"rxPeakBps"` // the highest rate between two polls
	TxPeak   *float64 `json:"txPeakBps"`
	Covered  float64  `json:"coveredSeconds"` // how much of the span the counters cover
}

// TrafficHour: one hour of an uplink - its bytes, and the rates the charts
// draw (SPEC M17.2): the average over the seconds polled in that hour and
// the highest rate between two polls.
type TrafficHour struct {
	Ts       string   `json:"ts"` // hour start, "YYYY-MM-DD HH:MM:SS" UTC
	RxBytes  int64    `json:"rxBytes"`
	TxBytes  int64    `json:"txBytes"`
	RxAvgBps *float64 `json:"rxAvgBps"` // nil: no second of the hour polled
	TxAvgBps *float64 `json:"txAvgBps"`
	RxPeak   *float64 `json:"rxPeakBps"`
	TxPeak   *float64 `json:"txPeakBps"`
	Covered  float64  `json:"coveredSeconds"`
}

// Uplink: one uplink as the device page shows it.
type Uplink struct {
	Name      string        `json:"name"`
	Comment   *string       `json:"comment"`
	Running   bool          `json:"running"`
	Disabled  bool          `json:"disabled"`
	Addresses []string      `json:"addresses"`
	RxBps     *float64      `json:"rxBps"`
	TxBps     *float64      `json:"txBps"`
	Day       TrafficSum    `json:"day"`  // the last 24 hours
	Week      TrafficSum    `json:"week"` // the last 7 days
	Hours     []TrafficHour `json:"hours"`
	Present   bool          `json:"present"` // still an interface of the router (a picked one may be gone)
	Probe     *LinkProbe    `json:"probe"`   // the last ping out of it (SPEC M16.3); nil = never probed
	// how well it carried over the last 24 hours and 7 days; nil = not probed then
	QualityDay  *LinkQuality `json:"qualityDay"`
	QualityWeek *LinkQuality `json:"qualityWeek"`
	Alerts      []Alert      `json:"alerts"` // it works badly: over a limit now (LinkMetrics)
}

// UplinksView: GET /api/devices/{id}/uplinks.
type UplinksView struct {
	Picked  []string `json:"picked"` // nil: by comment
	Words   string   `json:"words"`
	Uplinks []Uplink `json:"uplinks"`
}

// Uplinks returns the device's uplinks with their traffic (the user must see
// the device).
func (s *Store) Uplinks(ctx context.Context, u *auth.User, id int64, words string) (*UplinksView, error) {
	if _, err := s.GetDevice(ctx, u, id); err != nil {
		return nil, err
	}
	var raw sql.NullString
	if err := s.DB.QueryRowContext(ctx, "SELECT uplinks FROM devices WHERE id=?", id).Scan(&raw); err != nil {
		return nil, err
	}
	view := &UplinksView{Picked: parseUplinks(raw), Words: words, Uplinks: []Uplink{}}
	rows, err := s.DB.QueryContext(ctx, `SELECT name, comment, running, disabled, COALESCE(addresses, '[]'), rx_bps, tx_bps
		FROM interfaces WHERE device_id=? AND uplink=1 ORDER BY name`, id)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		up := Uplink{Present: true}
		var addrs string
		if err := rows.Scan(&up.Name, &up.Comment, &up.Running, &up.Disabled, &addrs, &up.RxBps, &up.TxBps); err != nil {
			rows.Close()
			return nil, err
		}
		if json.Unmarshal([]byte(addrs), &up.Addresses) != nil || up.Addresses == nil {
			up.Addresses = []string{}
		}
		view.Uplinks = append(view.Uplinks, up)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, name := range view.Picked { // picked, but not (or no longer) among the interfaces
		if !slices.ContainsFunc(view.Uplinks, func(x Uplink) bool { return x.Name == name }) {
			view.Uplinks = append(view.Uplinks, Uplink{Name: name, Addresses: []string{}})
		}
	}
	probes, err := s.linkProbes(ctx, id)
	if err != nil {
		return nil, err
	}
	alerts, err := s.queryAlerts(ctx, "a.device_id=?", []any{id})
	if err != nil {
		return nil, err
	}
	end := now()
	for i := range view.Uplinks {
		up := &view.Uplinks[i]
		up.Probe, up.Alerts = probes[up.Name], []Alert{}
		for _, a := range alerts {
			if _, iface, ok := LinkMetric(a.Metric); ok && iface == up.Name {
				up.Alerts = append(up.Alerts, a)
			}
		}
		if up.Hours, err = s.trafficHours(ctx, id, up.Name, end.Add(-7*24*time.Hour)); err != nil {
			return nil, err
		}
		if up.Day, err = s.trafficSum(ctx, id, up.Name, end.Add(-24*time.Hour)); err != nil {
			return nil, err
		}
		if up.Week, err = s.trafficSum(ctx, id, up.Name, end.Add(-7*24*time.Hour)); err != nil {
			return nil, err
		}
		if up.QualityDay, err = s.linkQuality(ctx, id, up.Name, end.Add(-24*time.Hour)); err != nil {
			return nil, err
		}
		if up.QualityWeek, err = s.linkQuality(ctx, id, up.Name, end.Add(-7*24*time.Hour)); err != nil {
			return nil, err
		}
	}
	return view, nil
}

// The spans count whole hours: the current one and the 23 (or 167) before.
func spanStart(since time.Time) int64 { return hourOf(since.Add(time.Hour)) }

func (s *Store) trafficSum(ctx context.Context, id int64, iface string, since time.Time) (TrafficSum, error) {
	var t TrafficSum
	var secs float64
	err := s.DB.QueryRowContext(ctx, `SELECT COALESCE(SUM(rx_bytes), 0), COALESCE(SUM(tx_bytes), 0), COALESCE(SUM(secs), 0),
		MAX(rx_peak), MAX(tx_peak) FROM uplink_traffic WHERE device_id=? AND iface=? AND ts >= ?`,
		id, iface, spanStart(since)).Scan(&t.RxBytes, &t.TxBytes, &secs, &t.RxPeak, &t.TxPeak)
	if err != nil {
		return t, err
	}
	t.Covered = secs
	if secs > 0 {
		rx, tx := float64(t.RxBytes)*8/secs, float64(t.TxBytes)*8/secs
		t.RxAvgBps, t.TxAvgBps = &rx, &tx
	}
	return t, nil
}

func (s *Store) trafficHours(ctx context.Context, id int64, iface string, since time.Time) ([]TrafficHour, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT ts, rx_bytes, tx_bytes, secs, rx_peak, tx_peak FROM uplink_traffic WHERE device_id=? AND iface=? AND ts >= ? ORDER BY ts`,
		id, iface, spanStart(since))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TrafficHour{}
	for rows.Next() {
		var ts int64
		var h TrafficHour
		if err := rows.Scan(&ts, &h.RxBytes, &h.TxBytes, &h.Covered, &h.RxPeak, &h.TxPeak); err != nil {
			return nil, err
		}
		if h.Covered > 0 {
			rx, tx := float64(h.RxBytes)*8/h.Covered, float64(h.TxBytes)*8/h.Covered
			h.RxAvgBps, h.TxAvgBps = &rx, &tx
		}
		h.Ts = time.UnixMilli(ts).UTC().Format(time.DateTime)
		out = append(out, h)
	}
	return out, rows.Err()
}

// SetUplinks picks a device's uplinks by hand (nil: by comment again). The
// names are the router's interface names; at most 16.
func (s *Store) SetUplinks(ctx context.Context, u *auth.User, id int64, names []string) error {
	if _, err := s.GetDevice(ctx, u, id); err != nil {
		return err
	}
	var v any
	if names != nil {
		clean := []string{}
		for _, n := range names {
			n = strings.TrimSpace(n)
			if n == "" || len(n) > 64 || strings.ContainsAny(n, "\x00\r\n") {
				return fail(ErrInvalid, "interfaces: names of the router's interfaces, 1-64 characters")
			}
			if !slices.Contains(clean, n) {
				clean = append(clean, n)
			}
		}
		if len(clean) > 16 {
			return fail(ErrInvalid, "interfaces: at most 16")
		}
		b, _ := json.Marshal(clean)
		v = string(b)
	}
	_, err := s.DB.ExecContext(ctx, "UPDATE devices SET uplinks=?, updated_at="+nowMs+" WHERE id=?", v, id)
	return err
}

// UplinksOf: the uplinks of the devices given (name, type,
// addresses), as the last poll found them. A
// device where somebody picked "none" by hand has an empty entry; one where
// nothing is known has no entry.
func (s *Store) UplinksOf(ctx context.Context, ids []int64) (map[int64][]IfaceSnap, error) {
	out := map[int64][]IfaceSnap{}
	if len(ids) == 0 {
		return out, nil
	}
	in, args := idList(ids)
	rows, err := s.DB.QueryContext(ctx, `SELECT d.id, COALESCE(d.uplinks = '[]', 0), i.name, COALESCE(i.type, ''), COALESCE(i.addresses, '[]'), COALESCE(i.running, 0) FROM devices d
		LEFT JOIN interfaces i ON i.device_id = d.id AND i.uplink = 1 WHERE d.id IN (`+in+`) ORDER BY d.id, i.name`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var none bool
		var name sql.NullString
		var kind, addrs string
		var running bool
		if err := rows.Scan(&id, &none, &name, &kind, &addrs, &running); err != nil {
			return nil, err
		}
		if none {
			out[id] = []IfaceSnap{}
		} else if name.Valid {
			i := IfaceSnap{Name: name.String, Type: kind, Running: running}
			_ = json.Unmarshal([]byte(addrs), &i.Addresses)
			out[id] = append(out[id], i)
		}
	}
	return out, rows.Err()
}

// OtherInterfaces: the interfaces that are no uplinks, of the devices given
// whose uplinks nobody picked by hand (queue 171).
func (s *Store) OtherInterfaces(ctx context.Context, ids []int64) (map[int64][]IfaceSnap, error) {
	out := map[int64][]IfaceSnap{}
	if len(ids) == 0 {
		return out, nil
	}
	in, args := idList(ids)
	err := s.eachRow(ctx, func(scan func(...any) error) error {
		var id int64
		var i IfaceSnap
		var addrs string
		if err := scan(&id, &i.Name, &i.Type, &i.Comment, &addrs, &i.Running, &i.Disabled); err != nil {
			return err
		}
		_ = json.Unmarshal([]byte(addrs), &i.Addresses)
		out[id] = append(out[id], i)
		return nil
	}, `SELECT i.device_id, i.name, COALESCE(i.type, ''), COALESCE(i.comment, ''), COALESCE(i.addresses, '[]'), COALESCE(i.running, 0), COALESCE(i.disabled, 0)
		FROM interfaces i JOIN devices d ON d.id = i.device_id WHERE d.uplinks IS NULL AND COALESCE(i.uplink, 0) = 0 AND d.id IN (`+in+`) ORDER BY i.device_id, i.name`, args...)
	return out, err
}

// HostCounts: how many things the map has at each device now (queue 199).
func (s *Store) HostCounts(ctx context.Context) (map[int64]int, error) {
	out := map[int64]int{}
	err := s.eachRow(ctx, func(scan func(...any) error) error {
		var id int64
		var n int
		if err := scan(&id, &n); err != nil {
			return err
		}
		out[id] = n
		return nil
	}, "SELECT device_id, COUNT(*) FROM map_hosts WHERE online = 1 GROUP BY device_id")
	return out, err
}

// Networks: every address with its network on any interface of any device, as
// the last polls found them: what a new network must not touch (queue 191).
func (s *Store) Networks(ctx context.Context) ([]netip.Prefix, error) {
	var out []netip.Prefix
	err := s.eachRow(ctx, func(scan func(...any) error) error {
		var text string
		if err := scan(&text); err != nil {
			return err
		}
		var list []string
		_ = json.Unmarshal([]byte(text), &list)
		for _, a := range list {
			if p, err := netip.ParsePrefix(a); err == nil {
				out = append(out, p)
			}
		}
		return nil
	}, "SELECT addresses FROM interfaces WHERE COALESCE(addresses, '[]') <> '[]'")
	return out, err
}

// InterfaceAddresses6: the IPv6 addresses (with their prefix) on any
// interface of the devices given, as the last poll found them.
func (s *Store) InterfaceAddresses6(ctx context.Context, ids []int64) (map[int64][]string, error) {
	out := map[int64][]string{}
	if len(ids) == 0 {
		return out, nil
	}
	in, args := idList(ids)
	err := s.eachRow(ctx, func(scan func(...any) error) error {
		var id int64
		var raw string
		if err := scan(&id, &raw); err != nil {
			return err
		}
		var list []string
		_ = json.Unmarshal([]byte(raw), &list)
		for _, a := range list {
			if strings.Contains(a, ":") {
				out[id] = append(out[id], a)
			}
		}
		return nil
	}, "SELECT device_id, addresses FROM interfaces WHERE addresses LIKE '%:%' AND device_id IN ("+in+")", args...)
	return out, err
}

// UplinkRunning: whether the interface ran at the last poll; known is false
// when the device or the interface is gone, or it is no longer an uplink.
func (s *Store) UplinkRunning(ctx context.Context, deviceID int64, iface string) (running, known bool) {
	var r, d bool
	err := s.DB.QueryRowContext(ctx, "SELECT running, disabled FROM interfaces WHERE device_id=? AND name=? AND uplink=1", deviceID, iface).Scan(&r, &d)
	if err != nil {
		return false, false
	}
	return r && !d, true
}

// UplinkSpeed: the speed last stored for the device's uplink iface and
// whether it runs; known false when it is no uplink (any more).
func (s *Store) UplinkSpeed(ctx context.Context, deviceID int64, iface string) (speed string, running, known bool) {
	var sp sql.NullString
	var r, d bool
	err := s.DB.QueryRowContext(ctx, "SELECT speed, running, disabled FROM interfaces WHERE device_id=? AND name=? AND uplink=1", deviceID, iface).Scan(&sp, &r, &d)
	if err != nil {
		return "", false, false
	}
	return sp.String, r && !d, true
}

// LinkProbeState: the state of the last probe of the device's uplink iface
// (answers | silent | unknown); known false with none kept.
func (s *Store) LinkProbeState(ctx context.Context, deviceID int64, iface string) (state string, known bool) {
	if err := s.DB.QueryRowContext(ctx, "SELECT state FROM uplink_probes WHERE device_id=? AND iface=?", deviceID, iface).Scan(&state); err != nil {
		return "", false
	}
	return state, true
}
