package fleet

// Port labels against neighbours (SPEC M16.12): a port whose comment names a
// device while the neighbours seen on it (MNDP/CDP/LLDP, read with the poll)
// are others — a cable moved, or a label never changed. Read-only: built from
// what the polls stored; nothing is asked of a router.

import (
	"context"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"mayak/internal/auth"
)

// PortLabel is one port whose label names another device than its neighbours.
type PortLabel struct {
	DeviceID  int64    `json:"deviceId"`
	Device    string   `json:"device"`
	SiteID    *int64   `json:"siteId"`
	Port      string   `json:"port"`
	Comment   string   `json:"comment"`
	Named     []string `json:"named"`     // the devices its comment names
	Neighbors []string `json:"neighbors"` // what is seen on it
}

// minName: shorter names ("gw", "r1") would be found inside any comment.
const minName = 3

// PortLabels lists, for the devices u sees, the ports whose comment names a
// known device that is not among the neighbours seen on the port. Known: the
// names of the devices u sees and the identities their neighbours report.
// A port with no neighbour seen is left out (a link down says nothing).
func (s *Store) PortLabels(ctx context.Context, u *auth.User) ([]PortLabel, error) {
	where, args := "1", []any(nil)
	if u != nil {
		where, args = u.DeviceFilter("d")
	}
	type dev struct {
		name string
		site *int64
	}
	devs := map[int64]dev{}
	rows, err := s.DB.QueryContext(ctx, "SELECT d.id, d.name, d.site_id FROM devices d WHERE "+where, args...)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id int64
		var d dev
		if err := rows.Scan(&id, &d.name, &d.site); err != nil {
			rows.Close()
			return nil, err
		}
		devs[id] = d
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(devs) == 0 {
		return []PortLabel{}, nil
	}

	type port struct {
		device int64
		name   string
	}
	seen := map[port][]string{}
	rows, err = s.DB.QueryContext(ctx, `SELECT n.device_id, n.interface, n.identity FROM device_neighbors n JOIN devices d ON d.id = n.device_id
		WHERE COALESCE(n.interface, '') <> '' AND COALESCE(n.identity, '') <> '' AND `+where, args...)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var p port
		var identity string
		if err := rows.Scan(&p.device, &p.name, &identity); err != nil {
			rows.Close()
			return nil, err
		}
		seen[p] = append(seen[p], identity)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	known := []string{}
	for _, d := range devs {
		known = append(known, d.name)
	}
	for _, list := range seen {
		known = append(known, list...)
	}

	names := knownNames(known)
	out := []PortLabel{}
	rows, err = s.DB.QueryContext(ctx, `SELECT i.device_id, i.name, i.comment FROM interfaces i JOIN devices d ON d.id = i.device_id
		WHERE COALESCE(i.comment, '') <> '' AND `+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var p port
		var comment string
		if err := rows.Scan(&p.device, &p.name, &comment); err != nil {
			return nil, err
		}
		neighbors := seen[p]
		if len(neighbors) == 0 {
			continue
		}
		d := devs[p.device]
		if named := mismatch(comment, d.name, neighbors, names); len(named) > 0 {
			out = append(out, PortLabel{DeviceID: p.device, Device: d.name, SiteID: d.site, Port: p.name, Comment: comment,
				Named: named, Neighbors: dedupe(neighbors)})
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool {
		if a, b := strings.ToLower(out[i].Device), strings.ToLower(out[j].Device); a != b {
			return a < b
		}
		return out[i].Port < out[j].Port
	})
	return out, nil
}

// Mismatch: the known names comment names (as whole words, any case) other
// than self, when none of them is among the neighbours; nil when the comment
// names no known device or names one that is seen on the port.
func Mismatch(comment, self string, neighbors, known []string) []string {
	return mismatch(comment, self, neighbors, knownNames(known))
}

type knownName struct{ name, key string } // key: in lower case

// knownNames: each name once, the short ones left out - once for all ports
// (PERF-3: with 2,000 devices it was done anew for each of them).
func knownNames(list []string) []knownName {
	out, had := []knownName{}, map[string]bool{}
	for _, k := range list {
		name := strings.TrimSpace(k)
		if key := strings.ToLower(name); utf8.RuneCountInString(key) >= minName && !had[key] {
			had[key] = true
			out = append(out, knownName{name, key})
		}
	}
	return out
}

func mismatch(comment, self string, neighbors []string, known []knownName) []string {
	var named []string
	had := map[string]bool{}
	comment, self = strings.ToLower(comment), strings.TrimSpace(self)
	for _, k := range known {
		if mentions(comment, k.key) && !strings.EqualFold(k.key, self) {
			had[k.key] = true
			named = append(named, k.name)
		}
	}
	if len(named) == 0 {
		return nil
	}
	for _, n := range neighbors {
		if had[strings.ToLower(strings.TrimSpace(n))] {
			return nil // the label names what is there (perhaps among others)
		}
		// a neighbour named inside the comment though shorter than minName or
		// not known otherwise still counts as named
		if key := strings.ToLower(strings.TrimSpace(n)); key != "" && mentions(comment, key) {
			return nil
		}
	}
	sort.Strings(named)
	return named
}

// mentions: name occurs in t (both lower case) as a whole word — not inside a
// longer name ("sw-1" is not in "sw-12").
func mentions(t, name string) bool {
	for from := 0; ; {
		i := strings.Index(t[from:], name)
		if i < 0 {
			return false
		}
		i += from
		end := i + len(name)
		if (i == 0 || !wordRune(lastRune(t[:i]))) && (end == len(t) || !wordRune(firstRune(t[end:]))) {
			return true
		}
		from = i + 1
	}
}

func wordRune(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-' || r == '_'
}

func lastRune(s string) rune {
	r := []rune(s)
	return r[len(r)-1]
}

func firstRune(s string) rune {
	for _, r := range s {
		return r
	}
	return 0
}

func dedupe(list []string) []string {
	out := []string{}
	had := map[string]bool{}
	for _, x := range list {
		if !had[x] {
			had[x] = true
			out = append(out, x)
		}
	}
	return out
}
