package routeros

// Configuration tables read on demand (SPEC M17.1): any menu printed with
// `:put [:serialize to=json [<menu> print as-value]]`, decoded to records
// of strings. JSON keeps free text whole (a comment with ";" breaks the
// as-value form); its guesses are undone: a duration arrives as a date in
// 1970 and goes back to "1d2h3m4s", numbers keep their digits (a number it
// took for a fraction - "23.000000" for dst-port=23 on a CHR 7.24, 2026-12-16
// - loses the zeros it added), lists are joined with ",". Secrets never leave this file: a field that is or holds a
// key, a secret or a password is dropped (the public key of a WireGuard peer
// is kept: it names the peer).

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// RecordsFromJSON decodes `:put [:serialize to=json [... print as-value]]`
// of a list (or of one record).
func RecordsFromJSON(text string) ([]Record, error) {
	text = strings.TrimSpace(Text(text))
	if text == "" {
		return []Record{}, nil
	}
	d := json.NewDecoder(strings.NewReader(text))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		return nil, err
	}
	var list []any
	switch x := v.(type) {
	case []any:
		list = x
	case map[string]any:
		list = []any{x}
	default:
		return nil, fmt.Errorf("not a list of records: %T", v)
	}
	out := make([]Record, 0, len(list))
	for _, item := range list {
		m, ok := item.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("not a record: %T", item)
		}
		r := Record{}
		for k, val := range m {
			r[k] = jsonText(val)
		}
		out = append(out, r)
	}
	return out, nil
}

var epochDate = regexp.MustCompile(`^197\d-\d\d-\d\d \d\d:\d\d:\d\d$`)

func jsonText(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		if epochDate.MatchString(x) { // :serialize writes a duration as a date since 1970
			if t, err := time.Parse(time.DateTime, x); err == nil {
				return FormatDuration(t.Sub(time.Unix(0, 0).UTC()))
			}
		}
		return x
	case json.Number:
		s := x.String()
		if strings.ContainsRune(s, '.') && !strings.ContainsAny(s, "eE") {
			s = strings.TrimSuffix(strings.TrimRight(s, "0"), ".") // "%f": six decimals always
		}
		return s
	case bool:
		if x {
			return "true"
		}
		return "false"
	case []any:
		parts := make([]string, 0, len(x))
		for _, e := range x {
			parts = append(parts, jsonText(e))
		}
		return strings.Join(parts, ",")
	default:
		b, _ := json.Marshal(x)
		return string(b)
	}
}

// CountOf reads the answer to `:put [<menu> print count-only ...]`. RouterOS
// prints the count itself and :put prints it once more ("0\r\n0", seen on a
// CHR 7.24.4): every non-empty line must be the same number.
func CountOf(out string) (int, error) {
	n, seen := 0, false
	for _, l := range strings.Split(strings.ReplaceAll(out, "\r", ""), "\n") {
		if l = strings.TrimSpace(l); l == "" {
			continue
		}
		v, err := strconv.Atoi(l)
		if err != nil || seen && v != n {
			return 0, fmt.Errorf("unexpected count: %q", strings.TrimSpace(out))
		}
		n, seen = v, true
	}
	if !seen {
		return 0, fmt.Errorf("no count in the answer")
	}
	return n, nil
}

var secretField = regexp.MustCompile(`(?i)(secret|password|passphrase|private|preshared|psk|(^|-)key($|-))`)

// WithoutSecrets drops the fields that are or hold a secret; "public-key"
// stays.
func WithoutSecrets(recs []Record) []Record {
	for _, r := range recs {
		for k := range r {
			if k != "public-key" && secretField.MatchString(k) {
				delete(r, k)
			}
		}
	}
	return recs
}
