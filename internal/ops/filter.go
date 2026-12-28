// Package ops runs commands on many routers at once (SPEC M6.1–M6.4,
// ADR-0005): choosing the targets, running one device after another with a
// safety stop, keeping the output private to the person who started the run.
package ops

import (
	"fmt"
	"regexp"
	"strings"

	"mayak/internal/fleet"
	"mayak/internal/routeros"
)

// Filter language (SPEC M6.1). Words separated by spaces; quotes keep spaces
// ("site:Main office"). A word is key:value, -key:value (not), or plain text
// (name or host contains it). The same key given twice means either value;
// different keys must all match.
//
//	name: host: site: model: channel:   contains (case-insensitive), or /regex/
//	tag:                                 exact tag (case-insensitive), or /regex/
//	ros:7.24  ros:>=7.23  ros:<7.24.4    RouterOS version: prefix, or compared
//	fw:7.15  fw:<7.24                    RouterBOARD firmware, the same way
//	status:online|offline|…              the device status
//	status:behind|current|unchecked      against the latest version of the device's
//	                                     channel (MikroTik feed), else its last update check
//	status:fw-behind                     firmware older than the installed RouterOS brings
//	role:router|switch|ap                the device's role (SPEC M16.9): set by hand, else told from the model
type Filter struct {
	terms []term
}

type term struct {
	key    string
	not    bool
	value  string
	re     *regexp.Regexp
	cmp    string // ros:, fw: "<", "<=", ">", ">=", "="
	source string
}

var keys = map[string]bool{"name": true, "host": true, "site": true, "model": true, "channel": true, "tag": true, "ros": true, "status": true, "fw": true, "role": true}

var roles = map[string]bool{"router": true, "switch": true, "ap": true}

var updateStatuses = map[string]bool{"behind": true, "current": true, "unchecked": true, "fw-behind": true}

var (
	keyWord  = regexp.MustCompile(`^[a-z]+$`)
	rosValue = regexp.MustCompile(`^(<=|>=|<|>|=)?(\d+(?:\.\d+)*)$`)
)

// ParseFilter reads a filter; the error says which word is wrong.
func ParseFilter(s string) (*Filter, error) {
	words, err := split(s)
	if err != nil {
		return nil, err
	}
	f := &Filter{}
	for _, w := range words {
		t := term{source: w}
		body := w
		if strings.HasPrefix(body, "-") && strings.Contains(body, ":") {
			t.not, body = true, body[1:]
		}
		k, v, isKey := strings.Cut(body, ":")
		if !isKey || !keys[strings.ToLower(k)] {
			if isKey && keyWord.MatchString(k) {
				return nil, fmt.Errorf("%q: unknown key %q (name, host, site, model, ros, fw, channel, tag, status, role)", w, k)
			}
			f.terms = append(f.terms, term{key: "", value: strings.ToLower(w), source: w})
			continue
		}
		t.key = strings.ToLower(k)
		if v == "" {
			return nil, fmt.Errorf("%q: a value after %s:", w, t.key)
		}
		switch {
		case len(v) > 1 && strings.HasPrefix(v, "/") && strings.HasSuffix(v, "/"):
			re, err := regexp.Compile("(?i)" + v[1:len(v)-1])
			if err != nil {
				return nil, fmt.Errorf("%q: %v", w, err)
			}
			t.re = re
		case t.key == "ros" || t.key == "fw":
			m := rosValue.FindStringSubmatch(v)
			if m == nil {
				return nil, fmt.Errorf("%q: a version such as 7.24, >=7.23 or <7.24.4", w)
			}
			t.cmp, t.value = m[1], m[2]
		case t.key == "role":
			if !roles[strings.ToLower(v)] {
				return nil, fmt.Errorf("%q: a role is router, switch or ap", w)
			}
			t.value = strings.ToLower(v)
		default:
			t.value = strings.ToLower(v)
		}
		f.terms = append(f.terms, t)
	}
	return f, nil
}

func split(s string) ([]string, error) {
	var out []string
	var cur strings.Builder
	in, started := false, false
	for _, r := range s {
		switch {
		case r == '"':
			in, started = !in, true
		case !in && (r == ' ' || r == '\t' || r == '\n' || r == '\r'):
			if started {
				out = append(out, cur.String())
				cur.Reset()
				started = false
			}
		default:
			cur.WriteRune(r)
			started = true
		}
	}
	if in {
		return nil, fmt.Errorf("a quote is not closed")
	}
	if started {
		out = append(out, cur.String())
	}
	return out, nil
}

// Empty: no words (matches every device).
func (f *Filter) Empty() bool { return len(f.terms) == 0 }

// Facts about a device that are not on its row.
type Facts struct {
	Site   string // its site name
	Latest string // the latest version of its channel (MikroTik feed); "" = unknown
}

// Match: every key that appears is satisfied by one of its values; every
// negated word and every plain word holds.
func (f *Filter) Match(d *fleet.Device, x Facts) bool {
	groups := map[string]bool{} // key -> some positive term matched
	seen := map[string]bool{}
	for _, t := range f.terms {
		ok := t.match(d, x)
		switch {
		case t.key == "":
			if !ok {
				return false
			}
		case t.not:
			if ok {
				return false
			}
		default:
			seen[t.key] = true
			if ok {
				groups[t.key] = true
			}
		}
	}
	for k := range seen {
		if !groups[k] {
			return false
		}
	}
	return true
}

func str(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func (t term) text(s string) bool {
	if t.re != nil {
		return t.re.MatchString(s)
	}
	return strings.Contains(strings.ToLower(s), t.value)
}

// version: a prefix by whole parts, or a comparison.
func (t term) version(v string) bool {
	if t.re != nil {
		return t.re.MatchString(v)
	}
	if v == "" {
		return false
	}
	if t.cmp == "" {
		return v == t.value || strings.HasPrefix(v, t.value+".")
	}
	c := routeros.CompareVersions(v, t.value)
	return map[string]bool{"<": c < 0, "<=": c <= 0, ">": c > 0, ">=": c >= 0, "=": c == 0}[t.cmp]
}

func (t term) match(d *fleet.Device, x Facts) bool {
	switch t.key {
	case "":
		return strings.Contains(strings.ToLower(d.Name), t.value) || strings.Contains(strings.ToLower(d.Host), t.value)
	case "name":
		return t.text(d.Name)
	case "host":
		return t.text(d.Host)
	case "site":
		return t.text(x.Site)
	case "model":
		return t.text(str(d.Board))
	case "channel": // the channel the router installs from (SPEC M6.9)
		if t.re != nil {
			return t.re.MatchString(fleet.ChannelOf(d))
		}
		return strings.EqualFold(fleet.ChannelOf(d), t.value)
	case "tag":
		for _, g := range d.Tags {
			if (t.re != nil && t.re.MatchString(g)) || (t.re == nil && strings.EqualFold(g, t.value)) {
				return true
			}
		}
		return false
	case "ros":
		return t.version(str(d.RouterOS))
	case "fw":
		return t.version(str(d.FirmwareCurrent))
	case "role":
		if t.re != nil {
			return t.re.MatchString(d.Role)
		}
		return d.Role == t.value
	case "status":
		switch {
		case t.re != nil:
			return t.re.MatchString(d.Status)
		case t.value == "fw-behind":
			fc, fu := str(d.FirmwareCurrent), str(d.FirmwareUpgrade)
			return fc != "" && fu != "" && routeros.CompareVersions(fc, fu) < 0
		case updateStatuses[t.value]:
			return updateState(d, x.Latest) == t.value
		}
		return d.Status == t.value
	}
	return false
}

// updateState against the latest version of the device's channel, else its
// last update check: behind, current or unchecked.
func updateState(d *fleet.Device, feed string) string {
	latest, installed := feed, str(d.RouterOS)
	if latest == "" && d.UpdateCheckedAt != nil {
		latest = str(d.UpdateLatest)
	}
	switch {
	case latest == "" || installed == "":
		return "unchecked"
	case routeros.CompareVersions(installed, latest) < 0:
		return "behind"
	default:
		return "current"
	}
}
