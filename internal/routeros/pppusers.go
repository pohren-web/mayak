package routeros

import (
	"cmp"
	"slices"
	"strings"
	"time"
)

// Who dials in over PPP (queue 183). The fields are named in the question, so
// a password is never sent, whatever the account may read; the forms were
// taken from a CHR (test/chr/vpn-users.test.js).
var (
	PPPSecretFields = []string{"name", "service", "disabled", "last-logged-out"}
	PPPActiveFields = []string{"name", "service"}
)

// PPPUser: an entry of /ppp secret, or somebody connected without one (RADIUS).
type PPPUser struct {
	Name, Service string
	Disabled      bool
	LastOut       time.Time // in the router's local time; zero: never, or not said
	Via           string    // connected now, over this: pptp, l2tp, ...; "" = not
}

// PPPUsers joins /ppp secret with /ppp active.
func PPPUsers(secrets, active []Record) []PPPUser {
	by, out := map[string]int{}, []PPPUser{}
	for _, s := range secrets {
		if s["name"] == "" {
			continue
		}
		by[s["name"]] = len(out)
		out = append(out, PPPUser{Name: clip(s["name"]), Service: cmp.Or(clip(s["service"]), "any"), Disabled: s["disabled"] == "true" || s["disabled"] == "yes", LastOut: pppTime(s["last-logged-out"])})
	}
	for _, a := range active {
		if a["name"] == "" {
			continue
		}
		i, ok := by[a["name"]]
		if !ok {
			i = len(out)
			by[a["name"]] = i
			out = append(out, PPPUser{Name: clip(a["name"]), Service: "any"})
		}
		out[i].Via = cmp.Or(clip(a["service"]), "ppp")
	}
	slices.SortFunc(out, func(a, b PPPUser) int { return cmp.Compare(a.Name, b.Name) })
	return out
}

// pppTime: "2026-12-24 18:03:11", or "dec/24/2026 18:03:11" before 7.10; the
// year 1970 stands for never.
func pppTime(s string) time.Time {
	if len(s) > 3 && s[3] == '/' {
		s = strings.ToUpper(s[:1]) + s[1:]
	}
	for _, layout := range []string{"2006-01-02 15:04:05", "Jan/02/2006 15:04:05"} {
		if t, err := time.Parse(layout, s); err == nil && t.Year() > 1970 {
			return t
		}
	}
	return time.Time{}
}
