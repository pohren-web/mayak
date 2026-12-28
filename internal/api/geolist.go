package api

import (
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"mayak/internal/auth"
)

// The country list generator (queue 34, a part of SPEC M9.5): a RouterOS
// script that fills one address-list with the networks of the countries
// chosen, from the local GeoIP table. Only text for the admin to read and
// import by hand: nothing here is sent to a router (writes to routers need
// the owner's decision and ADR-0005).

// maxGeoPrefixes: more entries than a router should take in one list (the
// whole of the US is about 270 000).
const maxGeoPrefixes = 100000

var geoListName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$`)

func (s *Server) geoList(w http.ResponseWriter, r *http.Request, u *auth.User) {
	q, ok := query(w, r, "countries", "list", "family")
	if !ok {
		return
	}
	if s.GeoIP == nil || s.GeoIP.Status().Month == "" {
		writeError(w, http.StatusConflict, "no country table yet")
		return
	}
	known := s.GeoIP.Codes()
	var countries []string
	for _, c := range strings.Split(q["countries"], ",") {
		c = strings.ToUpper(strings.TrimSpace(c))
		if c == "" || slices.Contains(countries, c) {
			continue
		}
		if !slices.Contains(known, c) {
			writeError(w, http.StatusBadRequest, "unknown country "+fmt.Sprintf("%q", c))
			return
		}
		countries = append(countries, c)
	}
	if len(countries) == 0 {
		writeError(w, http.StatusBadRequest, "countries required")
		return
	}
	list := q["list"]
	if list == "" {
		list = "mayak-countries"
	}
	if !geoListName.MatchString(list) {
		writeError(w, http.StatusBadRequest, "list: letters, digits, dot, dash and underscore, at most 63")
		return
	}
	v4, v6 := true, false
	switch q["family"] {
	case "", "ipv4":
	case "ipv6":
		v4, v6 = false, true
	case "both":
		v6 = true
	default:
		writeError(w, http.StatusBadRequest, "family must be \"ipv4\", \"ipv6\" or \"both\"")
		return
	}
	st := s.GeoIP.Status()
	var b4, b6 strings.Builder
	n4, n6 := 0, 0
	for _, c := range countries {
		for _, p := range s.GeoIP.Prefixes(c, v4, v6) {
			if p.Addr().Is4() {
				fmt.Fprintf(&b4, "add list=%s address=%s comment=%s\n", list, p, c)
				n4++
			} else {
				fmt.Fprintf(&b6, "add list=%s address=%s comment=%s\n", list, p, c)
				n6++
			}
		}
		if n4+n6 > maxGeoPrefixes {
			writeError(w, http.StatusBadRequest, "more than 100 000 networks: too many for one address list; choose fewer countries or IPv4 only")
			return
		}
	}
	var out strings.Builder
	fmt.Fprintf(&out, "# Mayak: address-list %q for %s, %d IPv4 and %d IPv6 networks\n", list, strings.Join(countries, ", "), n4, n6)
	fmt.Fprintf(&out, "# Country table: %s %s (%s), %s\n", st.Source, st.Month, st.SourceURL, "CC BY 4.0")
	fmt.Fprintf(&out, "# Made %s. Not sent to any router: check it, then /import it yourself.\n", time.Now().UTC().Format("2006-01-02 15:04 UTC"))
	out.WriteString("# The list is replaced as a whole. It blocks nothing by itself: a firewall rule must use it.\n")
	if n4 > 0 {
		fmt.Fprintf(&out, "/ip firewall address-list\nremove [find list=%s]\n", list)
		out.WriteString(b4.String())
	}
	if n6 > 0 {
		fmt.Fprintf(&out, "/ipv6 firewall address-list\nremove [find list=%s]\n", list)
		out.WriteString(b6.String())
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+list+`.rsc"`)
	w.Header().Set("X-Networks", fmt.Sprint(n4+n6))
	w.WriteHeader(http.StatusOK)
	w.Write([]byte(out.String()))
}
