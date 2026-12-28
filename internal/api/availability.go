package api

// Availability by month (queue 55): GET /api/availability?month=YYYY-MM, and
// the same as CSV - one line per router and uplink, or one per outage - for
// the user's own sites.

import (
	"encoding/csv"
	"net/http"
	"strconv"
	"time"

	"mayak/internal/auth"
	"mayak/internal/fleet"
)

// monthOf: ?month=YYYY-MM, this month when it is not given.
func monthOf(w http.ResponseWriter, v string) (time.Time, bool) {
	if v == "" {
		return time.Now(), true
	}
	month, err := time.ParseInLocation("2006-01", v, time.Local)
	if err != nil {
		writeError(w, http.StatusBadRequest, "month must be YYYY-MM")
	}
	return month, err == nil
}

// monthReport (queue 76): the month on one page, to print.
func (s *Server) monthReport(w http.ResponseWriter, r *http.Request, u *auth.User) {
	q, ok := query(w, r, "month")
	if !ok {
		return
	}
	month, ok := monthOf(w, q["month"])
	if !ok {
		return
	}
	rep, err := s.Store.MonthReport(r.Context(), u, month)
	if err != nil {
		s.internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) availabilityReport(w http.ResponseWriter, r *http.Request, u *auth.User, extra ...string) (*fleet.AvailabilityReport, map[string]string, bool) {
	q, ok := query(w, r, append([]string{"month"}, extra...)...)
	if !ok {
		return nil, nil, false
	}
	month, ok := monthOf(w, q["month"])
	if !ok {
		return nil, nil, false
	}
	rep, err := s.Store.Availability(r.Context(), u, month)
	if err != nil {
		s.fail(w, err)
		return nil, nil, false
	}
	return rep, q, true
}

func (s *Server) availability(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if rep, _, ok := s.availabilityReport(w, r, u); ok {
		writeJSON(w, http.StatusOK, rep)
	}
}

func (s *Server) availabilityCSV(w http.ResponseWriter, r *http.Request, u *auth.User) {
	rep, q, ok := s.availabilityReport(w, r, u, "what")
	if !ok {
		return
	}
	what := q["what"]
	if what == "" {
		what = "summary"
	}
	if what != "summary" && what != "outages" {
		writeError(w, http.StatusBadRequest, "what must be summary or outages")
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="mayak-availability-`+what+`-`+rep.Month+`.csv"`)
	cw := csv.NewWriter(w)
	defer cw.Flush()
	if what == "outages" {
		cw.Write([]string{"site", "router", "uplink", "kind", "from_utc", "to_utc", "down_seconds", "ongoing"})
		for _, o := range rep.Outages {
			cw.Write([]string{csvCell(str(o.Site)), csvCell(o.Device), csvCell(o.Iface), o.Kind, o.From, o.To, strconv.FormatInt(o.Seconds, 10), map[bool]string{true: "yes", false: "no"}[o.Ongoing]})
		}
		return
	}
	cw.Write([]string{"month", "site", "router", "uplink", "comment", "percent", "up_seconds", "down_seconds", "outages", "longest_seconds"})
	for _, list := range [][]fleet.Availability{rep.Routers, rep.Uplinks} {
		for _, a := range list {
			percent := ""
			if a.Percent != nil {
				percent = strconv.FormatFloat(*a.Percent, 'f', -1, 64)
			}
			cw.Write([]string{rep.Month, csvCell(str(a.Site)), csvCell(a.Device), csvCell(a.Iface), csvCell(str(a.Comment)), percent,
				strconv.FormatInt(a.Up, 10), strconv.FormatInt(a.Down, 10), strconv.Itoa(a.Outages), strconv.FormatInt(a.Longest, 10)})
		}
	}
}
