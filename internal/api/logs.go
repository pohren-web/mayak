package api

// Logs page (SPEC M8.4): scoped list with filters, "load older" by id,
// CSV/TXT export, and the receiver status for the setup guide (M8.5).

import (
	"encoding/csv"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"mayak/internal/auth"
	"mayak/internal/fleet"
)

var severityNames = []string{"emergency", "alert", "critical", "error", "warning", "notice", "info", "debug"}

func logQuery(w http.ResponseWriter, r *http.Request, extra ...string) (fleet.LogQuery, map[string]string, bool) {
	q, ok := query(w, r, append([]string{"device", "site", "severity", "unknown", "topic", "q", "from", "to", "before", "limit"}, extra...)...)
	if !ok {
		return fleet.LogQuery{}, nil, false
	}
	var lq fleet.LogQuery
	num := func(name string, dst *int64) bool {
		if v := q[name]; v != "" {
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil || n < 0 {
				writeError(w, http.StatusBadRequest, name+" must be a whole number")
				return false
			}
			*dst = n
		}
		return true
	}
	var dev, site, before, from, to, limit int64
	for _, p := range []struct {
		n string
		d *int64
	}{{"device", &dev}, {"site", &site}, {"before", &before}, {"from", &from}, {"to", &to}, {"limit", &limit}} {
		if !num(p.n, p.d) {
			return lq, nil, false
		}
	}
	if dev > 0 {
		lq.Device = &dev
	}
	if site > 0 {
		lq.Site = &site
	}
	if v := q["severity"]; v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			for i, name := range severityNames {
				if name == strings.ToLower(v) {
					n, err = i, nil
				}
			}
		}
		if err != nil || n < 0 || n > 7 {
			writeError(w, http.StatusBadRequest, "severity: 0-7 or emergency, alert, critical, error, warning, notice, info, debug")
			return lq, nil, false
		}
		lq.Severity = &n
	}
	lq.Unknown = q["unknown"] == "1" || q["unknown"] == "true"
	lq.Topic, lq.Text = strings.TrimSpace(q["topic"]), strings.TrimSpace(q["q"])
	if len(lq.Topic) > 200 || len(lq.Text) > 200 {
		writeError(w, http.StatusBadRequest, "topic and q: at most 200 characters")
		return lq, nil, false
	}
	lq.From, lq.To, lq.Before, lq.Limit = from, to, before, int(limit)
	return lq, q, true
}

func (s *Server) listLogs(w http.ResponseWriter, r *http.Request, u *auth.User) {
	lq, _, ok := logQuery(w, r)
	if !ok {
		return
	}
	if lq.Limit <= 0 || lq.Limit > 1000 {
		lq.Limit = 200
	}
	rows, err := s.Store.ListLogs(r.Context(), u, lq)
	if err != nil {
		s.fail(w, err)
		return
	}
	var older any
	if len(rows) == lq.Limit {
		older = rows[len(rows)-1].ID // pass as before= for the next page
	}
	writeJSON(w, http.StatusOK, map[string]any{"rows": rows, "before": older})
}

// csvCell keeps spreadsheet programs from running a message as a formula:
// the text comes from the network.
func csvCell(v string) string {
	if v != "" && strings.ContainsRune("=+-@\t\r", rune(v[0])) {
		return "'" + v
	}
	return v
}

func (s *Server) exportLogs(w http.ResponseWriter, r *http.Request, u *auth.User) {
	lq, q, ok := logQuery(w, r, "format")
	if !ok {
		return
	}
	format := q["format"]
	if format == "" {
		format = "csv"
	}
	if format != "csv" && format != "txt" {
		writeError(w, http.StatusBadRequest, "format must be csv or txt")
		return
	}
	if lq.Limit <= 0 || lq.Limit > 100000 {
		lq.Limit = 100000
	}
	rows, err := s.Store.ListLogs(r.Context(), u, lq)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.Store.Log(r.Context(), u, "logs-export", "", fmt.Sprintf("%d rows, %s", len(rows), format))
	name := "mayak-logs-" + time.Now().UTC().Format("20060102-150405") + "." + format
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	str := func(p *string) string {
		if p == nil {
			return ""
		}
		return *p
	}
	// oldest first in a file
	if format == "txt" {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		for i := len(rows) - 1; i >= 0; i-- {
			x := rows[i]
			fmt.Fprintf(w, "%s %-15s %-9s %s %s\n", time.UnixMilli(x.TS).UTC().Format(time.RFC3339), orSrc(x), severityNames[x.Severity],
				str(x.Topics), strings.ReplaceAll(x.Message, "\n", " "))
		}
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	cw := csv.NewWriter(w)
	cw.Write([]string{"time", "device", "source", "severity", "topics", "host", "message"})
	for i := len(rows) - 1; i >= 0; i-- {
		x := rows[i]
		cw.Write([]string{time.UnixMilli(x.TS).UTC().Format(time.RFC3339), csvCell(str(x.Device)), x.Src, severityNames[x.Severity],
			csvCell(str(x.Topics)), csvCell(str(x.Host)), csvCell(x.Message)})
	}
	cw.Flush()
}

func orSrc(x fleet.LogRow) string {
	if x.Device != nil {
		return *x.Device
	}
	return x.Src
}

// logSources (queue 61): when each router last sent a line of its log.
func (s *Server) logSources(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if _, ok := query(w, r); !ok {
		return
	}
	list, err := s.Store.LogSources(r.Context(), u, s.LogSilence)
	if err != nil {
		s.fail(w, err)
		return
	}
	hours := 0
	if s.LogSilence != nil {
		hours = s.LogSilence.Hours()
	}
	writeJSON(w, http.StatusOK, map[string]any{"receiver": s.Syslog != nil, "silentHours": hours, "sources": list})
}

// receiverStatus: for the setup guide — whether the receiver listens, the
// port, and this server's addresses to point the routers at.
func (s *Server) receiverStatus(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if _, ok := query(w, r); !ok {
		return
	}
	if !u.ManagesDevices() {
		writeError(w, http.StatusForbidden, "forbidden")
		return
	}
	out := map[string]any{"enabled": s.Syslog != nil, "port": s.Cfg.SyslogPort}
	if s.Syslog != nil {
		out["status"] = s.Syslog.Status()
	}
	// a receiver bound to one address (SYSLOG_HOST) is reached there only;
	// on a loopback address no router reaches it at all
	var addrs []string
	if ip := net.ParseIP(s.Cfg.SyslogHost); ip != nil && !ip.IsUnspecified() {
		if !ip.IsLoopback() {
			addrs = append(addrs, ip.String())
		}
	} else if list, err := net.InterfaceAddrs(); err == nil {
		for _, a := range list {
			if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && !n.IP.IsLoopback() && !n.IP.IsLinkLocalUnicast() {
				addrs = append(addrs, n.IP.String())
			}
		}
	}
	out["listen"] = s.Cfg.SyslogHost
	out["serverAddresses"] = addrs
	writeJSON(w, http.StatusOK, out)
}
