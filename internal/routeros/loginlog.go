package routeros

// The router's own log of logins, read back (queue 80, ADR-0011 "Read back"):
// before the login watch blocks an address it asks the routers themselves
// whether these logins happened. The router's log is cut at a line break
// inside a user name just as its remote log is, so a line of text proves
// nothing there either; what tells a real login is the entry's extra-info,
// " outcome=… src=…" written by RouterOS, with every "=" of the client's text
// escaped. `print as-value` leaves it out; `get` and REST give it
// (lab_loginlog_test.go, CHR 7.24.4 and 7.25.3).

import (
	"net/netip"
	"strings"
	"time"
)

// LoginLogCommand prints the clock, then the logins of the log, one JSON
// object a line. Only reads.
const LoginLogCommand = `:put [:serialize to=json [/system clock print as-value]]; ` +
	`:foreach i in=[/log find where extra-info~" outcome=(failure|success) src="] do={:put [:serialize to=json [/log get $i]]}`

// LoginLogPath: the same over REST - the whole log, only what is needed of it.
const LoginLogPath = "/log?.proplist=time,message,extra-info,buffer"

// LoginRecord: one login the router itself wrote down.
type LoginRecord struct {
	Age     time.Duration // before the router's clock at the reading
	Success bool
	Src     netip.Addr
	User    string // only of a success: a failure's is whatever the client sent
	Via     string // ssh, rest-api, …
}

// LoginsFromLines reads the answer to LoginLogCommand. A line that cannot be
// read is passed over: a client chooses a part of it, and must not be able to
// spoil the others.
func LoginsFromLines(text string) ([]LoginRecord, bool) {
	var clock Record
	var rows []Record
	for _, l := range strings.Split(text, "\n") {
		recs, err := RecordsFromJSON(l)
		if err != nil || len(recs) != 1 {
			continue
		}
		if clock == nil { // the first line, before any text of a client
			clock = recs[0]
		} else {
			rows = append(rows, recs[0])
		}
	}
	return LoginsFromLog(clock, rows)
}

// LoginsFromLog picks the logins out of the entries of /log. false: the
// router's clock cannot be read, so nothing can be said of the times. An
// entry kept in several buffers counts once: the fullest buffer is taken.
func LoginsFromLog(clock Record, rows []Record) ([]LoginRecord, bool) {
	now, ok := logTime(clock["date"] + " " + clock["time"])
	if !ok {
		return nil, false
	}
	buffers := map[string][]LoginRecord{}
	for _, r := range rows {
		at, ok := logTime(r["time"])
		if !ok {
			continue
		}
		if l, ok := loginOf(r["message"], r["extra-info"]); ok {
			l.Age = now.Sub(at)
			buffers[r["buffer"]] = append(buffers[r["buffer"]], l)
		}
	}
	out := []LoginRecord{}
	for _, list := range buffers {
		if len(list) > len(out) {
			out = list
		}
	}
	return out, true
}

// logTime: a time as the log writes it, in the router's own zone.
func logTime(s string) (time.Time, bool) {
	t, err := time.Parse(time.DateTime, s)
	return t, err == nil
}

// loginOf reads one entry: a failed login, or a successful one (a logout has
// outcome=success, too).
func loginOf(message, extra string) (LoginRecord, bool) {
	const failed, success = " outcome=failure src=", " outcome=success src="
	l := LoginRecord{}
	head, src, ok := strings.Cut(extra, failed)
	if !ok {
		head, src, ok = strings.Cut(extra, success)
		l.Success = true
	}
	app, isApp := strings.CutPrefix(head, "app=")
	app, user, hasUser := strings.Cut(app, " duser=")
	ip, err := netip.ParseAddr(strings.TrimSuffix(src, " "))
	if !ok || !isApp || !hasUser || err != nil || app == "" || strings.ContainsAny(app, " \\=") {
		return LoginRecord{}, false
	}
	l.Src, l.Via = ip.Unmap().WithZone(""), app
	if !l.Success {
		return l, strings.HasPrefix(message, "login failure for user ")
	}
	l.User = strings.NewReplacer(`\\`, `\`, `\=`, `=`).Replace(user)
	return l, strings.HasPrefix(message, "user ") && strings.HasSuffix(message, " logged in from "+strings.TrimSuffix(src, " ")+" via "+app)
}
