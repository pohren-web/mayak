// Package syslog is the built-in syslog receiver (SPEC M8): UDP and TCP,
// RouterOS "default", "syslog" (RFC 3164) and "cef" remote formats,
// attribution of every message to the device it came from, batched storage,
// live updates.
package syslog

import (
	"strconv"
	"strings"
	"time"
)

// Entry is one parsed message. Severity follows RFC 5424 (0 emergency ..
// 7 debug).
type Entry struct {
	Facility int    // -1 = not given
	Severity int    // 0..7
	Host     string // from the header, if any
	Topics   string // RouterOS topics, e.g. "system,info,account"
	Message  string
	// CEF: the message came as an event of the CEF format. Outcome and Src are
	// then two of the fields RouterOS itself writes after the text of a login
	// event (its "extra-info": app= duser= outcome= src=); empty when the event
	// has none. Text a client chose - a user name - cannot make them: RouterOS
	// escapes its "=" (ADR-0011).
	CEF          bool
	Outcome, Src string
}

// MaxMessage bounds one message (longer ones are cut).
const MaxMessage = 8 << 10

var severityWords = map[string]int{
	"emergency": 0, "alert": 1, "critical": 2, "error": 3, "warning": 4, "notice": 5, "info": 6, "debug": 7,
}

var months = map[string]bool{"Jan": true, "Feb": true, "Mar": true, "Apr": true, "May": true, "Jun": true,
	"Jul": true, "Aug": true, "Sep": true, "Oct": true, "Nov": true, "Dec": true}

// Parse reads one message in any of the forms RouterOS sends:
//
//	<30>system,info,account user admin logged in           (default format)
//	<30>Sep 27 02:20:27 Router system,info user admin ...  (syslog, RFC 3164)
//	<30>2026-09-27T02:20:27.123+03:00 Router ...           (syslog, iso8601 time)
//	<30>1 2026-09-27T02:20:27Z Router app - - - ...        (RFC 5424, other senders)
//	system,info user admin logged in                       (no priority)
//	Sep 27 02:20:27 Router CEF:0|MikroTik|…|msg=user admin logged in …   (cef)
//
// It never fails: whatever is not understood stays in Message. A message cut
// at MaxMessage proves nothing: the field it ends in may be half an address
// (F6), so Outcome and Src stay empty.
func Parse(raw string) Entry {
	s := strings.TrimRight(raw, "\r\n\x00 ")
	cut := len(s) > MaxMessage
	if cut {
		s = s[:MaxMessage]
	}
	e := Entry{Facility: -1, Severity: -1}
	if strings.HasPrefix(s, "<") {
		if end := strings.IndexByte(s, '>'); end > 1 && end <= 4 {
			if pri, err := strconv.Atoi(s[1:end]); err == nil && pri >= 0 && pri <= 191 {
				e.Facility, e.Severity = pri>>3, pri&7
				s = s[end+1:]
			}
		}
	}
	if e.Facility < 0 {
		if c, ok := parseCEF(s); ok {
			if cut {
				c.Outcome, c.Src = "", ""
			}
			return c
		}
	}
	s = header(s, &e)

	// RouterOS topics: the first word, lowercase, comma-separated, holding a
	// severity word or a comma ("user admin logged in" has none).
	if word, rest, ok := strings.Cut(s, " "); ok && isTopics(word) {
		e.Topics, s = word, rest
	}
	e.Message = strings.TrimSpace(s)
	if e.Severity < 0 { // no priority: the most severe word among the topics
		e.Severity = topicsSeverity(e.Topics)
	}
	return e
}

// topicsSeverity: the most severe word among the topics; info without one.
func topicsSeverity(topics string) int {
	sev, found := 6, false
	for _, t := range strings.Split(topics, ",") {
		if v, ok := severityWords[t]; ok && (!found || v < sev) {
			sev, found = v, true
		}
	}
	return sev
}

// parseCEF reads a RouterOS event of the CEF format (remote-log-format=cef,
// RouterOS 7.18 and later; the bytes of a CHR 7.24.4 are in
// test/fixtures/routeros/7.24.4/chr-syslog-line-breaks):
//
//	Nov 13 18:53:18 CHR CEF:0|MikroTik|<board>|<version>|10|system,error,critical|High|dvchost=CHR dvc=10.0.2.15 msg=login failure for user x from 192.0.2.7 via ssh app=ssh duser=x outcome=failure src=192.0.2.7
//
// No priority; the time; the router's identity; the event. Only a line that
// begins so is one. In the other formats RouterOS starts a message with a
// priority ("syslog") or with the topics ("default"), so a line of theirs
// never begins with a time - and text that a client chose, a user name with
// a whole CEF event in it, cannot stand where an event starts (ADR-0011).
func parseCEF(s string) (Entry, bool) {
	rest, ok := afterTime(s)
	if !ok {
		return Entry{}, false
	}
	i := strings.Index(rest, "CEF:0|")
	if i < 0 || (i > 0 && rest[i-1] != ' ') {
		return Entry{}, false
	}
	e := Entry{Facility: -1, Host: strings.TrimSpace(rest[:i]), CEF: true}
	// seven header fields (version, vendor, product, its version, id, name,
	// severity), then the fields
	body := rest[i:]
	var head [7]string
	for n := range head {
		j := unescapedIndex(body, '|')
		if j < 0 {
			return Entry{}, false
		}
		head[n], body = body[:j], body[j+1:]
	}
	if isTopics(head[5]) {
		e.Topics = head[5]
	}
	e.Severity = topicsSeverity(e.Topics)
	f, sure := cefFields(body)
	if h := cefUnescape(f["dvchost"]); h != "" {
		e.Host = h
	}
	e.Message = strings.TrimSpace(cefUnescape(f["msg"]))
	if sure { // a field written twice says nothing
		e.Outcome, e.Src = strings.TrimSpace(f["outcome"]), strings.TrimSpace(f["src"])
	}
	return e, true
}

// cefFields reads the fields of a CEF event: "key=value key=value …". A
// value runs to the next " key=" and may hold spaces; a backslash escapes the
// next byte, so an escaped "=" starts no field. RouterOS escapes the
// backslash and "=" in everything it takes from outside - the text of the
// message, the user name - and that is all that keeps such text from writing
// a field of its own (the CHR test tries). sure: no key came twice.
func cefFields(s string) (fields map[string]string, sure bool) {
	type key struct{ at, eq int }
	var keys []key
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++ // the next byte is escaped
		case '=':
			j := i
			for j > 0 && keyByte(s[j-1]) {
				j--
			}
			if j < i && (j == 0 || s[j-1] == ' ') {
				keys = append(keys, key{j, i})
			}
		}
	}
	fields, sure = make(map[string]string, len(keys)), true
	for n, k := range keys {
		end := len(s)
		if n+1 < len(keys) {
			end = keys[n+1].at - 1
		}
		name := s[k.at:k.eq]
		if _, twice := fields[name]; twice {
			sure = false
			continue
		}
		fields[name] = s[k.eq+1 : end]
	}
	return fields, sure
}

func keyByte(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '_'
}

// cefUnescape undoes the escapes RouterOS writes: of the backslash, "=" and "|".
func cefUnescape(v string) string {
	if !strings.Contains(v, `\`) {
		return v
	}
	var b strings.Builder
	for i := 0; i < len(v); i++ {
		if v[i] == '\\' && i+1 < len(v) && (v[i+1] == '\\' || v[i+1] == '=' || v[i+1] == '|') {
			i++
		}
		b.WriteByte(v[i])
	}
	return b.String()
}

// unescapedIndex: the first c in s that no backslash escapes, or -1.
func unescapedIndex(s string, c byte) int {
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case c:
			return i
		}
	}
	return -1
}

// header strips an RFC 3164 or RFC 5424 timestamp and host name (the server
// stores its own receive time: router clocks may be wrong, and 3164 has no
// year).
func header(s string, e *Entry) string {
	// RFC 5424: "1 TIMESTAMP HOST APP PROCID MSGID SD MSG"
	if strings.HasPrefix(s, "1 ") {
		f := strings.SplitN(s[2:], " ", 6)
		if len(f) == 6 {
			e.Host = dash(f[1])
			msg := f[5]
			if strings.HasPrefix(msg, "- ") {
				msg = msg[2:]
			} else if strings.HasPrefix(msg, "[") {
				if i := strings.Index(msg, "] "); i >= 0 {
					msg = msg[i+2:]
				}
			}
			return strings.TrimPrefix(msg, "\ufeff")
		}
	}
	if rest, ok := afterTime(s); ok {
		return host(rest, e)
	}
	return s
}

// afterTime: s without the time it begins with - RFC 3164 "Mmm dd hh:mm:ss "
// (dd space-padded) or ISO 8601 (RouterOS syslog-time-format=iso8601).
func afterTime(s string) (string, bool) {
	if len(s) >= 16 && months[s[:3]] && s[3] == ' ' && s[9] == ':' && s[12] == ':' && s[15] == ' ' {
		return s[16:], true
	}
	if len(s) >= 20 && s[4] == '-' && s[7] == '-' && s[10] == 'T' {
		if i := strings.IndexByte(s, ' '); i > 0 {
			if _, err := time.Parse(time.RFC3339Nano, s[:i]); err == nil {
				return s[i+1:], true
			}
		}
	}
	return s, false
}

func host(s string, e *Entry) string {
	word, rest, ok := strings.Cut(s, " ")
	if !ok || isTopics(word) {
		return s // no host name: the topics follow the time directly
	}
	e.Host = word
	return rest
}

func dash(s string) string {
	if s == "-" {
		return ""
	}
	return s
}

func isTopics(w string) bool {
	if w == "" || len(w) > 120 {
		return false
	}
	parts := strings.Split(w, ",")
	marker := len(parts) > 1
	for _, p := range parts {
		if p == "" {
			return false
		}
		for _, r := range p {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '!') {
				return false
			}
		}
		if _, ok := severityWords[p]; ok {
			marker = true
		}
	}
	return marker
}
