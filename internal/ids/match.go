// Package ids watches the routers' syslog for attacks on their logins
// (SPEC M9.4): failed logins counted per source address over the whole
// fleet in a sliding window; a source that reaches the threshold is listed
// as an offender. Audit mode only lists and tells; nothing is written to a
// router. Private, whitelisted and own addresses (Mayak's, the routers')
// are never counted, nor are failures of the accounts Mayak itself uses.
package ids

import (
	"net/netip"
	"regexp"
	"strings"
)

// Messages as RouterOS 7.24.4 writes them (topics system,error,critical and
// system,info,account; test/fixtures/routeros/7.24.4/chr-login):
//
//	login failure for user nobody from 172.17.0.1 via ssh
//	login failure for user nobody from 172.17.0.1 via rest-api
//	user mayak-ro logged in from 172.17.0.1 via ssh
//
// "denied winbox/dude connect from 192.0.2.1" (a service's "available from"
// refusing the address) is logged for Winbox only; it was not seen for ssh
// or www on the CHR. Counted only when Settings → Security asks for it.
var (
	failureRe = regexp.MustCompile(`^login failure for user (.*) from (\S+) via (\S+)$`)
	loginRe   = regexp.MustCompile(`^user (.*) logged in from (\S+) via (\S+)$`)
	deniedRe  = regexp.MustCompile(`^denied (\S+) connect from (\S+)$`)
)

// Cut: a "login failure" message that ends before its "via <service>" -
// RouterOS never writes one whole. It is the sign of a line break inside
// the user name: RouterOS 7.24.4 cuts the record of its log there, and what
// follows comes as messages of the router that are not (attack review A6;
// seen on a CHR). A very long message may have been cut by a length limit
// on the way: no sign.
func Cut(message string) bool {
	m := strings.TrimSpace(message)
	return strings.HasPrefix(m, "login failure for user ") && len(m) < 1024 && !viaRe.MatchString(m)
}

var viaRe = regexp.MustCompile(` via \S+$`)

// Proof: what a RouterOS event of the CEF format says about itself beside
// its text - the fields RouterOS writes after a login message:
//
//	msg=login failure for user x from 192.0.2.7 via ssh app=ssh duser=x outcome=failure src=192.0.2.7
//
// The text alone proves nothing. RouterOS cuts a message at a line break
// inside the user name and sends each piece as a message of its own, with
// its own header and topics: "login failure for user admin from <any
// address> via ssh" is then a piece like any other - in every format, over
// UDP and TCP, and in the router's own log. The fields are what a piece
// cannot have: RouterOS escapes every "=" and backslash that came from the
// client, in the text and in duser alike, so nothing a client sends writes
// outcome= or src= (CHR 7.24.4: SSH, REST, API, FTP, telnet; ADR-0011).
type Proof struct {
	CEF     bool   // the message came as a CEF event
	Outcome string // "failure" or "success"
	Src     string // the address RouterOS saw the login from
}

// Proves: the event's own fields say what its text says - a failed (or a
// successful) login from the very address the text names. "denied … connect"
// is never proven: what RouterOS adds to it was not seen.
func (p Proof) Proves(e Event) bool {
	want := map[string]string{"failure": "failure", "login": "success"}[e.Kind]
	if !p.CEF || want == "" || p.Outcome != want {
		return false
	}
	src, err := netip.ParseAddr(p.Src)
	return err == nil && src.Unmap().WithZone("") == e.IP
}

// Event: what one log message says about a login.
type Event struct {
	Kind string // "failure", "denied" or "login" (a successful one)
	User string // "" for denied
	IP   netip.Addr
	Via  string // ssh, rest-api, winbox, winbox/dude, …
}

// Match reads one RouterOS log message.
func Match(message string) (Event, bool) {
	m := strings.TrimSpace(message)
	var e Event
	switch {
	case strings.HasPrefix(m, "login failure for user "):
		p := failureRe.FindStringSubmatch(m)
		if p == nil {
			return Event{}, false
		}
		e = Event{Kind: "failure", User: p[1], Via: p[3]}
		m = p[2]
	case strings.HasPrefix(m, "user ") && strings.Contains(m, " logged in from "):
		p := loginRe.FindStringSubmatch(m)
		if p == nil {
			return Event{}, false
		}
		e = Event{Kind: "login", User: p[1], Via: p[3]}
		m = p[2]
	case strings.HasPrefix(m, "denied "):
		p := deniedRe.FindStringSubmatch(m)
		if p == nil {
			return Event{}, false
		}
		e = Event{Kind: "denied", Via: p[1]}
		m = p[2]
	default:
		return Event{}, false
	}
	ip, err := netip.ParseAddr(m)
	if err != nil {
		return Event{}, false
	}
	e.IP = ip.Unmap().WithZone("")
	return e, true
}
