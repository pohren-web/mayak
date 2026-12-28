package routeros

// When Mayak itself last logged in on a router, per host and user: the
// attack watch learns Mayak's own address from a router's "logged in"
// message only when Mayak really logged in there then (REVIEW R2) — a
// message alone is anybody's claim. In memory only; no passwords.

import (
	"net"
	"strings"
	"sync"
	"time"
)

var ownLogins sync.Map // host + "\x00" + user (lower case) -> time.Time

func loginKey(host, user string) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.ToLower(strings.Trim(host, "[]")) + "\x00" + strings.ToLower(user)
}

// NoteLogin records a login of user on host that went through (the SSH and
// REST clients; the simulator for its simulated logins).
func NoteLogin(host, user string) { ownLogins.Store(loginKey(host, user), time.Now()) }

// LoggedInAround: Mayak's last login of user on host lies within d of at.
func LoggedInAround(host, user string, at time.Time, d time.Duration) bool {
	v, ok := ownLogins.Load(loginKey(host, user))
	if !ok {
		return false
	}
	diff := at.Sub(v.(time.Time))
	return diff <= d && diff >= -d
}
