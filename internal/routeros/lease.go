package routeros

// Static DHCP leases (SPEC M4.4, queue 127): pin a lease a client has, or add
// one for a client that is to come. Looking and writing are one script on the
// router, so nothing comes between the check and the write. RouterOS itself
// refuses a second static lease of an address or of a client; it does not
// refuse an address outside the server's network, nor one that somebody uses
// without a lease (measured on a CHR 7.24.4): the script looks for both.

import (
	"fmt"
	"regexp"
	"strings"
)

// Lease is a static lease to be made. Address is an IPv4 address, MAC in
// capitals with colons; both are checked by the caller, they go in unquoted or
// into a pattern.
type Lease struct{ Address, MAC, Server, Comment string }

const leaseDone = "mayak-lease done"

func leaseVars(l Lease) string {
	return fmt.Sprintf(`:local a %s
:local m %s
:local s %s
:local c %s
`, l.Address, Quote(l.MAC), Quote(l.Server), Quote(l.Comment))
}

// the lease as it must be in the end: one, static, of this client
const leaseCheck = `
:if ([:len [/ip dhcp-server lease find where address=$a and mac-address=$m and !dynamic]] != 1) do={ :error "mayak-lease unconfirmed" }
:put "` + leaseDone + `"`

// leaseFree: $a is of the network of the server $sv and nobody's but $m's.
const leaseFree = `:foreach x in=[/ip dhcp-server lease find where address=$a] do={
:local o [/ip dhcp-server lease get $x mac-address]
:if ($o != $m) do={ :error ("mayak-lease taken " . $o) }
}
:local inside false
:foreach x in=[/ip address find where interface=[/ip dhcp-server get $sv interface] and !disabled] do={
:local w [/ip address get $x address]
:local at [:find $w "/"]
:local p [:tonum [:pick $w ($at + 1) [:len $w]]]
:local n [:toip [/ip address get $x network]]
:if (($a & (255.255.255.255 << (32 - $p))) = $n) do={
:if (($p < 31) and (($a = $n) or ($a = ($n + (1 << (32 - $p)) - 1)))) do={ :error "mayak-lease no-host" }
:set inside true
}
}
:if (!$inside and ([:len [/ip dhcp-server get $sv relay]] = 0 or [/ip dhcp-server get $sv relay] = 0.0.0.0)) do={ :error "mayak-lease outside" }
:foreach x in=[/ip address find where !disabled] do={
:local w [/ip address get $x address]
:if ([:toip [:pick $w 0 [:find $w "/"]]] = $a) do={ :error "mayak-lease own" }
}
:do { /ping address=$a count=3 interval=300ms } on-error={}
:foreach x in=[/ip arp find where address=$a and complete] do={
:local o [/ip arp get $x mac-address]
:if ($o != $m) do={ :error ("mayak-lease answers " . $o) }
}
`

// LeaseAdd adds a static lease after making sure that the address is of the
// server's network and nobody else's.
func LeaseAdd(l Lease) string {
	return "# mayak lease add\n" + leaseVars(l) + `:local sv [/ip dhcp-server find where name=$s]
:if ([:len $sv] = 0) do={ :error "mayak-lease no-server" }
:foreach x in=[/ip dhcp-server lease find where mac-address=$m and server=$s and !dynamic] do={ :error ("mayak-lease client " . [/ip dhcp-server lease get $x address]) }
` + leaseFree + `/ip dhcp-server lease add address=$a mac-address=$m server=$s comment=$c` + leaseCheck
}

// LeasePin makes the dynamic lease of a client static; an empty comment leaves
// the lease without one.
func LeasePin(l Lease) string {
	return "# mayak lease pin\n" + leaseVars(l) + `:local x [/ip dhcp-server lease find where address=$a and mac-address=$m and server=$s and dynamic]
:if ([:len $x] != 1) do={ :error "mayak-lease gone" }
/ip dhcp-server lease make-static $x
:if ([:len $c] > 0) do={ /ip dhcp-server lease set [find where address=$a and mac-address=$m and !dynamic] comment=$c }` + leaseCheck
}

// signedIn runs do for the address $r of everybody signed in to the router now -
// this very login is among them, over SSH as over REST - and counts them in $n.
// The list of IP services is no good for it: a REST connection stands there as
// "reverse-proxy" where that service shares the port with www-ssl, and not at
// once (measured on a CHR 7.24.4, queue 139).
func signedIn(do string) string {
	return `:local n 0
:foreach i in=[/user active find] do={ :do {
:local r [:tostr [/user active get $i address]]
:if ([:len $r] > 0) do={ :set n ($n + 1); ` + do + ` }
} on-error={} }
`
}

// What is done to a static lease that is there (queue 139).
const (
	LeaseDisable = "disable"
	LeaseEnable  = "enable"
	LeaseChange  = "change"
	LeaseDelete  = "delete"
)

// LeaseEdit changes the static lease of l.MAC at l.Address. For LeaseChange to
// is its new address (l.Address: the same) and l.Comment its new comment. The
// lease of the very computer Mayak comes from is only commented or enabled:
// without it that computer may get another address, and be shut out by the
// "available from" of the router's services.
func LeaseEdit(l Lease, verb, to string) string {
	way := ":local own false\n" + signedIn(":if ([:toip $r] = $a) do={ :set own true }") + `:if ($n = 0) do={ :error "mayak-lease nowhere" }
:if ($own) do={ :error "mayak-lease way" }
`
	find := `:local e [/ip dhcp-server lease find where address=$a and mac-address=$m and !dynamic]
:if ([:len $e] != 1) do={ :error "mayak-lease no-lease" }
`
	is := func(where string) string { // the lease as it must be in the end
		return "\n" + `:if ([:len [/ip dhcp-server lease find where address=$a and mac-address=$m and !dynamic` + where + `]] != 1) do={ :error "mayak-lease unconfirmed" }`
	}
	body := ""
	switch verb {
	case LeaseDisable:
		body = way + "/ip dhcp-server lease set $e disabled=yes" + is(" and disabled")
	case LeaseEnable:
		body = `:foreach y in=[/ip dhcp-server lease find where address=$a and !disabled] do={
:local o [/ip dhcp-server lease get $y mac-address]
:if ($o != $m) do={ :error ("mayak-lease taken " . $o) }
}
/ip dhcp-server lease set $e disabled=no` + is(" and !disabled")
	case LeaseChange:
		if to != l.Address {
			body = way + `:local sv [/ip dhcp-server find where name=[/ip dhcp-server lease get $e server]]
:if ([:len $sv] != 1) do={ :error "mayak-lease no-server" }
:set a ` + to + "\n" + leaseFree
		}
		body += "/ip dhcp-server lease set $e address=$a comment=$c" + is("")
	case LeaseDelete:
		body = way + "/ip dhcp-server lease remove $e\n" + `:if ([:len [/ip dhcp-server lease find where address=$a and mac-address=$m and !dynamic]] != 0) do={ :error "mayak-lease unconfirmed" }`
	}
	return "# mayak lease " + verb + "\n" + leaseVars(l) + find + body + "\n:put \"" + leaseDone + "\""
}

var leaseSays = regexp.MustCompile(`mayak-lease ([a-z-]+)(?: ([0-9A-F:.]+))?`)

// LeaseProblem: why a script above gave up, from RouterOS' error line: a word
// and the address or client it is about; "" when the words are RouterOS' own.
func LeaseProblem(line string) (word, of string) {
	if m := leaseSays.FindStringSubmatch(line); m != nil {
		return m[1], m[2]
	}
	return "", ""
}

// LeaseDone: the script ran to its end (the ping prints a table before).
func LeaseDone(out string) bool { return strings.Contains(out, leaseDone) }
