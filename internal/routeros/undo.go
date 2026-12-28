package routeros

// The undo timer (queue 126, ADR-0013): before a risky change Mayak leaves on
// the router itself what takes the change back. If the link is lost and the
// change is never confirmed, the router goes back alone; confirmed, nothing
// stays. These are the scripts; internal/ops/undo.go runs them in order.
//
// Measured on CHRs 7.24.4 (2026-12-24):
//   - an entry with a start date waits for the router's clock: set back three
//     hours (a router without a battery after a reboot, or NTP), it would come
//     three hours late;
//   - an entry with start-time=startup ignores the clock, but counts from the
//     boot: added with interval=20s it ran after 9 s, not 20;
//   - runs of one entry overlap when one takes longer than the interval;
//   - with device-mode "home" an entry cannot be added at all;
//   - a command goes on when the connection it came by is closed, over SSH as
//     over REST; another script can end it by removing its job.
//
// So the entry ticks every five seconds and compares uptimes: past the
// deadline, or an uptime below the one it was armed at (the router was
// rebooted), it takes the change back. Its comment is its state:
//
//	ready      the timer is there, the change not sent: it only goes away
//	armed *J   the change was begun and is the router's job *J: ended before the
//	           change is taken back, or its last lines would come after that
//	applied    the change ran to its end
//	now *J     take it back at the next tick
//	try N at U the Nth try began at uptime U
//	again N    the Nth try ended with an error
//	returned   done; the entry is disabled, for Mayak to read
//	failed     undoTries tries did not get through, whatever ended them (an
//	           error, a reboot, a hang): no more; disabled

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// UndoPrefix starts the name of every undo timer.
const UndoPrefix = "mayak-undo-"

const (
	undoTick  = 5  // seconds between two looks
	undoTries = 5  // tries to take a change back
	undoStuck = 60 // seconds after which a try is held for dead
	undoLate  = 3  // seconds before the deadline in which no confirmation is taken: the tick may be on
)

// UndoState of a timer on the router; "" = no such timer.
type UndoState string

const (
	UndoGone     UndoState = ""
	UndoReady    UndoState = "ready"
	UndoArmed    UndoState = "armed"
	UndoApplied  UndoState = "applied"
	UndoReturned UndoState = "returned"
	UndoFailed   UndoState = "failed"
	UndoBusy     UndoState = "returning" // now, or a try going on
)

// tick: what the entry runs every undoTick seconds. a and d (uptimes in
// seconds) are filled in by the router when the entry is added.
func undoTickScript(name, undo string) (before, middle, after string) {
	before = fmt.Sprintf(`:local n %s
:local i [/system scheduler find where name=$n]
:local c [/system scheduler get $i comment]
:local u [:tonum [/system resource get uptime]]
:local a `, Quote(name))
	middle = "\n:local d "
	after = fmt.Sprintf(`
:local k 0
:local go (($u < $a) or ($u >= $d) or ($c ~ "^now"))
:if ($c ~ "^try ") do={
:set k [:tonum [:pick $c 4]]
:local s [:tonum [:pick $c 9 [:len $c]]]
:set go (($u < $s) or ($u >= ($s + %d)))
}
:if ($c ~ "^again ") do={ :set k [:tonum [:pick $c 6]]; :set go true }
:if ($go and ($c = "ready")) do={ /system scheduler remove $i; :set go false }
:if ($go and ($k >= %d)) do={
/system scheduler set $i disabled=yes comment="failed"
:log error ($n . ": a change was not confirmed and could not be taken back")
:set go false
}
:if ($go) do={
:if (($c ~ "^(armed|now) \\*") and ($u >= $a)) do={ :do { /system script job remove [:pick $c [:find $c "*"] [:len $c]] } on-error={} }
:set k ($k + 1)
/system scheduler set $i comment=("try " . $k . " at " . $u)
:local ok false
:do { :local f [:parse %s]; $f; :set ok true } on-error={}
:if ($ok) do={
/system scheduler set $i disabled=yes comment="returned"
:log warning ($n . ": a change was not confirmed and was taken back")
} else={ /system scheduler set $i comment=("again " . $k) }
}`, undoStuck, undoTries, Quote(undo))
	return
}

// UndoArm adds the timer: seconds from now it takes the change back with the
// script undo. It refuses while another change waits on this router, refuses an
// undo RouterOS cannot read, and ends only when the timer has ticked once: a
// router that does not run it gets no change. It prints "armed A D", the
// uptimes of now and of the deadline.
func UndoArm(name, undo string, seconds int) string {
	before, middle, after := undoTickScript(name, undo)
	n := Quote(name)
	return fmt.Sprintf(`# mayak undo arm %s %d
:if ([:len [/system scheduler find where name~"^%s" and !disabled]] > 0) do={ :error "another change waits for its confirmation on this router" }
/system scheduler remove [find where name~"^%s"]
:local a [:tonum [/system resource get uptime]]
:local d ($a + %d)
/system scheduler add name=%s comment=ready start-time=startup interval=%ds on-event=(%s . $a . %s . $d . %s)
:local w 0
:while (([/system scheduler get [find where name=%s] run-count] = 0) and ($w < %d)) do={ :delay 1s; :set w ($w + 1) }
:if ([/system scheduler get [find where name=%s] run-count] = 0) do={ /system scheduler remove [find where name=%s]; :error "the router does not run its scheduler" }
:put ("armed " . $a . " " . $d)`,
		name, seconds, UndoPrefix, UndoPrefix, seconds, n, undoTick, Quote(before), Quote(middle), Quote(after), n, undoTick*3, n, n)
}

// UndoCheck prints how RouterOS reads two scripts, the change and what takes
// it back, without running them.
func UndoCheck(change, undo string) string {
	return fmt.Sprintf("# mayak undo check scripts\n:put [:parse %s]\n:put %s\n:put [:parse %s]", Quote(change), Quote(undoBetween), Quote(undo))
}

const undoBetween = "mayak-undo-between"

var parseError = regexp.MustCompile(`([a-z][^()]*?) \(line (\d+) column (\d+)\)`)

// ParseProblems: what RouterOS cannot read in the two scripts of UndoCheck:
// "bad command name bla (line 1 column 1)", or "".
func ParseProblems(out string) (change, undo string) {
	a, b, _ := strings.Cut(out, undoBetween)
	return parseError.FindString(a), parseError.FindString(b)
}

// UndoApply runs the change under its timer. The timer's state says how far it
// got, whatever becomes of the connection meanwhile. The change is parsed on
// its own: a :return in it ends the change, not this script. The script's own
// job is the newest one.
func UndoApply(name, change string) string {
	n := Quote(name)
	return fmt.Sprintf(`# mayak undo apply %s
:local job ""
:foreach j in=[/system script job find where type=command] do={ :set job $j }
:if ([/system scheduler get [find where name=%s] comment] != "ready") do={ :error "the undo timer is not ready" }
/system scheduler set [find where name=%s] comment=("armed " . $job)
:local f [:parse %s]
$f
/system scheduler set [find where name=%s and comment~"^armed"] comment=applied`, name, n, n, Quote(change), n)
}

// UndoKeep confirms the change: the timer goes, if the change ran to its end
// and there is time left. armed and deadline are what UndoArm printed.
func UndoKeep(name string, armed, deadline int) string {
	n := Quote(name)
	return fmt.Sprintf(`# mayak undo keep %s
:local i [/system scheduler find where name=%s]
:if ([:len $i] = 0) do={ :error "the undo timer is gone" }
:if ([/system scheduler get $i comment] != "applied") do={ :error "the change is not confirmed in its state" }
:local u [:tonum [/system resource get uptime]]
:if (($u < %d) or ($u >= %d)) do={ :error "too late: the router takes the change back" }
/system scheduler remove $i
:put kept`, name, n, armed, deadline-undoLate)
}

// UndoNow: take the change back at the next tick. A timer whose change was
// never begun just goes.
func UndoNow(name string) string {
	n := Quote(name)
	return fmt.Sprintf(`# mayak undo now %s
/system scheduler remove [find where name=%s and comment=ready]
:foreach i in=[/system scheduler find where name=%s and comment~"^(armed|applied)"] do={
:local c [/system scheduler get $i comment]
:local j ""
:if ($c ~ "\\*") do={ :set j (" " . [:pick $c [:find $c "*"] [:len $c]]) }
/system scheduler set $i comment=("now" . $j)
}
:put ok`, name, n, n)
}

// UndoLook prints the state of a timer: "state <comment>", "state" when gone.
func UndoLook(name string) string {
	return fmt.Sprintf(`# mayak undo look %s
:local i [/system scheduler find where name=%s]
:if ([:len $i] = 0) do={ :put "state" } else={ :put ("state " . [/system scheduler get $i comment]) }`, name, Quote(name))
}

// UndoForget removes a timer that has done its work.
func UndoForget(name string) string {
	return fmt.Sprintf("# mayak undo forget %s\n/system scheduler remove [find where name=%s and disabled]", name, Quote(name))
}

// ParseUndoArmed reads the answer of UndoArm.
func ParseUndoArmed(out string) (armed, deadline int, ok bool) {
	f := strings.Fields(lastLine(out))
	if len(f) != 3 || f[0] != "armed" {
		return 0, 0, false
	}
	a, err1 := strconv.Atoi(f[1])
	d, err2 := strconv.Atoi(f[2])
	return a, d, err1 == nil && err2 == nil && d > a
}

// ParseUndoState reads the answer of UndoLook.
func ParseUndoState(out string) (UndoState, bool) {
	rest, ok := strings.CutPrefix(lastLine(out), "state")
	if !ok {
		return "", false
	}
	switch s := strings.TrimSpace(rest); {
	case strings.HasPrefix(s, "armed "):
		return UndoArmed, true
	case strings.HasPrefix(s, "now"), strings.HasPrefix(s, "try "), strings.HasPrefix(s, "again "):
		return UndoBusy, true
	case s == "", s == "ready", s == "armed", s == "applied", s == "returned", s == "failed":
		return UndoState(s), true
	}
	return "", false // somebody changed the comment by hand
}

func lastLine(out string) string {
	out = strings.TrimSpace(strings.ReplaceAll(out, "\r", ""))
	return out[strings.LastIndexByte(out, '\n')+1:]
}
