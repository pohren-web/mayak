//go:build lab

package routeros

// The undo timer (queue 126, ADR-0013) on the throw-away CHR only: what the
// router does alone, without Mayak: takes back what was not confirmed, also
// after a reboot before the confirmation and in the middle of taking back.
//
//	CHR_GO_RUN=LabUndo CHR_TESTS=none bash scripts/chr/native-chr.sh

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

func TestLabUndo(t *testing.T)        { labUndo(t, false) }
func TestLabUndoReboots(t *testing.T) { labUndo(t, true) } // the parts with a reboot, minutes long

func labUndo(t *testing.T, reboots bool) {
	base := strings.TrimRight(os.Getenv("MAYAK_LAB_CHR_ADMIN"), "/")
	env := loadLabEnv(t)
	writer := os.Getenv("MAYAK_LAB_SECOND_USER")
	if base == "" || writer == "" {
		t.Skip("MAYAK_LAB_CHR_ADMIN, MAYAK_LAB_SECOND_USER not set: the throw-away CHR only")
	}
	if u, err := url.Parse(base); err != nil || !net.ParseIP(u.Hostname()).IsLoopback() {
		t.Fatalf("MAYAK_LAB_CHR_ADMIN %q: a CHR on a loopback address only", base)
	}
	admin := func(script string) string { // REST as admin, not logged in the way of the SSH account
		b, _ := json.Marshal(map[string]string{"script": script, "as-string": ""})
		req, _ := http.NewRequest("POST", base+"/execute", bytes.NewReader(b))
		req.SetBasicAuth("admin", "")
		req.Header.Set("Content-Type", "application/json")
		res, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
		if err != nil {
			return "no answer"
		}
		defer res.Body.Close()
		var a struct{ Ret string }
		body, _ := io.ReadAll(res.Body)
		json.Unmarshal(body, &a)
		return strings.TrimSpace(strings.ReplaceAll(a.Ret, "\r", ""))
	}
	var c *Client
	login := func() {
		if c != nil {
			c.Close()
		}
		c = New(Config{Addr: env.addr, User: writer, Password: env.password})
	}
	login()
	defer func() { c.Close() }()
	run := func(script string) string {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
		defer cancel()
		out, err := c.Run(ctx, AsScript(script))
		if err != nil {
			t.Logf("%.60q: %v", script, err)
		}
		return strings.TrimSpace(strings.ReplaceAll(out, "\r", ""))
	}
	ident := func() string { return admin(":put [/system identity get name]") }
	list := func() string {
		return admin(`:foreach i in=[/system scheduler find] do={ :put ([/system scheduler get $i name] . " " . [/system scheduler get $i comment]) }`)
	}
	until := func(what string, max time.Duration, ok func() bool) {
		t.Helper()
		end := time.Now().Add(max)
		for !ok() {
			if time.Now().After(end) {
				t.Fatalf("%s: not within %s; timers: %q, identity %q", what, max, list(), ident())
			}
			time.Sleep(500 * time.Millisecond)
		}
	}
	reboot := func() {
		admin(`:execute "/system reboot"`)
		time.Sleep(4 * time.Second)
		until("back after the reboot", 90*time.Second, func() bool { return admin(":put ok") == "ok" })
		login()
	}
	const undo = `/system identity set name="was\"it\$x"`
	arm := func(name, undo string, seconds int) (int, int) {
		t.Helper()
		at := time.Now()
		out := run(UndoArm(name, undo, seconds))
		a, d, ok := ParseUndoArmed(out)
		if !ok {
			t.Fatalf("%s not armed: %q", name, out)
		}
		t.Logf("%s armed in %s: %d to %d", name, time.Since(at).Round(100*time.Millisecond), a, d)
		return a, d
	}
	apply := func(name, change string) string { t.Helper(); return run(UndoApply(name, change)) }
	look := func(name string) UndoState {
		t.Helper()
		s, ok := ParseUndoState(run(UndoLook(name)))
		if !ok {
			t.Errorf("%s: unreadable state", name)
		}
		return s
	}
	original := `was"it$x`
	admin(`/system scheduler remove [find]; ` + undo)
	if got := ident(); got != original {
		t.Fatalf("identity %q", got)
	}

	if reboots {
		defer admin(`/system scheduler remove [find]; /system identity set name=MikroTik`)
		labUndoReboots(t, undoLab{arm: arm, apply: apply, look: look, run: run, admin: admin, ident: ident, list: list, login: login, until: until, reboot: reboot}, undo, original)
		return
	}

	// how RouterOS reads a script
	for s, bad := range map[string]bool{undo: false, ":put [": true, "bla bla": true, "/ip address add adress=1": true, ":if (true) do={ :put a": true, "/interface set nope mtu=1": false,
		":local a 1\n:put \"line (x)\"\n/ip address\nadd address=192.0.2.1/24 interface=ether1": false} {
		if got, other := ParseProblems(run(UndoCheck(s, undo))); (got != "") != bad || other != "" {
			t.Errorf("%q: problem %q, want one: %v", s, got, bad)
		}
	}

	// confirmed: the change stays, no trace of the timer
	a, d := arm("mayak-undo-keep", undo, 90)
	if out := run(UndoArm("mayak-undo-two", undo, 60)); !strings.Contains(out, "another change waits") {
		t.Errorf("a second timer: %q", out)
	}
	if out := run(UndoKeep("mayak-undo-keep", a, d)); !strings.Contains(out, "not confirmed in its state") {
		t.Errorf("kept before it was applied: %q", out)
	}
	if out := apply("mayak-undo-keep", "/system identity set name=kept\n:put said\n:return 1"); out != "said" || look("mayak-undo-keep") != UndoApplied {
		t.Errorf("applied: %q, %s", out, list())
	}
	if out := run(UndoKeep("mayak-undo-keep", a, a+1)); !strings.Contains(out, "too late") {
		t.Errorf("kept too late: %q", out)
	}
	if out := run(UndoKeep("mayak-undo-keep", a, d)); out != "kept" {
		t.Errorf("kept: %q", out)
	}
	if look("mayak-undo-keep") != UndoGone || list() != "" || ident() != "kept" {
		t.Errorf("after the confirmation: timers %q, identity %q", list(), ident())
	}

	// the router refuses the change half way: taken back at once
	arm("mayak-undo-now", undo, 300)
	out := apply("mayak-undo-now", "/system identity set name=half\n/interface set nope mtu=1\n/system identity set name=whole")
	if _, bad := CommandFailed(out); !bad || look("mayak-undo-now") != UndoArmed || ident() != "half" {
		t.Errorf("half a change: %q %q %q", out, list(), ident())
	}
	run(UndoNow("mayak-undo-now"))
	until("taken back at once", 12*time.Second, func() bool { return strings.HasSuffix(list(), "returned") })
	if ident() != original {
		t.Errorf("identity %q", ident())
	}
	if run(UndoForget("mayak-undo-now")); list() != "" {
		t.Errorf("not forgotten: %q", list())
	}

	// a change never begun: the timer goes, the undo is not run
	arm("mayak-undo-idle", "/system identity set name=wrong", 300)
	if run(UndoNow("mayak-undo-idle")); list() != "" || ident() != original {
		t.Errorf("a timer without a change: %q %q", list(), ident())
	}

	// never confirmed: the router goes back alone at its deadline; its clock is
	// set back meanwhile
	arm("mayak-undo-late", undo, 20)
	at := time.Now()
	apply("mayak-undo-late", "/system identity set name=late\n/system clock set time=03:00:00")
	until("taken back at the deadline", 35*time.Second, func() bool { return strings.HasSuffix(list(), "returned") })
	t.Logf("back %s after the change", time.Since(at).Round(time.Second))
	if ident() != original || time.Since(at) < 8*time.Second {
		t.Errorf("identity %q after %s", ident(), time.Since(at))
	}

	// a change slower than its deadline: ended before it is taken back, over SSH;
	// its last line never runs
	arm("mayak-undo-slow", undo, 12)
	go func() {
		s := New(Config{Addr: env.addr, User: writer, Password: env.password})
		defer s.Close()
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second) // Mayak gives up long before
		defer cancel()
		s.Run(ctx, AsScript(UndoApply("mayak-undo-slow", "/system identity set name=slow\n:delay 20s\n/system identity set name=LATE")))
	}()
	at = time.Now()
	until("the slow change begun", 8*time.Second, func() bool { return ident() == "slow" })
	until("the slow change taken back", 25*time.Second, func() bool { return strings.HasSuffix(list(), "mayak-undo-slow returned") })
	time.Sleep(time.Until(at.Add(26 * time.Second)))
	if ident() != original {
		t.Errorf("a line of the change came after its undo: %q", ident())
	}

	// an undo that always fails: some tries, then it says so
	arm("mayak-undo-bad", "/interface set nope mtu=1", 300)
	apply("mayak-undo-bad", "/system identity set name=stays")
	run(UndoNow("mayak-undo-bad"))
	until("given up", 45*time.Second, func() bool { return strings.HasSuffix(list(), "mayak-undo-bad failed") })
	if s := look("mayak-undo-bad"); s != UndoFailed {
		t.Errorf("state %q", s)
	}
	admin(`/system scheduler remove [find]; /system identity set name=MikroTik`)
}

type undoLab struct {
	arm        func(name, undo string, seconds int) (int, int)
	apply      func(name, change string) string
	look       func(name string) UndoState
	run, admin func(script string) string
	ident      func() string
	list       func() string
	login      func()
	until      func(what string, max time.Duration, ok func() bool)
	reboot     func()
}

func labUndoReboots(t *testing.T, l undoLab, undo, original string) {
	// rebooted before the confirmation
	l.arm("mayak-undo-boot", undo, 600)
	l.apply("mayak-undo-boot", "/system identity set name=booted")
	l.reboot()
	l.until("taken back after the reboot", 40*time.Second, func() bool { return strings.HasSuffix(l.list(), "mayak-undo-boot returned") })
	if l.ident() != original {
		t.Errorf("identity %q", l.ident())
	}

	// rebooted while it takes the change back: it begins again and ends
	l.arm("mayak-undo-mid", "/system identity set name=step1\n:delay 8s\n"+undo, 600)
	l.apply("mayak-undo-mid", "/system identity set name=changed")
	l.run(UndoNow("mayak-undo-mid"))
	l.until("the first step of taking back", 10*time.Second, func() bool { return l.ident() == "step1" })
	if s := l.look("mayak-undo-mid"); s != UndoBusy {
		t.Errorf("state in the middle: %q", s)
	}
	l.reboot()
	l.until("taken back after a reboot in the middle", 60*time.Second, func() bool { return strings.HasSuffix(l.list(), "mayak-undo-mid returned") })
	if l.ident() != original {
		t.Errorf("identity %q", l.ident())
	}

	// tries that never end count, too: the fifth is the last, then it says failed.
	// The undo restarts the router; four tries are taken as done
	l.arm("mayak-undo-loop", "/system reboot", 600)
	l.apply("mayak-undo-loop", "/system identity set name=loop")
	l.admin(`/system scheduler set [find where name=mayak-undo-loop] comment="again 4"`)
	time.Sleep(8 * time.Second)
	l.until("back after the undo that restarts", 90*time.Second, func() bool { return l.admin(":put ok") == "ok" })
	l.login()
	l.until("no sixth try", 90*time.Second, func() bool { return strings.HasSuffix(l.list(), "mayak-undo-loop failed") })
	if on := l.admin(`:put [:len [/system scheduler find where name=mayak-undo-loop and !disabled]]`); on != "0" {
		t.Errorf("given up, and still switched on: %q", on)
	}
}
