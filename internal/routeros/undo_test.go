package routeros

import (
	"strings"
	"testing"
)

// What a change and its undo hold reaches the router unchanged, however often
// it is quoted on the way.
func TestUndoKeepsTheText(t *testing.T) {
	text := "/ip address add comment=\"a \\\"b\\\" $c ? \u00e9\" address=192.0.2.1/24\r\n:put (\"x\\5Fy\\n\")\t#"
	if got := Literals(Quote(text)); len(got) != 1 || got[0] != text {
		t.Errorf("%q", got)
	}
	in := func(script, before string) string {
		_, rest, ok := strings.Cut(script, before)
		if l := Literals(rest); ok && len(l) > 0 {
			return l[0]
		}
		return ""
	}
	if got := in(UndoApply("mayak-undo-1", text), "[:parse "); got != text {
		t.Errorf("apply: %q", got)
	}
	arm := UndoArm("mayak-undo-1", text, 120)
	found := false
	for _, l := range Literals(arm) {
		found = found || in(l, "[:parse ") == text
	}
	if !found {
		t.Errorf("arm does not carry the undo: %s", arm)
	}
}

func TestUndoAnswers(t *testing.T) {
	for out, want := range map[string]UndoState{"state\r\n": UndoGone, "state applied\r\n": UndoApplied, "state try 2 at 65\r\n": UndoBusy, "state again 1": UndoBusy, "state now": UndoBusy, "state now *6A": UndoBusy, "state armed *6A": UndoArmed, "state armed": UndoArmed, "state returned": UndoReturned} {
		if got, ok := ParseUndoState(out); !ok || got != want {
			t.Errorf("%q: %q %v", out, got, ok)
		}
	}
	for _, out := range []string{"", "ok", "state by hand"} {
		if got, ok := ParseUndoState(out); ok {
			t.Errorf("%q read as %q", out, got)
		}
	}
	if a, d, ok := ParseUndoArmed("x\r\narmed 37 97\r\n"); !ok || a != 37 || d != 97 {
		t.Error(a, d, ok)
	}
	for _, out := range []string{"", "armed", "armed 5 5", "armed 9 x", "the router does not run its scheduler (:error; line 9)"} {
		if _, _, ok := ParseUndoArmed(out); ok {
			t.Errorf("%q read as armed", out)
		}
	}
	// as a CHR 7.24.4 prints what it parsed
	c, u := ParseProblems("(evl /system/identity/setname=x)\r\n" + undoBetween + "\r\n(<%% bad command name bla (line 1 column 1) bla;bla)\r\n")
	if c != "" || u != "bad command name bla (line 1 column 1)" {
		t.Errorf("%q %q", c, u)
	}
	for out, want := range map[string]string{"syntax error (line 1 column 7)": "syntax error (line 1 column 7)", "expected closing brace (line 1 column 21)": "expected closing brace (line 1 column 21)",
		"(evl bad parameter such (line 1 column 9) /nothing)": "bad parameter such (line 1 column 9)"} {
		if c, _ := ParseProblems(out); !strings.HasSuffix(c, want) {
			t.Errorf("%q: %q", out, c)
		}
	}
}
