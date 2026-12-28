package routeros

import (
	"regexp"
	"testing"
)

// Queue 140: the script runs on routers Mayak may not write to: every command in
// it finds, gets or checks a route, also inside the text it parses.
func TestVLANReadOnlyReads(t *testing.T) {
	s := VLANRead("ssh")
	n := 0
	for _, m := range regexp.MustCompile(`/[a-z]+(?: [a-z-]+)*`).FindAllString(s, -1) {
		n++
		if !regexp.MustCompile(` (find|get|check|find where(?: .*)?)$|/ip route check|^/interface (?:bridge|bridge port|bridge vlan|vlan)?$`).MatchString(m) {
			t.Errorf("%q", m)
		}
	}
	if n < 20 {
		t.Fatalf("only %d commands found: the scan is broken", n)
	}
	if bad := regexp.MustCompile(`\b(set|add|remove|disable|enable|move|reset|reboot|execute|import|fetch|run|edit|unset|comment)\b`).FindAllString(regexp.MustCompile(`:set o|:local \w+`).ReplaceAllString(s, ""), -1); len(bad) > 0 {
		t.Errorf("words that write: %q", bad)
	}
}
