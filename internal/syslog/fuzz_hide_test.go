package syslog

import (
	"strings"
	"testing"
)

// FuzzHideScripts (queue 176): whatever stands in a script, however the line
// about it is cut, nothing of it is kept; a line about anything else stays.
func FuzzHideScripts(f *testing.F) {
	for _, s := range []string{`:local p "x"`, `a\`, `" name=y source="`, `)`, "\n", `on-event=`, `source=[not kept]`, "ü"} {
		f.Add(s, 0)
		f.Add(s, 7)
	}
	escape := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`, "\r", `\r`)
	f.Fuzz(func(t *testing.T, text string, cut int) {
		const mark = "MARKER7731"
		for _, key := range []string{"source", "on-event"} {
			line := `new script added by a@192.0.2.1 (*1 = /system script add name=x ` + key + `="` + escape.Replace(text) + mark + escape.Replace(text) + mark + `" policy="")`
			if cut > 0 && cut < len(line) {
				line = line[:len(line)-cut]
			}
			if got := hideScripts(line); strings.Contains(got, mark) || !strings.HasPrefix(got, "new script added by a@192.0.2.1 (*1 = /system script add name=x "+key+"=") {
				if strings.Contains(line, key+"=") {
					t.Fatalf("%q -> %q", line, got)
				}
			}
		}
		if !scriptChange.MatchString(text) && hideScripts(text) != text {
			t.Fatalf("%q was changed", text)
		}
	})
}
