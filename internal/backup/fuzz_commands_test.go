package backup

// Fuzz tests of the exports read command by command (queue 132): what
// changed, the reference configuration, the router's own DNS.

import (
	"testing"

	"mayak/internal/poller"
)

func FuzzCommands(f *testing.F) {
	f.Add(exportA, "/ip dns set allow-remote-requests=yes\n/ip firewall filter add chain=input action=drop in-interface=\"a \\\"b\" \\\n    comment=x\n", "/ip service set * disabled=yes")
	f.Add("/a\nadd a=\"\\", "/a\nset [ find a=[ b", "\"")
	f.Add("add\n/\n\\\n", "/ip\nset", "***a*b*c*")
	f.Fuzz(func(t *testing.T, a, b, typed string) {
		if len(a)+len(b) > 1<<15 {
			return
		}
		for _, c := range Changes(a, a) {
			t.Fatalf("an export compared with itself changed: %+v", c)
		}
		Changes(a, b)
		list := Statements(b)
		p, err := ParsePattern(typed)
		for _, st := range list {
			ParseCommand(st.Text)
			if err == nil {
				p.Match(st)
			}
		}
		if err == nil {
			find(p, list)
		}
		Find(b, typed, 20)
		poller.DNSExposure(nil, inputTables(list))
	})
}
