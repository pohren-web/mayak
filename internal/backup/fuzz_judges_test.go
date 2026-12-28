package backup

// Fuzz test of what judges the backups for the pages (queue 176): old VPN,
// IPv6, advice, missed uplinks, important changes.

import (
	"strings"
	"testing"

	"mayak/internal/fleet"
	"mayak/internal/poller"
)

func FuzzJudges(f *testing.F) {
	f.Add(exportA, tidy)
	f.Add(tidy+"/ppp secret\nadd name=a\n", tidy+"/ppp secret\nadd name=\"a\\\"\n/system script\nadd name=x source=\"/ppp secret\\r\\nadd\"\n")
	f.Add("/ip service\nset ssh address=1,::/0,1.2.3.4/33 port=99999999999999999999\n", "/ip service\nset \"\" disabled=no\nset ssh address=,\n")
	f.Add("/ip route\nadd gateway=%,ether1%,1.2.3.4%ether1\n/ip dhcp-client\nadd\n", "/ipv6 firewall filter\nadd chain=input action=drop in-interface-list=!\n")
	f.Fuzz(func(t *testing.T, a, b string) {
		if len(a)+len(b) > 1<<15 {
			return
		}
		if n := NotableChanges(a, a); len(n) != 0 {
			t.Fatalf("nothing changed, and yet: %+v", n)
		}
		lines := strings.Count(b, "\n") + 1
		for _, n := range NotableChanges(a, b) {
			if n.Kind == "" || n.Line < 0 || n.Line > lines {
				t.Fatalf("%+v of %d lines", n, lines)
			}
		}
		commands := Statements(b)
		tables := inputTables(commands)
		for _, ups := range [][]string{nil, {"ether1"}} {
			for _, v := range oldVPN(commands, ups, tables) {
				if v.Verdict == "" || v.Users < 0 {
					t.Fatalf("%+v", v)
				}
			}
			if o := over6(commands, ups, poller.KindsTable(nil), false); o != nil && (len(o.Services) == 0 || o.Verdict == "" || o.Verdict == "closed") {
				t.Fatalf("%+v", o)
			}
			for _, x := range advise(commands, ups, tables) {
				// a command is pasted into a router: nothing of the export may be in it
				for _, l := range strings.Split(x.Command, "\n") {
					if !strings.HasPrefix(l, "/") || strings.ContainsAny(l, "\"\\;$[") && !strings.Contains(l, "[find default=yes]") {
						t.Fatalf("%s: %q", x.ID, x.Command)
					}
				}
			}
			missed([]fleet.IfaceSnap{{Name: "ether1", Type: "ether", Addresses: []string{a, "192.0.2.1/24"}}}, ways(commands), nil, len(ups) > 0)
		}
	})
}
