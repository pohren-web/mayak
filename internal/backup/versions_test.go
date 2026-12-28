package backup

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"mayak/internal/poller"
)

// The same settings as RouterOS 7.24.4 and 7.25.3 export them, taken from a
// CHR (test/chr/export-versions.test.js).
func settingsOf(t *testing.T, version string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "test", "fixtures", "routeros", version, "export-settings.rsc"))
	if err != nil {
		t.Fatal(err)
	}
	return strings.ReplaceAll(string(b), "\r\n", "\n")
}

// Queue 175: an upgrade of RouterOS writes the export in another order and
// other words; that is no change of the settings.
func TestAnUpgradeIsNoImportantChange(t *testing.T) {
	old, now := settingsOf(t, "7.24.4"), settingsOf(t, "7.25.3")
	for name, c := range map[string][2]string{"up": {old, now}, "down": {now, old}} {
		if n := NotableChanges(c[0], c[1]); len(n) != 0 {
			t.Errorf("%s: %+v", name, n)
		}
	}
	// and what does change is still seen across the versions
	changed := strings.Replace(strings.Replace(now, "set telnet disabled=yes\n", "", 1), "available-from=192.0.2.0/24,198.51.100.7/32", "available-from=192.0.2.0/24,198.51.100.0/24", 1)
	got := []string{}
	for _, n := range NotableChanges(old, changed) {
		got = append(got, n.Kind+" "+n.Name)
	}
	if want := []string{"service-on telnet", "service-wider winbox"}; !slices.Equal(got, want) {
		t.Errorf("%v, want %v", got, want)
	}
}

// What the judges make of a real export: Winbox is limited to addresses in
// it, SSH says 0.0.0.0/0, which is everybody over IPv4 and nobody over IPv6.
func TestJudgesOfARealExport(t *testing.T) {
	for _, version := range []string{"7.24.4", "7.25.3"} {
		commands := Statements(settingsOf(t, version))
		tables, ups := inputTables(commands), []string{"ether1"}
		s := servicesOf(commands)
		if w := s["winbox"]; !w.on || !slices.Equal(w.from, []string{"192.0.2.0/24", "198.51.100.7/32"}) || s["telnet"].on || s["ftp"].on || s["api"].on || !s["www-ssl"].on {
			t.Errorf("%s: services %+v", version, s)
		}
		ids := map[string][]string{}
		for _, a := range advise(commands, ups, tables) {
			ids[a.ID] = a.Names
		}
		if any, ok := ids["services-any"]; !ok || slices.Contains(any, "winbox") || !slices.Contains(any, "ssh") {
			t.Errorf("%s: open to any address: %v", version, any)
		}
		for _, want := range []string{"service-www", "socks", "proxy", "bandwidth-server"} {
			if _, ok := ids[want]; !ok {
				t.Errorf("%s: no advice %s in %v", version, want, ids)
			}
		}
		var six []string
		if o := over6(commands, ups, poller.KindsTable(nil), false); o != nil {
			for _, x := range o.Services {
				six = append(six, x.Name)
			}
		}
		if slices.Contains(six, "winbox") || slices.Contains(six, "ssh") || !slices.Contains(six, "www-ssl") || !slices.Contains(six, "dns") {
			t.Errorf("%s: over IPv6 %v", version, six)
		}
		var vpn []string
		for _, v := range oldVPN(commands, ups, tables) {
			vpn = append(vpn, v.Problem)
		}
		if !slices.Equal(vpn, []string{"pptp"}) { // L2TP requires IPsec there
			t.Errorf("%s: old VPN %v", version, vpn)
		}
	}
}
