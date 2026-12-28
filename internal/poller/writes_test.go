package poller

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// Writes audit (queue 75, the review of 2026-12-22): the
// list of every place that can write to a router is complete. A new one is
// added here together with the review: role, site, confirmation, activity
// log, safety stop, a test on the CHR.
func TestEveryWayToWriteIsListed(t *testing.T) {
	posts, execs := map[string]int{}, map[string]int{}
	post := regexp.MustCompile(`http\.Method(Post|Put|Patch|Delete)\b|"(POST|PUT|PATCH|DELETE)"`)
	exec := regexp.MustCompile(`\b(\w+)\.Exec\(`) // whatever it is called; the database has ExecContext or is named below
	err := filepath.WalkDir("..", func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return err
		}
		src, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		name := filepath.ToSlash(strings.TrimPrefix(p, ".."+string(filepath.Separator)))
		for _, m := range exec.FindAllSubmatch(src, -1) {
			if v := string(m[1]); v != "DB" && v != "db" && v != "tx" && v != "conn" {
				execs[name]++
			}
		}
		if dir, _, _ := strings.Cut(name, "/"); slices.Contains([]string{"routeros", "poller", "backup", "ids", "ops", "scan"}, dir) {
			if n := len(post.FindAll(src, -1)); n > 0 {
				posts[name] = n
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// /rest/execute is the write; /ping and .../monitor only read
	same(t, "requests to a router that are no GET", posts, map[string]int{"routeros/exec.go": 1, "routeros/ping.go": 1, "routeros/rest.go": 1})
	same(t, "callers of poller.Executor", execs, map[string]int{
		"api/actions.go":  6, // reboot, update check, IP service + its reading back, channel + its reading back
		"api/leases.go":   1, // a static DHCP lease: made, changed, deleted
		"api/wgclient.go": 1, // a WireGuard peer
		"api/wgedit.go":   1, // a peer switched off, on, changed, deleted; what may cut Mayak off goes through ops.Guarded
		"ids/block.go":    1, // block, release
		"ops/runner.go":   1, // bulk commands and templates
		"ops/undo.go":     1, // a change under an undo timer: the timer, the change, its confirmation (ADR-0013)
		"ops/upgrade.go":  5, // device-mode read, update check, install, version read, update status read
		"poller/exec.go":  2, // Reachable: `:put ok`; Gate, which passes on what the others send
		"vlan/apply.go":   1, // reading for a VLAN plan; the plan itself goes through ops.Guarded. Nothing calls it: the page (queue 140) only shows plans, through poller.VLANReader
	})
}

func same(t *testing.T, what string, got, want map[string]int) {
	t.Helper()
	for k, n := range got {
		if want[k] != n {
			t.Errorf("%s: %s has %d, the list says %d", what, k, n, want[k])
		}
	}
	for k := range want {
		if got[k] == 0 {
			t.Errorf("%s: %s has none any more", what, k)
		}
	}
}
