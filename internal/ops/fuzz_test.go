package ops

// Fuzz test of the filter language (overnight fuzzing,
// the review of 2026-12-17): typed in by a user, matched against
// what routers report.

import (
	"strings"
	"testing"

	"mayak/internal/fleet"
)

// FuzzFilter: ParseFilter and Match never panic, an empty filter matches
// every device, and "-key:value" matches exactly the devices "key:value"
// does not.
func FuzzFilter(f *testing.F) {
	for _, s := range []string{"name:hq", "ros:>=7.23 tag:core", "-tag:core", `site:"Main office"`, "status:behind", "status:fw-behind",
		"role:ap", "model:/^CRS/", "name:/(/", "ros:7", "fw:<7.24", "channel:stable", "hq", `"a b`, "unknown:x", "-name:", "status:/off/"} {
		f.Add(s, "hq-core", "10.0.0.1", "7.24.4", "7.15.2", "7.24.4", "core", "online", "7.24.5")
	}
	f.Fuzz(func(t *testing.T, filter, name, host, ros, fw, fwUp, tag, status, latest string) {
		d := &fleet.Device{Name: name, Host: host, Board: &tag, RouterOS: &ros, FirmwareCurrent: &fw, FirmwareUpgrade: &fwUp,
			Channel: &status, Tags: []string{tag}, Role: tag, Status: status, UpdateLatest: &latest, UpdateCheckedAt: &host}
		x := Facts{Site: host, Latest: latest}
		flt, err := ParseFilter(filter)
		if err != nil {
			return
		}
		got := flt.Match(d, x)
		if flt.Empty() && !got {
			t.Fatalf("an empty filter %q left a device out", filter)
		}
		if len(flt.terms) == 1 && flt.terms[0].key != "" && !flt.terms[0].not && !strings.HasPrefix(filter, "-") {
			neg, err := ParseFilter("-" + filter)
			if err != nil || len(neg.terms) != 1 {
				return
			}
			if neg.terms[0].not && neg.Match(d, x) == got {
				t.Fatalf("%q and its negation both say %v", filter, got)
			}
		}
	})
}
