package backup

import (
	"context"
	"testing"
	"time"

	"mayak/internal/auth"
	"mayak/internal/fleet"
)

// Queue 70: what a rule finds is remembered per backup and found anew in the
// next one; an acknowledged difference is not counted.
func TestReferenceRemembers(t *testing.T) {
	s, ctx, u := testStore(t), context.Background(), &auth.User{Role: "superadmin"}
	r1, r2 := addDevice(t, s, "r1", "ssh"), addDevice(t, s, "r2", "ssh")
	c := &Reference{Store: s}
	store := func(id int64, text string) {
		t.Helper()
		if _, _, err := s.SaveBackup(ctx, fleet.NewBackup{DeviceID: id, Text: text, SHA256: text, Size: len(text), Complete: true, Trigger: "manual", At: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	for _, r := range []fleet.ConfigRule{{Name: "telnet", Pattern: "/ip service set telnet disabled=yes", Must: true, Enabled: true}, {Name: "socks", Pattern: "/ip socks set enabled=yes", Enabled: true}} {
		if _, err := s.SaveConfigRule(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	expect := func(what string, want map[int64]int) {
		t.Helper()
		got, err := c.Differing(ctx)
		if err != nil || len(got) != len(want) || got[r1.ID] != want[r1.ID] || got[r2.ID] != want[r2.ID] {
			t.Errorf("%s: %v %v, want %v", what, got, err, want)
		}
	}
	expect("no backups", nil)
	store(r1.ID, "/ip socks\nset enabled=yes\n")
	store(r2.ID, "/ip service\nset telnet disabled=yes\n")
	expect("the first", map[int64]int{r1.ID: 2})
	// not read again: the text is spoiled, what was found stays
	if _, err := s.DB.Exec("UPDATE backups SET content=X'00'"); err != nil {
		t.Fatal(err)
	}
	expect("remembered", map[int64]int{r1.ID: 2})
	store(r1.ID, "/ip service\nset telnet disabled=yes\n/ip socks\nset enabled=yes\n")
	expect("a new backup", map[int64]int{r1.ID: 1})
	if err := s.AddAcks(ctx, fleet.AckInput{Kind: fleet.ConfigRuleKind, DeviceIDs: []int64{r1.ID}, Ref: "socks", Reason: "r", By: "t"}); err != nil {
		t.Fatal(err)
	}
	expect("acknowledged", nil)
	one, none, err := c.Compare(ctx, u, []fleet.ConfigRule{{Name: "n", Pattern: "/ip socks set enabled=yes", Must: true, Enabled: true}})
	if err != nil || len(none) != 0 || one[0].Checked != 2 || len(one[0].Deviations) != 1 || one[0].Deviations[0].ID != r2.ID {
		t.Errorf("the opposite of a rule: %+v %v %v", one, none, err)
	}
}

func TestPresetsAreRules(t *testing.T) {
	for _, p := range Presets {
		if _, err := ParsePattern(p.Pattern); err != nil {
			t.Errorf("%s: %v", p.ID, err)
		}
	}
}
