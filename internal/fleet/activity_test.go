package fleet

import (
	"context"
	"testing"
)

// REVIEW S1: an action on a router is logged even when the HTTP request that
// asked for it is gone (closed tab, proxy timeout) - the caller's context is
// already cancelled when the entry is written.
func TestLogDoesNotDependOnTheCallersContext(t *testing.T) {
	s := testStore(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s.Log(ctx, nil, "device-reboot", "r1", "rebooting")
	var n int
	if err := s.DB.QueryRow("SELECT COUNT(*) FROM activity WHERE action='device-reboot' AND target='r1'").Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("%d entries after a cancelled request, want 1", n)
	}
}

// The same with sites: the entry and its sites are written in one go.
func TestLogAtDoesNotDependOnTheCallersContext(t *testing.T) {
	s := testStore(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	site := int64(3)
	s.LogAt(ctx, nil, At(&site), "device-reboot", "r1", "rebooting")
	var n int
	if err := s.DB.QueryRow("SELECT COUNT(*) FROM activity a JOIN activity_sites x ON x.activity_id = a.id WHERE a.action='device-reboot' AND x.site_id=3").Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("%d entries with their site after a cancelled request, want 1", n)
	}
}
