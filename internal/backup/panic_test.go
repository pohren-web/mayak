package backup

import (
	"context"
	"strings"
	"testing"

	"mayak/internal/fleet"
)

type brokenExporter struct{ calls int }

func (b *brokenExporter) Export(context.Context, fleet.Target) (string, error) {
	b.calls++
	if b.calls == 1 {
		var lines []string
		return lines[b.calls], nil // an answer Mayak did not expect
	}
	return export("gw"), nil
}

// Audit D6: an error of the program in one backup is a failed attempt of that
// device - stored and told -, and the next one runs.
func TestPanicInABackup(t *testing.T) {
	s := testStore(t)
	d := addDevice(t, s, "gw", "ssh")
	ctx := context.Background()
	var told []string
	svc := &Service{Store: s, Exporter: &brokenExporter{}, OnResult: func(_ int64, _ string, stored, _ bool, _ string, err error) {
		if err != nil {
			told = append(told, err.Error())
		}
	}}
	if _, err := svc.Now(ctx, d); err == nil || !strings.Contains(err.Error(), "internal error") {
		t.Fatalf("the broken backup: %v", err)
	}
	if n := count(t, s, "SELECT COUNT(*) FROM backup_state WHERE device_id=? AND last_error LIKE 'internal error%'", d.ID); n != 1 {
		t.Errorf("the attempt is not stored (%d)", n)
	}
	if len(told) != 1 {
		t.Errorf("told %q", told)
	}
	if res, err := svc.Now(ctx, d); err != nil || !res.Stored {
		t.Fatalf("the next one: %+v %v", res, err)
	}
}
