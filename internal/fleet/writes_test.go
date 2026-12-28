package fleet

import (
	"context"
	"strings"
	"testing"
)

func marked(t *testing.T, s *Store, id int64) bool {
	t.Helper()
	on, err := s.WriteAllowed(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return on
}

// Queue 138: a new device is not marked, whoever adds or copies it.
func TestNoRouterIsMarkedByDefault(t *testing.T) {
	s, ctx := testStore(t), context.Background()
	id := addDevice(t, s, "r1", func(in *DeviceInput) { in.Source, in.Signed = true, true })
	if marked(t, s, id) {
		t.Fatal("a new device is marked for writing")
	}
	if err := s.SetWriteAllowed(ctx, []int64{id}, true); err != nil || !marked(t, s, id) {
		t.Fatalf("not marked: %v", err)
	}
	dup, err := s.DuplicateDevice(ctx, id, "r1-copy", "10.9.0.2", true)
	if err != nil {
		t.Fatal(err)
	}
	if marked(t, s, dup) {
		t.Fatal("the copy took the mark along")
	}
	if on, err := s.WriteAllowed(ctx, 999); on || err != nil {
		t.Fatalf("a device that is not there: %v %v", on, err)
	}
	if m, of, err := s.WritesMarked(ctx); err != nil || m != 1 || of != 2 {
		t.Fatalf("%d of %d, %v", m, of, err)
	}
}

// Queue 138: the first start after migration 0095 settles the devices that
// were there before, once, and says so in the activity log. With writing on it
// marks only those Mayak was used to write to: an installation that only read
// and is updated with writing allowed in the same step must not have its whole
// fleet marked (write-path audit A4).
func TestDecideWritesOnce(t *testing.T) {
	for _, readOnly := range []bool{false, true} {
		s, ctx := testStore(t), context.Background()
		only := addDevice(t, s, "only read", nil)
		snmp := addDevice(t, s, "snmp", func(in *DeviceInput) { in.Method = str("snmp") })
		sent, held, blocks, blocked, planned, cancelled := addDevice(t, s, "sent", nil), addDevice(t, s, "held", nil), addDevice(t, s, "blocks", nil),
			addDevice(t, s, "blocked", nil), addDevice(t, s, "planned", nil), addDevice(t, s, "cancelled", nil)
		if _, decided, err := s.DecideWrites(ctx, readOnly); decided || err != nil {
			t.Fatalf("a database that began with the mark: decided %v, %v", decided, err)
		}
		if _, err := s.DB.Exec("INSERT INTO users (id, username, password_hash, role) VALUES (7, 'ops', 'x', 'operator')"); err != nil {
			t.Fatal(err)
		}
		run, err := s.CreateRun(ctx, RunSpec{UserID: 7, Username: "ops", Command: ":put ok", StopAfter: 1}, []Target{{ID: sent, Name: "sent"}, {ID: snmp, Name: "snmp"}, {ID: held, Name: "held"}})
		if err != nil {
			t.Fatal(err)
		}
		for seq := range 2 {
			if err := s.FinishResult(ctx, run, seq, "ok", "", ""); err != nil {
				t.Fatal(err)
			}
		}
		if err := s.EndRun(ctx, run, "stopped", "enough"); err != nil {
			t.Fatal(err)
		}
		if err := s.SetIDSBlock(ctx, []int64{blocks}, true); err != nil {
			t.Fatal(err)
		}
		if err := s.SaveBlockRows(ctx, []BlockRow{{IP: "203.0.113.5", DeviceID: blocked, Action: "block", At: 1}}); err != nil {
			t.Fatal(err)
		}
		for id, status := range map[int64]string{planned: "pending", cancelled: "cancelled"} {
			x, err := s.CreateUpgradeSchedule(ctx, UpgradeSchedule{Username: "ops", RunAt: 1, StopAfter: 1, Plan: []ScheduleItem{{DeviceID: id, Name: "x", From: "7.23.5", To: "7.24.4", Channel: "stable"}}})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.DB.Exec("UPDATE upgrade_schedules SET status=? WHERE id=?", status, x); err != nil {
				t.Fatal(err)
			}
		}
		if err := s.SetSetting(ctx, decideWrites, "1"); err != nil { // as the migration leaves it
			t.Fatal(err)
		}
		n, decided, err := s.DecideWrites(ctx, readOnly)
		if want := map[bool]int{false: 4, true: 0}[readOnly]; err != nil || !decided || n != want {
			t.Fatalf("read-only %v: n %d decided %v err %v", readOnly, n, decided, err)
		}
		for id, was := range map[int64]bool{only: false, snmp: false, held: false, cancelled: false, sent: true, blocks: true, blocked: true, planned: true} {
			if marked(t, s, id) != (was && !readOnly) {
				t.Fatalf("read-only %v: device %d marked %v", readOnly, id, marked(t, s, id))
			}
		}
		var detail string
		if err := s.DB.QueryRow("SELECT detail FROM activity WHERE action='write-allowed'").Scan(&detail); err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(detail, "read-only") != readOnly || !readOnly && !strings.Contains(detail, "marked 4 of 7") {
			t.Fatalf("read-only %v: %q", readOnly, detail)
		}
		later := addDevice(t, s, "later", nil)
		if _, again, err := s.DecideWrites(ctx, false); again || err != nil || marked(t, s, later) {
			t.Fatalf("decided twice: %v %v", again, err)
		}
	}
}

// Queue 138: the mark stays with the router it was given to.
func TestTheMarkDoesNotMoveToAnotherRouter(t *testing.T) {
	s, ctx := testStore(t), context.Background()
	id := addDevice(t, s, "r1", nil)
	set := func() {
		t.Helper()
		if err := s.SetWriteAllowed(ctx, []int64{id}, true); err != nil {
			t.Fatal(err)
		}
	}
	edit := func(host string, signed bool) {
		t.Helper()
		if err := s.UpdateDevice(ctx, id, DeviceInput{Name: str("r1"), Host: str(host), Signed: signed}); err != nil {
			t.Fatal(err)
		}
	}
	set()
	edit("10.9.0.1", false)
	if !marked(t, s, id) {
		t.Fatal("an edit that moves nothing took the mark off")
	}
	edit("10.9.0.7", true)
	if !marked(t, s, id) {
		t.Fatal("a signed-in admin moved the device: their word")
	}
	edit("10.9.0.8", false)
	if marked(t, s, id) {
		t.Fatal("an API key led the writes to another address")
	}

	record(t, s, id, online("HGB0001", "AAAA-1111"))
	set()
	record(t, s, id, online("HGB0002", "BBBB-2222"))
	if err := s.AcceptIdentity(ctx, id, Identity{Serial: "HGB0002", SoftwareID: "BBBB-2222"}, true); err != nil {
		t.Fatal(err)
	}
	if marked(t, s, id) {
		t.Fatal("another router was accepted and is written to at once")
	}

	// a new key alone: the serial number is not read yet, so nobody knows whether
	// it is the marked router (write-path audit A5)
	set()
	if _, err := s.DB.Exec("UPDATE devices SET status='key-changed', pending_identity=? WHERE id=?", `{"sshHostKey":"SHA256:new"}`, id); err != nil {
		t.Fatal(err)
	}
	if err := s.AcceptIdentity(ctx, id, Identity{SSHHostKey: "SHA256:new"}, true); err != nil {
		t.Fatal(err)
	}
	if marked(t, s, id) {
		t.Fatal("a new key was accepted and the router is written to before anybody knows which it is")
	}
}
