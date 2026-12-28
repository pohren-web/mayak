package backup

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"mayak/internal/fleet"
	"mayak/internal/secret"
	"mayak/internal/store"
)

func testStore(t *testing.T) *fleet.Store {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "mayak.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	box, _ := secret.New(make([]byte, 32))
	return &fleet.Store{DB: db, Box: box, DefaultSSHPort: 22, DefaultAPIPort: 443}
}

type fakeExporter struct {
	text  atomic.Value // string
	calls atomic.Int32
}

func (f *fakeExporter) Export(context.Context, fleet.Target) (string, error) {
	f.calls.Add(1)
	return f.text.Load().(string), nil
}

func export(identity string) string {
	return "# " + time.Now().UTC().Format("2006-01-02 15:04:05") + " by RouterOS 7.24.4\n# software id = AB12-CD34\n#\n/system identity\nset name=" + identity + "\n"
}

func addDevice(t *testing.T, s *fleet.Store, name, method string) fleet.Target {
	t.Helper()
	n, h := name, "10.9.0.1"
	in := fleet.DeviceInput{Name: &n, Host: &h, Method: &method}
	id, err := s.CreateDevice(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	d, _ := s.GetDevice(context.Background(), nil, id)
	return fleet.TargetOf(d)
}

func count(t *testing.T, s *fleet.Store, q string, args ...any) int {
	t.Helper()
	var n int
	if err := s.DB.QueryRow(q, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestLastSlotAndHealth(t *testing.T) {
	at := func(v string) time.Time { tm, _ := time.Parse(time.DateTime, v); return tm }
	daily := fleet.Schedule{IntervalHours: 24, StartMinute: 180}
	if got := LastSlot(at("2026-09-27 10:00:00"), daily); !got.Equal(at("2026-09-27 03:00:00")) {
		t.Errorf("daily 03:00 at 10:00: %v", got)
	}
	if got := LastSlot(at("2026-09-27 02:59:00"), daily); !got.Equal(at("2026-09-26 03:00:00")) {
		t.Errorf("daily 03:00 at 02:59: %v", got)
	}
	twice := fleet.Schedule{IntervalHours: 12, StartMinute: 60}
	if got := LastSlot(at("2026-09-27 12:30:00"), twice); !got.Equal(at("2026-09-27 01:00:00")) {
		t.Errorf("12 h from 01:00 at 12:30: %v", got)
	}
	if got := LastSlot(at("2026-09-27 13:00:00"), twice); !got.Equal(at("2026-09-27 13:00:00")) {
		t.Errorf("12 h from 01:00 at 13:00: %v", got)
	}

	now := at("2026-09-27 10:00:00")
	ms := func(v string) *int64 { x := at(v).UnixMilli(); return &x }
	good := &fleet.BackupMeta{Complete: true}
	row := fleet.BackupRow{Enabled: true, Method: "ssh", Latest: good, LastGood: ms("2026-09-27 03:01:00")}
	for _, c := range []struct {
		name string
		row  fleet.BackupRow
		sc   bool
		want string
	}{
		{"fresh", row, true, "ok"},
		{"one slot missed", fleet.BackupRow{Enabled: true, Method: "ssh", Latest: good, LastGood: ms("2026-09-26 03:01:00")}, true, "ok"},
		{"two slots missed", fleet.BackupRow{Enabled: true, Method: "ssh", Latest: good, LastGood: ms("2026-09-25 03:01:00")}, true, "overdue"},
		{"never", fleet.BackupRow{Enabled: true, Method: "ssh"}, true, "none"},
		{"latest incomplete", fleet.BackupRow{Enabled: true, Method: "ssh", Latest: &fleet.BackupMeta{}, LastGood: ms("2026-09-27 03:01:00")}, true, "incomplete"},
		{"no schedule", row, false, "unscheduled"},
		{"snmp only", fleet.BackupRow{Enabled: true, Method: "snmp"}, true, "excluded"},
		{"disabled", fleet.BackupRow{Method: "ssh"}, true, "excluded"},
	} {
		if got := Health(c.row, daily, c.sc, now); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
}

func TestBackupDedupePruneMirror(t *testing.T) {
	s, ctx := testStore(t), context.Background()
	dev := addDevice(t, s, "gw/1", "ssh")
	ex := &fakeExporter{}
	svc := &Service{Store: s, Exporter: ex, MirrorDir: filepath.Join(t.TempDir(), "exports"), Mirror: func() bool { return true }}
	keep := 1
	sc := &fleet.Schedule{IntervalHours: 24, KeepCount: &keep}

	ex.text.Store(export("gw"))
	r1, err := svc.backup(ctx, dev, "manual", sc)
	if err != nil || !r1.Stored || !r1.Complete {
		t.Fatalf("first: %+v %v", r1, err)
	}
	time.Sleep(1100 * time.Millisecond) // a later export: another time line
	ex.text.Store(export("gw"))
	r2, _ := svc.backup(ctx, dev, "schedule", sc)
	if r2.Stored || r2.BackupID != r1.BackupID {
		t.Fatalf("unchanged configuration stored again: %+v", r2)
	}
	ex.text.Store(export("gw-renamed"))
	r3, _ := svc.backup(ctx, dev, "schedule", sc)
	if !r3.Stored {
		t.Fatal("a change was not stored")
	}
	if n := count(t, s, "SELECT COUNT(*) FROM backups WHERE device_id=?", dev.ID); n != 1 {
		t.Fatalf("keep 1: %d backups", n)
	}
	mirrored, err := os.ReadFile(filepath.Join(svc.MirrorDir, "_unassigned", "gw_1.rsc"))
	if err != nil || !strings.Contains(string(mirrored), "set name=gw-renamed") {
		t.Fatalf("mirror file: %q %v", mirrored, err)
	}

	// an incomplete export is kept, but the newest complete one is never pruned
	ex.text.Store("/system identity\nset name=cut-off\n")
	r4, _ := svc.backup(ctx, dev, "schedule", sc)
	if !r4.Stored || r4.Complete {
		t.Fatalf("incomplete export: %+v", r4)
	}
	if n := count(t, s, "SELECT COUNT(*) FROM backups WHERE device_id=? AND complete=1", dev.ID); n != 1 {
		t.Fatalf("the newest complete backup was pruned (%d left)", n)
	}
	if b, _ := os.ReadFile(filepath.Join(svc.MirrorDir, "_unassigned", "gw_1.rsc")); strings.Contains(string(b), "cut-off") {
		t.Fatal("an incomplete export overwrote the mirror")
	}
	var lastErr string
	s.DB.QueryRow("SELECT COALESCE(last_error, '') FROM backup_state WHERE device_id=?", dev.ID).Scan(&lastErr)
	if !strings.Contains(lastErr, "incomplete") {
		t.Fatalf("state error %q", lastErr)
	}
}

func TestScheduledOncePerSlot(t *testing.T) {
	s, ctx := testStore(t), context.Background()
	ssh := addDevice(t, s, "ssh-dev", "ssh")
	addDevice(t, s, "snmp-dev", "snmp")
	ex := &fakeExporter{}
	ex.text.Store(export("x"))
	svc := &Service{Store: s, Exporter: ex}
	svc.init()
	if err := s.SetSchedule(ctx, fleet.Schedule{Scope: "global", IntervalHours: 1}); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	svc.startDue(ctx, &wg)
	wg.Wait()
	svc.startDue(ctx, &wg)
	wg.Wait()
	if n := ex.calls.Load(); n != 1 {
		t.Fatalf("%d exports for one slot and one SSH device (SNMP skipped), want 1", n)
	}
	if n := count(t, s, "SELECT COUNT(*) FROM backups WHERE device_id=?", ssh.ID); n != 1 {
		t.Fatalf("%d backups", n)
	}
	// a device's own "none" beats the global schedule
	s.SetSchedule(ctx, fleet.Schedule{Scope: "device", RefID: ssh.ID, IntervalHours: 0})
	s.DB.Exec("DELETE FROM backup_state")
	svc.startDue(ctx, &wg)
	wg.Wait()
	if n := ex.calls.Load(); n != 1 {
		t.Fatal("a device with its own 'no backups' schedule was backed up")
	}
}

func TestRecheckOncePerVersion(t *testing.T) {
	s, ctx := testStore(t), context.Background()
	dev := addDevice(t, s, "r", "ssh")
	// stored as complete by an older version, although a menu failed
	text := export("r") + "#error exporting \"/ip/ipsec/policy\" (timeout)\n"
	s.SaveBackup(ctx, fleet.NewBackup{DeviceID: dev.ID, Text: text, SHA256: "x", Size: len(text), Complete: true, Trigger: "manual", At: time.Now()})
	svc := &Service{Store: s}
	svc.Recheck(ctx, "0.6.0")
	if n := count(t, s, "SELECT COUNT(*) FROM backups WHERE complete=0 AND problem LIKE '%could not export%'"); n != 1 {
		t.Fatal("re-check did not mark the incomplete export")
	}
	s.DB.Exec("UPDATE backups SET complete=1")
	svc.Recheck(ctx, "0.6.0") // same version: nothing to do
	if n := count(t, s, "SELECT COUNT(*) FROM backups WHERE complete=1"); n != 1 {
		t.Fatal("re-checked again for the same version")
	}
}

// Audit D14: devices whose names come to the same file each keep their own.
func TestMirrorNamesDoNotCollide(t *testing.T) {
	s, ctx := testStore(t), context.Background()
	svc := &Service{Store: s, Exporter: &fakeExporter{}, MirrorDir: filepath.Join(t.TempDir(), "exports"), Mirror: func() bool { return true }}
	devs := []fleet.Target{addDevice(t, s, "gw/1", "ssh"), addDevice(t, s, "GW_1", "ssh"), addDevice(t, s, "other", "ssh")}
	for _, d := range devs {
		ex := &fakeExporter{}
		ex.text.Store(export("of-" + d.Name))
		svc.Exporter = ex
		if r, err := svc.backup(ctx, d, "manual", nil); err != nil || !r.Stored {
			t.Fatalf("%s: %+v %v", d.Name, r, err)
		}
	}
	for i, file := range []string{fmt.Sprintf("gw_1_id%d.rsc", devs[0].ID), fmt.Sprintf("GW_1_id%d.rsc", devs[1].ID), "other.rsc"} {
		b, err := os.ReadFile(filepath.Join(svc.MirrorDir, "_unassigned", file))
		if err != nil || !strings.Contains(string(b), "set name=of-"+devs[i].Name) {
			t.Errorf("%s: %q %v", file, b, err)
		}
	}
	site := func(v string) *string { return &v }
	names := FileNames([]fleet.DeviceName{{ID: 5, Name: "gw", Site: site("A:1")}, {ID: 12, Name: "gw", Site: site("a_1")}, {ID: 7, Name: "gw_id12", Site: site("A_1")}, {ID: 8, Name: "gw"}})
	seen := map[string]bool{}
	for id, n := range names {
		if seen[strings.ToLower(n)] {
			t.Errorf("%d: %s twice in %v", id, n, names)
		}
		seen[strings.ToLower(n)] = true
	}
	if names[7] != "A_1/gw_id12" || names[8] != "_unassigned/gw" {
		t.Errorf("names that collide with nothing changed: %v", names)
	}
}

// Queue 53: a backup that differs from the complete one before is told with
// the numbers of lines; the first one, an unchanged one, an incomplete one
// and another RouterOS alone are not.
func TestChangeIsTold(t *testing.T) {
	st := testStore(t)
	d := addDevice(t, st, "gw", "ssh")
	ex := &fakeExporter{}
	var told []Change
	s := &Service{Store: st, Exporter: ex, OnChange: func(id int64, trigger string, c Change) {
		if id != d.ID || trigger != "manual" {
			t.Errorf("device %d, %s", id, trigger)
		}
		told = append(told, c)
	}}
	take := func(text string) int64 {
		t.Helper()
		ex.text.Store(text)
		r, err := s.Now(context.Background(), d)
		if err != nil {
			t.Fatal(err)
		}
		return r.BackupID
	}
	first := take(export("a"))
	take(export("a"))
	if len(told) != 0 {
		t.Fatalf("nothing changed: %+v", told)
	}
	take("")
	second := take(export("b") + "/ip dns\nset servers=192.0.2.53\n")
	if len(told) != 1 || told[0].Added != 3 || told[0].Removed != 1 || told[0].PreviousID != first || told[0].BackupID != second || told[0].Since.IsZero() {
		t.Fatalf("told %+v (first %d, second %d)", told, first, second)
	}
	take(strings.Replace(export("b"), "#\n", "#\n# model = RB5009\n", 1) + "/ip dns\nset servers=192.0.2.53\n")
	if len(told) != 1 {
		t.Fatalf("only comments changed: %+v", told)
	}
}
