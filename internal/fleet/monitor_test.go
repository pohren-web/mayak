package fleet

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"mayak/internal/secret"
	"mayak/internal/store"
)

func testStore(t *testing.T) *Store {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "mayak.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	box, err := secret.New(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	return &Store{DB: db, Box: box, DefaultSSHPort: 22, DefaultAPIPort: 443}
}

func str(s string) *string { return &s }

func addDevice(t *testing.T, s *Store, name string, extra func(*DeviceInput)) int64 {
	t.Helper()
	in := DeviceInput{Name: str(name), Host: str("10.9.0.1")}
	if extra != nil {
		extra(&in)
	}
	id, err := s.CreateDevice(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func targetOf(t *testing.T, s *Store, id int64) Target {
	t.Helper()
	ts, err := s.PollTargets(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range ts {
		if x.ID == id {
			return x
		}
	}
	t.Fatalf("device %d is not a poll target", id)
	return Target{}
}

func device(t *testing.T, s *Store, id int64) *Device {
	t.Helper()
	d, err := s.GetDevice(context.Background(), nil, id)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func online(serial, softwareID string) Snapshot {
	cpu := 5.0
	return Snapshot{Status: "online", Serial: str(serial), SoftwareID: str(softwareID), CPU: &cpu}
}

func record(t *testing.T, s *Store, id int64, snap Snapshot) bool {
	t.Helper()
	tg := targetOf(t, s, id)
	ok, err := s.RecordPoll(context.Background(), tg, CheckIdentity(tg, snap))
	if err != nil {
		t.Fatal(err)
	}
	return ok
}

// REVIEW BUG-4: another router at the address is refused, nothing it says is
// stored, and only exactly what it presented can be accepted.
func TestOtherDeviceIsRefusedUntilAccepted(t *testing.T) {
	s, ctx := testStore(t), context.Background()
	id := addDevice(t, s, "r1", nil)
	record(t, s, id, online("HGB0001", "AAAA-1111"))
	if d := device(t, s, id); d.Status != "online" || *d.Serial != "HGB0001" {
		t.Fatalf("first poll: status %s serial %v", d.Status, d.Serial)
	}

	record(t, s, id, online("HGB0002", "BBBB-2222"))
	d := device(t, s, id)
	if d.Status != "other-device" || *d.Serial != "HGB0001" || *d.SoftwareID != "AAAA-1111" || d.CPU != nil {
		t.Fatalf("other router: status %s, serial %v, software id %v, cpu %v", d.Status, *d.Serial, *d.SoftwareID, d.CPU)
	}
	want := Identity{Serial: "HGB0002", SoftwareID: "BBBB-2222"}
	if d.PendingIdentity == nil || *d.PendingIdentity != want {
		t.Fatalf("pending identity %+v, want %+v", d.PendingIdentity, want)
	}
	var n int
	s.DB.QueryRow("SELECT COALESCE(SUM(cpu_n), 0) FROM metrics_5m WHERE device_id=?", id).Scan(&n)
	if n != 1 {
		t.Fatalf("%d CPU samples stored, want only the first poll's", n)
	}

	if err := s.AcceptIdentity(ctx, id, Identity{Serial: "HGB0003", SoftwareID: "BBBB-2222"}, true); !errors.Is(err, ErrConflict) {
		t.Fatalf("accepting something not presented: %v", err)
	}
	if err := s.AcceptIdentity(ctx, id, want, true); err != nil {
		t.Fatal(err)
	}
	d = device(t, s, id)
	if d.Status != "unknown" || *d.Serial != "HGB0002" || *d.SoftwareID != "BBBB-2222" || d.PendingIdentity != nil || d.LastError != nil {
		t.Fatalf("after accept: %s %v %v %+v", d.Status, *d.Serial, *d.SoftwareID, d.PendingIdentity)
	}
	if err := s.AcceptIdentity(ctx, id, want, true); !errors.Is(err, ErrConflict) {
		t.Fatalf("accepted twice: %v", err)
	}
	record(t, s, id, online("HGB0002", "BBBB-2222"))
	if d := device(t, s, id); d.Status != "online" {
		t.Fatalf("accepted router polled: %s", d.Status)
	}
}

// REVIEW SEC-5: a changed key keeps the pin and records what was presented;
// accepting it pins exactly that; a new address forgets the pins.
func TestKeyChangeAcceptAndAddressChange(t *testing.T) {
	s, ctx := testStore(t), context.Background()
	id := addDevice(t, s, "r1", func(in *DeviceInput) { in.Method = str("rest") })
	s.PinHostKey(ctx, id, "SHA256:old")
	s.PinCertificate(ctx, id, "aa11")
	s.PinCertificate(ctx, id, "bb22") // never overwrites
	record(t, s, id, Snapshot{Status: "key-changed", Error: "changed", Presented: &Identity{TLSFingerprint: "cc33"}})
	d := device(t, s, id)
	if d.Status != "key-changed" || *d.TLSFingerprint != "aa11" || d.PendingIdentity.TLSFingerprint != "cc33" {
		t.Fatalf("key-changed: %s pin %v pending %+v", d.Status, *d.TLSFingerprint, d.PendingIdentity)
	}
	record(t, s, id, Snapshot{Status: "offline", Error: "timeout"})
	if d := device(t, s, id); d.PendingIdentity == nil {
		t.Fatal("an offline poll dropped the pending identity")
	}
	if err := s.AcceptIdentity(ctx, id, Identity{TLSFingerprint: "cc33"}, true); err != nil {
		t.Fatal(err)
	}
	if d := device(t, s, id); *d.TLSFingerprint != "cc33" || *d.SSHHostKey != "SHA256:old" {
		t.Fatalf("after accept: tls %v ssh %v", *d.TLSFingerprint, *d.SSHHostKey)
	}

	// same address, other fields: pins kept; new address: pins dropped
	if err := s.UpdateDevice(ctx, id, DeviceInput{Name: str("r1-renamed"), Host: str("10.9.0.1")}); err != nil {
		t.Fatal(err)
	}
	if d := device(t, s, id); d.TLSFingerprint == nil || d.SSHHostKey == nil {
		t.Fatal("a rename dropped the pins")
	}
	if err := s.UpdateDevice(ctx, id, DeviceInput{Name: str("r1"), Host: str("10.9.0.2")}); err != nil {
		t.Fatal(err)
	}
	if d := device(t, s, id); d.TLSFingerprint != nil || d.SSHHostKey != nil {
		t.Fatalf("a new address kept the pins: tls %v ssh %v", d.TLSFingerprint, d.SSHHostKey)
	}
}

// REVIEW BUG-4: 'disabled' is a status; a poll finishing after the device
// was disabled stores nothing.
func TestDisabledDeviceStatus(t *testing.T) {
	s, ctx := testStore(t), context.Background()
	off := false
	if d := device(t, s, addDevice(t, s, "born-off", func(in *DeviceInput) { in.Enabled = &off })); d.Status != "disabled" {
		t.Fatalf("created disabled: status %s", d.Status)
	}
	id := addDevice(t, s, "r1", nil)
	tg := targetOf(t, s, id)
	if err := s.UpdateDevice(ctx, id, DeviceInput{Name: str("r1"), Host: str("10.9.0.1"), Enabled: &off}); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.RecordPoll(ctx, tg, online("S", "W")); err != nil || ok {
		t.Fatalf("poll recorded on a disabled device: %v %v", ok, err)
	}
	if d := device(t, s, id); d.Status != "disabled" || d.LastCheck != nil {
		t.Fatalf("disabled device: status %s last_check %v", d.Status, d.LastCheck)
	}
	on := true
	if err := s.UpdateDevice(ctx, id, DeviceInput{Name: str("r1"), Host: str("10.9.0.1"), Enabled: &on}); err != nil {
		t.Fatal(err)
	}
	if d := device(t, s, id); d.Status != "unknown" {
		t.Fatalf("re-enabled: status %s, want unknown", d.Status)
	}
}

// REVIEW BUG-4: stale = no recorded poll for 2.5 intervals, at least 90 s.
func TestMarkStale(t *testing.T) {
	s, ctx := testStore(t), context.Background()
	set := func(name, status, ago string, pollMs any, enabled bool) int64 {
		id := addDevice(t, s, name, nil)
		if _, err := s.DB.Exec(`UPDATE devices SET status=?, last_check=CAST(unixepoch('now', ?) AS INTEGER) * 1000, poll_interval_ms=?, enabled=? WHERE id=?`,
			status, ago, pollMs, enabled, id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	old := set("old", "online", "-100 seconds", nil, true)                     // 100 s > max(90, 2.5 x 1 s)
	fresh := set("fresh", "online", "-60 seconds", nil, true)                  // 60 s < 90 s
	slowOK := set("slow-ok", "offline", "-100 seconds", 60000, true)           // 100 s < 2.5 x 60 s
	slowStale := set("slow-stale", "auth-failed", "-200 seconds", 60000, true) // 200 s > 150 s
	set("off", "online", "-1 hours", nil, false)
	set("never", "unknown", "-1 hours", nil, true)

	got, err := s.MarkStale(ctx, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	from := map[int64]string{}
	for _, tr := range got {
		from[tr.ID] = tr.From
	}
	if len(got) != 2 || from[old] != "online" || from[slowStale] != "auth-failed" {
		t.Fatalf("stale transitions %+v, want %d (online) and %d (auth-failed)", got, old, slowStale)
	}
	for id, want := range map[int64]string{old: "stale", fresh: "online", slowOK: "offline", slowStale: "stale"} {
		if d := device(t, s, id); d.Status != want {
			t.Errorf("%s: status %s, want %s", d.Name, d.Status, want)
		}
	}
	if again, _ := s.MarkStale(ctx, time.Second); len(again) != 0 {
		t.Fatalf("stale devices reported twice: %+v", again)
	}
	record(t, s, old, online("S1", "W1"))
	if d := device(t, s, old); d.Status != "online" {
		t.Fatalf("a recorded poll left the device %s", d.Status)
	}
}

// SPEC M3.4: identity and /system health are kept as last read; a poll that
// did not read them (nil) keeps what was there, an empty list is stored.
func TestIdentityAndHealthKept(t *testing.T) {
	s := testStore(t)
	id := addDevice(t, s, "r1", nil)
	if d := device(t, s, id); d.Identity != nil || d.Health == nil || len(d.Health) != 0 {
		t.Fatalf("new device: identity %v health %v", d.Identity, d.Health)
	}
	snap := online("S", "W")
	snap.Identity = str("tower-west")
	snap.Health = []HealthSensor{{Name: "fan1-speed", Value: "5640", Type: "RPM"}, {Name: "psu2-state", Value: "fail"}}
	record(t, s, id, snap)
	d := device(t, s, id)
	if d.Identity == nil || *d.Identity != "tower-west" || len(d.Health) != 2 || d.Health[1] != (HealthSensor{Name: "psu2-state", Value: "fail"}) {
		t.Fatalf("after a read: identity %v health %v", d.Identity, d.Health)
	}
	record(t, s, id, online("S", "W")) // not read this time
	if d := device(t, s, id); d.Identity == nil || *d.Identity != "tower-west" || len(d.Health) != 2 {
		t.Fatalf("a poll that did not read them cleared them: %v %v", d.Identity, d.Health)
	}
	snap = online("S", "W")
	snap.Health = []HealthSensor{}
	record(t, s, id, snap)
	if d := device(t, s, id); len(d.Health) != 0 {
		t.Fatalf("an empty read was not stored: %v", d.Health)
	}
}

// A poll that began before the update channel was changed here read the old
// channel; storing it after the change would undo the change until the next
// poll (and an upgrade planned meanwhile would use the old channel).
func TestStalePollKeepsChangedChannel(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	id := addDevice(t, s, "ch", nil)
	tg := targetOf(t, s, id)
	before := time.Now()
	time.Sleep(5 * time.Millisecond)
	if err := s.SetUpdateChannel(ctx, id, "long-term", "stable"); err != nil {
		t.Fatal(err)
	}
	stale := online("S1", "X1")
	stale.UpdateChannel, stale.Started = str("stable"), before
	if _, err := s.RecordPoll(ctx, tg, stale); err != nil {
		t.Fatal(err)
	}
	if got := device(t, s, id).UpdateChannel; got == nil || *got != "long-term" {
		t.Fatalf("a poll begun before the change overwrote the channel: %v", got)
	}
	fresh := online("S1", "X1")
	fresh.UpdateChannel, fresh.Started = str("stable"), time.Now()
	if _, err := s.RecordPoll(ctx, tg, fresh); err != nil {
		t.Fatal(err)
	}
	if got := device(t, s, id).UpdateChannel; got == nil || *got != "stable" {
		t.Fatalf("a poll begun after the change is the router's word: %v", got)
	}
}

// SPEC M16.4 / BUG-9: the heartbeat counts the enabled devices polled within
// the window; last_check is epoch ms since migration 0065.
func TestPollFreshness(t *testing.T) {
	s, ctx := testStore(t), context.Background()
	for name, ago := range map[string]string{"fresh": "-30 seconds", "old": "-20 minutes", "never": ""} {
		id := addDevice(t, s, name, nil)
		if ago != "" {
			if _, err := s.DB.Exec(`UPDATE devices SET last_check = CAST(unixepoch('now', ?) AS INTEGER) * 1000 WHERE id = ?`, ago, id); err != nil {
				t.Fatal(err)
			}
		}
	}
	devices, polled, err := s.PollFreshness(ctx, 5*time.Minute)
	if err != nil || devices != 3 || polled != 1 {
		t.Fatalf("devices %d polled %d err %v, want 3 and 1", devices, polled, err)
	}
}

// PERF-4: a poll writes the ports that changed and nothing else; a port that
// went is deleted, one that came is there.
func TestOnlyChangedInterfacesAreWritten(t *testing.T) {
	s := testStore(t)
	id := addDevice(t, s, "sw", nil)
	other := addDevice(t, s, "other", func(in *DeviceInput) { in.Host = str("10.9.0.2") })
	poll := func(id int64, ports ...IfaceSnap) {
		snap := online("S", "I")
		snap.Interfaces = ports
		record(t, s, id, snap)
	}
	rx := 5.0
	e1 := IfaceSnap{Name: "ether1", Type: "ether", Running: true, Speed: "1G", MAC: "02:00:00:00:00:01", RxBps: &rx, Addresses: []string{"10.9.0.1/24"}}
	e2 := IfaceSnap{Name: "ether2", Type: "ether"}
	poll(other, e1)
	poll(id, e1, e2, IfaceSnap{Name: "wg1", Type: "wg"})
	for _, q := range []string{"CREATE TABLE writes (what TEXT)",
		"CREATE TRIGGER w1 AFTER INSERT ON interfaces BEGIN INSERT INTO writes VALUES ('+' || new.name); END",
		"CREATE TRIGGER w2 AFTER UPDATE ON interfaces BEGIN INSERT INTO writes VALUES ('~' || new.name); END",
		"CREATE TRIGGER w3 AFTER DELETE ON interfaces BEGIN INSERT INTO writes VALUES ('-' || old.name); END"} {
		if _, err := s.DB.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	writes := func() (out string) {
		t.Helper()
		if err := s.DB.QueryRow("SELECT COALESCE(group_concat(what, ' '), '') FROM (SELECT what FROM writes ORDER BY rowid)").Scan(&out); err != nil {
			t.Fatal(err)
		}
		s.DB.Exec("DELETE FROM writes")
		return out
	}
	poll(id, e1, e2, IfaceSnap{Name: "wg1", Type: "wg"})
	if w := writes(); w != "" {
		t.Errorf("nothing changed, written: %q", w)
	}
	e2.Running, e2.Comment = true, "desk"
	poll(id, e1, e2, IfaceSnap{Name: "ether3", Type: "ether"})
	if w := writes(); w != "-wg1 ~ether2 +ether3" {
		t.Errorf("written: %q", w)
	}
	known, err := s.KnownInterfaces(context.Background(), id)
	if err != nil || len(known) != 3 || !known["ether2"].Running || known["ether2"].Comment != "desk" {
		t.Errorf("%+v %v", known, err)
	}
	e1.RxBps = nil // no reading: not the last one kept
	poll(id, e1, e2, IfaceSnap{Name: "ether3", Type: "ether"})
	if w := writes(); w != "~ether1" {
		t.Errorf("written: %q", w)
	}
	if left, _ := s.KnownInterfaces(context.Background(), other); len(left) != 1 {
		t.Errorf("the other device lost its ports: %v", left)
	}
}
