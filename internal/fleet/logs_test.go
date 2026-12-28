package fleet

import (
	"context"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"mayak/internal/secret"
	"mayak/internal/store"
)

// SPEC M8.3: age limit, and a cap per device (and one for unrecognised
// senders) so a noisy router cannot push out the others.
func TestPruneLogsByAgeAndPerDevice(t *testing.T) {
	s, ctx := testStore(t), context.Background()
	noisy := addDevice(t, s, "noisy", nil)
	quiet := addDevice(t, s, "quiet", nil)
	now := time.Now().UnixMilli()
	var rows []LogRow
	for i := 0; i < 1500; i++ {
		rows = append(rows, LogRow{TS: now, DeviceID: &noisy, Src: "10.0.0.1", Severity: 6, Message: "spam"})
	}
	for i := 0; i < 10; i++ {
		rows = append(rows, LogRow{TS: now, DeviceID: &quiet, Src: "10.0.0.2", Severity: 6, Message: "rare"})
		rows = append(rows, LogRow{TS: now, Src: "198.51.100.7", Severity: 6, Message: "who"}) // unrecognised
	}
	old := now - 40*24*3600*1000
	rows = append(rows, LogRow{TS: old, DeviceID: &quiet, Src: "10.0.0.2", Severity: 6, Message: "ancient"})
	if err := s.InsertLogs(ctx, rows); err != nil {
		t.Fatal(err)
	}
	if rows[0].ID == 0 {
		t.Fatal("ids not filled")
	}
	removed, err := s.PruneLogs(ctx, 30, 1000, nil)
	if err != nil {
		t.Fatal(err)
	}
	count := func(q string, args ...any) (n int) { s.DB.QueryRow(q, args...).Scan(&n); return }
	if n := count("SELECT COUNT(*) FROM logs WHERE device_id=?", noisy); n != 1000 {
		t.Errorf("noisy device keeps %d rows, want its cap of 1000", n)
	}
	if n := count("SELECT COUNT(*) FROM logs WHERE device_id=?", quiet); n != 10 {
		t.Errorf("quiet device keeps %d rows, want its 10 recent ones", n)
	}
	if n := count("SELECT COUNT(*) FROM logs WHERE device_id IS NULL"); n != 10 {
		t.Errorf("unrecognised senders keep %d rows, want 10", n)
	}
	if n := count("SELECT MIN(id) FROM logs WHERE device_id=?", noisy); n != 501 {
		t.Errorf("the oldest noisy rows must go first; oldest kept id %d", n)
	}
	if removed != 501 {
		t.Errorf("removed %d, want 500 + 1 old", removed)
	}
}

// Attack review A7: the caps are held while messages come in - TrimLogs cuts
// one device (or the unrecognised senders) back to its cap and says what is
// left; LogCounts is what the receiver starts counting from.
func TestTrimLogsAndCounts(t *testing.T) {
	s, ctx := testStore(t), context.Background()
	noisy := addDevice(t, s, "noisy", nil)
	quiet := addDevice(t, s, "quiet", nil)
	now := time.Now().UnixMilli()
	var rows []LogRow
	for i := 0; i < 2500; i++ {
		rows = append(rows, LogRow{TS: now, DeviceID: &noisy, Src: "10.0.0.1", Severity: 6, Message: "spam"})
		rows = append(rows, LogRow{TS: now, Src: "198.51.100.7", Severity: 6, Message: "who"})
	}
	for i := 0; i < 10; i++ {
		rows = append(rows, LogRow{TS: now, DeviceID: &quiet, Src: "10.0.0.2", Severity: 6, Message: "rare"})
	}
	if err := s.InsertLogs(ctx, rows); err != nil {
		t.Fatal(err)
	}
	counts, err := s.LogCounts(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if counts[noisy] != 2500 || counts[quiet] != 10 || counts[0] != 2500 {
		t.Fatalf("counts %v, want noisy 2500, quiet 10, unrecognised (key 0) 2500", counts)
	}
	for _, c := range []struct {
		name          string
		device        *int64
		removed, left int64
	}{{"a device over its cap", &noisy, 1500, 1000}, {"the unrecognised senders", nil, 1500, 1000}, {"a device under its cap", &quiet, 0, 10}, {"cut already", &noisy, 0, 1000}} {
		removed, left, err := s.TrimLogs(ctx, c.device, 1000, nil)
		if err != nil {
			t.Fatal(err)
		}
		if removed != c.removed || left != c.left {
			t.Errorf("%s: removed %d, left %d; want %d and %d", c.name, removed, left, c.removed, c.left)
		}
	}
	var oldest int64
	s.DB.QueryRow("SELECT MIN(id) FROM logs WHERE device_id IS NULL").Scan(&oldest)
	if oldest != rows[2*1500+1].ID {
		t.Errorf("the oldest rows must go first: oldest kept id %d, want %d", oldest, rows[2*1500+1].ID)
	}
}

// Attack review A7 (REVIEW S4 for the logs): pruning a table a flood filled
// must not hold the write lock from batch to batch - a writer with a short
// busy timeout keeps writing meanwhile and is never refused.
func TestPruneLogsLetsOtherWritersIn(t *testing.T) {
	if testing.Short() {
		t.Skip("fills 300 000 log rows")
	}
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "mayak.db")
	db, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	box, _ := secret.New(make([]byte, 32))
	s := &Store{DB: db, Box: box, DefaultSSHPort: 22, DefaultAPIPort: 443}
	now := time.Now().UnixMilli()
	for done := 0; done < 300000; done += 20000 {
		rows := make([]LogRow, 20000)
		for i := range rows {
			rows[i] = LogRow{TS: now, Src: "198.51.100.7", Severity: 6, Message: "flood flood flood flood flood flood flood flood flood flood"}
		}
		if err := s.InsertLogs(ctx, rows); err != nil {
			t.Fatal(err)
		}
	}

	other, err := store.OpenWith(path, store.Options{BusyTimeout: 500 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if _, err := other.Exec("CREATE TABLE probe (x INTEGER)"); err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	var refused, writes int
	var worst time.Duration
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			t0 := time.Now()
			if _, err := other.Exec("INSERT INTO probe VALUES (1)"); err != nil {
				refused++
			} else {
				writes++
			}
			if d := time.Since(t0); d > worst {
				worst = d
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()
	t0 := time.Now()
	removed, err := s.PruneLogs(ctx, 30, 1000, nil)
	took := time.Since(t0)
	close(stop)
	wg.Wait()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("pruning took %v; other writer: %d writes, %d refused, worst wait %v", took, writes, refused, worst)
	if refused > 0 {
		t.Fatalf("another writer was refused %d time(s) while the logs were pruned (worst wait %v)", refused, worst)
	}
	if removed != 299000 {
		t.Errorf("removed %d rows, want 299000", removed)
	}
}

// REVIEW S14: the pruning by age finds its rows through the index on ts -
// never by reading the whole table under the write lock.
func TestPruneLogsByAgeUsesTheIndex(t *testing.T) {
	s := testStore(t)
	rows, err := s.DB.Query("EXPLAIN QUERY PLAN "+pruneLogsByAge, 0, 1000)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var plan []string
	for rows.Next() {
		var id, parent, unused int
		var detail string
		if err := rows.Scan(&id, &parent, &unused, &detail); err != nil {
			t.Fatal(err)
		}
		plan = append(plan, detail)
	}
	all := strings.Join(plan, "\n")
	if !strings.Contains(all, "logs_ts") || strings.Contains(all, "SCAN logs") {
		t.Fatalf("the pruning by age does not go through the index on ts:\n%s", all)
	}
}
