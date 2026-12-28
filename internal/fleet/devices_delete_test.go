package fleet

import (
	"context"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"mayak/internal/secret"
	"mayak/internal/store"
)

// fillDevice gives a device logs, metrics at three resolutions and backups,
// in one transaction (test setup only).
func fillDevice(t *testing.T, s *Store, id int64, logs int) {
	t.Helper()
	ctx := context.Background()
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	steps := []struct {
		q    string
		args []any
	}{
		{`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i < ?)
		  INSERT INTO logs (ts, device_id, src, severity, message) SELECT i, ?, '192.0.2.1', 6, 'system,info test line ' || i FROM n`, []any{logs, id}},
		{`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i < 12000)
		  INSERT INTO metrics_5m (device_id, ts, cpu_sum, cpu_n) SELECT ?, i * 300000, 5, 1 FROM n`, []any{id}},
		{`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i < 2000)
		  INSERT INTO metrics_1h (device_id, ts, cpu_sum, cpu_n) SELECT ?, i * 3600000, 5, 1 FROM n`, []any{id}},
		{`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i < 400)
		  INSERT INTO metrics_1d (device_id, ts, cpu_sum, cpu_n) SELECT ?, i * 86400000, 5, 1 FROM n`, []any{id}},
		{`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i < 30)
		  INSERT INTO backups (device_id, created_at, checked_at, sha256, size, complete, trigger, content)
		  SELECT ?, i, i, printf('%064d', i), 10, 1, 'manual', zeroblob(2048) FROM n`, []any{id}},
	}
	for _, st := range steps {
		if _, err := tx.ExecContext(ctx, st.q, st.args...); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

func countOwned(t *testing.T, s *Store, id int64) map[string]int {
	t.Helper()
	out := map[string]int{}
	for _, tbl := range []string{"logs", "metrics_5m", "metrics_1h", "metrics_1d", "backups"} {
		var n int
		if err := s.DB.QueryRow("SELECT COUNT(*) FROM "+tbl+" WHERE device_id=?", id).Scan(&n); err != nil {
			t.Fatal(err)
		}
		out[tbl] = n
	}
	return out
}

// Deleting a device removes everything it owns and nothing of another device.
func TestDeleteDeviceRemovesWhatItOwns(t *testing.T) {
	s := testStore(t)
	a := addDevice(t, s, "del-a", nil)
	b := addDevice(t, s, "del-b", nil)
	fillDevice(t, s, a, 12000)
	fillDevice(t, s, b, 100)

	if err := s.DeleteDevice(context.Background(), a); err != nil {
		t.Fatal(err)
	}
	for tbl, n := range countOwned(t, s, a) {
		if n != 0 {
			t.Errorf("%s: %d rows of the deleted device left", tbl, n)
		}
	}
	var dev int
	s.DB.QueryRow("SELECT COUNT(*) FROM devices WHERE id=?", a).Scan(&dev)
	if dev != 0 {
		t.Error("the device row is still there")
	}
	got := countOwned(t, s, b)
	want := map[string]int{"logs": 100, "metrics_5m": 12000, "metrics_1h": 2000, "metrics_1d": 400, "backups": 30}
	for tbl, n := range want {
		if got[tbl] != n {
			t.Errorf("other device's %s: %d rows, want %d", tbl, got[tbl], n)
		}
	}
}

// REVIEW S4: deleting a device with a big log must not hold the write lock
// for the whole cascade - another writer (a poll, a login, the `mayak user`
// CLI) gets its turn between the batches. A writer with a short busy timeout
// keeps writing during the delete and must never be refused.
func TestDeleteDeviceLetsOtherWritersIn(t *testing.T) {
	if testing.Short() {
		t.Skip("fills 400 000 log rows")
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
	id := addDevice(t, s, "big-log", nil)
	fillDevice(t, s, id, 400000)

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
	err = s.DeleteDevice(ctx, id)
	took := time.Since(t0)
	close(stop)
	wg.Wait()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("delete took %v; other writer: %d writes, %d refused, worst wait %v", took, writes, refused, worst)
	if refused > 0 {
		t.Fatalf("another writer was refused %d time(s) while a device was deleted (worst wait %v)", refused, worst)
	}
	for tbl, n := range countOwned(t, s, id) {
		if n != 0 {
			t.Errorf("%s: %d rows left", tbl, n)
		}
	}
}
