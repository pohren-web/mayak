package fleet

import (
	"context"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"mayak/internal/store"
)

// batchLog keeps the deletes that MAYAK_DB_TRACE (ADR-0010) tells of: when
// each batch began and how long it took. What else is logged is dropped.
type batchLog struct {
	mu      sync.Mutex
	batches []span
}

type span struct {
	start time.Time
	took  time.Duration
}

func (b *batchLog) Enabled(context.Context, slog.Level) bool { return true }
func (b *batchLog) WithAttrs([]slog.Attr) slog.Handler       { return b }
func (b *batchLog) WithGroup(string) slog.Handler            { return b }
func (b *batchLog) Handle(_ context.Context, r slog.Record) error {
	var took time.Duration
	del := false
	r.Attrs(func(a slog.Attr) bool {
		switch a.Key {
		case "ms":
			took = time.Duration(a.Value.Int64()) * time.Millisecond
		case "sql":
			del = strings.HasPrefix(a.Value.String(), "DELETE")
		}
		return true
	})
	if del {
		b.mu.Lock()
		b.batches = append(b.batches, span{r.Time.Add(-took), took})
		b.mu.Unlock()
	}
	return nil
}

// watchBatches: call it before the database is opened.
func watchBatches(t *testing.T) *batchLog {
	t.Helper()
	t.Setenv("MAYAK_DB_TRACE", "1")
	b, old := &batchLog{}, slog.Default()
	slog.SetDefault(slog.New(b))
	t.Cleanup(func() { slog.SetDefault(old) })
	return b
}

// besideAnotherWriter runs a long delete while another writer with a short
// busy timeout goes on writing, and fails when that one does not get its turn
// (REVIEW S4, attack review A7): when it waits while batch after batch goes by.
// That does not depend on how fast the computer is, unlike the length of a
// wait or of a batch (300 to 600 ms for some on a Mac of GitHub) or one
// refusal. That long batches get smaller: TestSlowBatchesGetSmaller.
func besideAnotherWriter(t *testing.T, path string, b *batchLog, long func() error) {
	t.Helper()
	other, err := store.OpenWith(path, store.Options{BusyTimeout: 500 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if _, err := other.Exec("CREATE TABLE probe (x INTEGER)"); err != nil {
		t.Fatal(err)
	}
	stop, done := make(chan struct{}), make(chan struct{})
	refused := 0
	var writes []span
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
			}
			t0 := time.Now()
			if _, err := other.Exec("INSERT INTO probe VALUES (1)"); err != nil {
				refused++
			}
			writes = append(writes, span{t0, time.Since(t0)})
			time.Sleep(5 * time.Millisecond)
		}
	}()
	t0 := time.Now()
	err = long()
	took := time.Since(t0)
	close(stop)
	<-done
	if err != nil {
		t.Fatal(err)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	var passedOver, longest, worst time.Duration
	for _, w := range writes {
		worst = max(worst, w.took)
		n := 0
		for _, x := range b.batches {
			if x.start.After(w.start) && x.start.Before(w.start.Add(w.took)) {
				n++
			}
		}
		if n >= 3 { // one is usual: the batch that took the lock first
			passedOver += w.took
		}
	}
	for _, x := range b.batches {
		longest = max(longest, x.took)
	}
	t.Logf("took %v in %d batches; other writer: %d writes, %d refused, worst wait %v; passed over for %v, longest batch %v", took, len(b.batches), len(writes), refused, worst, passedOver, longest)
	if len(b.batches) < 3 {
		t.Fatalf("%d batches seen: the trace no longer tells of them", len(b.batches))
	}
	if passedOver > took/10 {
		t.Errorf("another writer waited %v of %v while batch after batch went by", passedOver, took)
	}
}

// A batch that took too long is followed by one half its size, down to a
// hundred log rows; quick ones grow (a fixed 20 000 held the write lock for
// half a second and longer). The clock is taken out: every batch is too slow,
// or none is.
func TestSlowBatchesGetSmaller(t *testing.T) {
	defer func(d time.Duration) { deleteBatchTarget = d }(deleteBatchTarget)
	ctx := context.Background()
	batches := func(target time.Duration) (n int) {
		s := testStore(t)
		rows := make([]LogRow, 6100)
		for i := range rows {
			rows[i] = LogRow{TS: time.Now().UnixMilli(), Src: "198.51.100.7", Severity: 6, Message: "flood"}
		}
		if err := s.InsertLogs(ctx, rows); err != nil {
			t.Fatal(err)
		}
		deleteBatchTarget = target
		removed, err := s.PruneLogs(ctx, 30, 100, func(context.Context) error { n++; return nil })
		if err != nil || removed != 6000 {
			t.Fatalf("removed %d rows, want 6000 (%v)", removed, err)
		}
		return n
	}
	// 1000, 500, 250, 125, then 100 at a time: 4 + 42 batches with a pause after each but the last
	if n := batches(-1); n != 45 {
		t.Errorf("every batch too slow: %d pauses, want 45", n)
	}
	if n := batches(time.Hour); n != 2 { // 1000, 2000, the rest
		t.Errorf("every batch quick: %d pauses, want 2", n)
	}
}
