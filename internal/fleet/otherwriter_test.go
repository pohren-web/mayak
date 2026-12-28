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
// (REVIEW S4, attack review A7). Both signs are independent of how fast the
// computer is, unlike the length of a wait or one refusal:
//   - passed over: the other writer waits while batch after batch goes by;
//   - long batches: they do not get smaller when they take too long.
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
	var passedOver, longBatches, worst time.Duration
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
		if x.took > 2*deleteBatchTarget {
			longBatches += x.took
		}
	}
	t.Logf("took %v in %d batches; other writer: %d writes, %d refused, worst wait %v; passed over for %v, long batches %v", took, len(b.batches), len(writes), refused, worst, passedOver, longBatches)
	if len(b.batches) < 3 {
		t.Fatalf("%d batches seen: the trace no longer tells of them", len(b.batches))
	}
	if passedOver > took/10 {
		t.Errorf("another writer waited %v of %v while batch after batch went by", passedOver, took)
	}
	if longBatches > took/4 {
		t.Errorf("batches longer than %v took %v of %v", 2*deleteBatchTarget, longBatches, took)
	}
}
