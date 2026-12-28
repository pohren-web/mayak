package fleet

import (
	"testing"
	"time"

	"mayak/internal/store"
)

// besideAnotherWriter runs a long write while another writer with a short busy
// timeout goes on writing, and fails when that one is kept waiting: its long
// waits, together, over a quarter of the time (REVIEW S4, attack review A7).
// Measured with the pauses or the small batches taken out: a third to a half.
// Counting refusals alone missed that more often than not, and failed for
// one stall of a busy computer.
func besideAnotherWriter(t *testing.T, path string, long func() error) {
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
	var refused, writes int
	var worst, waited time.Duration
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
			} else {
				writes++
			}
			d := time.Since(t0)
			worst = max(worst, d)
			if d > deleteBatchTarget { // longer than one batch should take
				waited += d
			}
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
	t.Logf("took %v; other writer: %d writes, %d refused, worst wait %v, in long waits %v", took, writes, refused, worst, waited)
	if waited > took/4 {
		t.Fatalf("another writer was kept waiting %v of %v (%d refused, worst wait %v)", waited, took, refused, worst)
	}
}
