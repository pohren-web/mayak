// Package logfile is the log file of the Windows service: it starts a new
// file when the current one is full and keeps the last few (audit D21).
package logfile

import (
	"fmt"
	"os"
	"sync"
)

// Writer appends to path. Before a write that would take the file over max
// bytes it becomes path.1, path.1 becomes path.2 and so on; keep of them stay.
type Writer struct {
	path string
	max  int64
	keep int

	mu   sync.Mutex
	f    *os.File
	size int64
}

func Open(path string, max int64, keep int) (*Writer, error) {
	w := &Writer{path: path, max: max, keep: keep}
	return w, w.open()
}

func (w *Writer) open() error {
	f, err := os.OpenFile(w.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	w.f, w.size = f, 0
	if st, err := f.Stat(); err == nil {
		w.size = st.Size()
	}
	return nil
}

func (w *Writer) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.f != nil && w.size > 0 && w.size+int64(len(p)) > w.max {
		w.turn()
	}
	if w.f == nil {
		if err := w.open(); err != nil {
			return 0, err
		}
	}
	n, err := w.f.Write(p)
	w.size += int64(n)
	return n, err
}

// turn: the full file steps aside. When it cannot (a program holds it open),
// the log goes on in the same file and the next try comes after max bytes more.
func (w *Writer) turn() {
	w.f.Close()
	w.f = nil
	name := func(i int) string { return fmt.Sprintf("%s.%d", w.path, i) }
	os.Remove(name(w.keep))
	for i := w.keep - 1; i >= 1; i-- {
		os.Rename(name(i), name(i+1))
	}
	err := os.Rename(w.path, name(1))
	if w.open() == nil && err != nil {
		w.size = 1
	}
}

func (w *Writer) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.f == nil {
		return nil
	}
	err := w.f.Close()
	w.f = nil
	return err
}
