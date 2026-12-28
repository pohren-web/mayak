package fullcopy

// Fuzz test of the full copy (queue 132): a file somebody sends. It does not
// open, and nothing of it is written out as the database.

import (
	"bytes"
	"io"
	"testing"
)

func FuzzOpen(f *testing.F) {
	secret := bytes.Repeat([]byte{7}, 32)
	k := Key{Time: argonTime, Memory: argonMemory, Threads: argonThreads, Salt: make([]byte, saltLen), Secret: secret}
	var whole bytes.Buffer
	db := bytes.Repeat([]byte("SQLite format 3\x00"), 5000)
	if err := Write(&whole, k, Manifest{Bytes: int64(len(db))}, bytes.NewReader(db)); err != nil {
		f.Fatal(err)
	}
	f.Add(whole.Bytes(), 0, byte(0))
	f.Add(whole.Bytes()[:headerLen+3], 1, byte(1))
	f.Fuzz(func(t *testing.T, data []byte, at int, with byte) {
		if at >= 0 && at < len(data) {
			data = bytes.Clone(data)
			data[at] ^= with
		}
		r, err := open(bytes.NewReader(data), func(k *Key) { k.Secret = secret })
		if err != nil {
			return
		}
		var out bytes.Buffer
		if err := r.Database(io.Writer(&out)); err == nil && !bytes.Equal(out.Bytes(), db) {
			t.Fatal("a changed copy opened as a whole one")
		}
	})
}
