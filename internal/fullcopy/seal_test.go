package fullcopy

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
)

const password = "correct horse battery"

// quick: a key that costs little, for the tests that are not about the cost.
func quick(t *testing.T, password string) Key {
	t.Helper()
	k := Key{Time: 1, Memory: 8 << 10, Threads: 1, Salt: make([]byte, saltLen)}
	rand.Read(k.Salt)
	k.derive(password)
	return k
}

func sealed(t *testing.T, k Key, db []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	m := Manifest{Made: time.Date(2026, 12, 23, 2, 0, 0, 0, time.UTC), Program: "0.7.55", Host: "pc", Schema: 80, Bytes: int64(len(db)), Key: "ab"}
	if err := Write(&b, k, m, bytes.NewReader(db)); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func unsealed(file []byte, password string) ([]byte, error) {
	r, err := Open(bytes.NewReader(file), password)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	err = r.Database(&out)
	return out.Bytes(), err
}

func random(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

func TestRoundTrip(t *testing.T) {
	k, err := NewKey(password)
	if err != nil {
		t.Fatal(err)
	}
	if k.Time != 3 || k.Memory != 64<<10 || k.Threads != 4 {
		t.Errorf("cost of a guess: %d passes, %d KiB, %d threads", k.Time, k.Memory, k.Threads)
	}
	db := append(random(3*piece), make([]byte, 5*piece)...)
	file := sealed(t, k, db)
	r, err := Open(bytes.NewReader(file), password)
	if err != nil {
		t.Fatal(err)
	}
	if m := r.Manifest; m.Schema != 80 || m.Host != "pc" || m.Key != "ab" || m.Bytes != int64(len(db)) || !m.Made.Equal(time.Date(2026, 12, 23, 2, 0, 0, 0, time.UTC)) {
		t.Errorf("manifest %+v", m)
	}
	var out bytes.Buffer
	if err := r.Database(&out); err != nil || !bytes.Equal(out.Bytes(), db) {
		t.Fatalf("not what went in: %d bytes, %v", out.Len(), err)
	}
	if _, err := Open(bytes.NewReader(file), password+"x"); !errors.Is(err, ErrPassword) {
		t.Errorf("another password: %v", err)
	}
	// two copies made with one key share nothing but the header's first part
	if other := sealed(t, k, db); bytes.Equal(other[headerLen:headerLen+64], file[headerLen:headerLen+64]) {
		t.Error("two files sealed alike")
	}
}

// every length around the ends of the pieces
func TestLengths(t *testing.T) {
	k := quick(t, password)
	for _, n := range []int{1, 100, piece - 400, piece - 300, piece - 200, piece, 2*piece - 300, 3 * piece} {
		for d := range 40 {
			db := random(n + d)
			if got, err := unsealed(sealed(t, k, db), password); err != nil || !bytes.Equal(got, db) {
				t.Fatalf("%d bytes: %v", n+d, err)
			}
		}
	}
}

// Whatever happens to the file on its way, it does not pass for a whole one.
func TestChangedFile(t *testing.T) {
	db := random(4*piece + 1000)
	file := sealed(t, quick(t, password), db)
	const full = piece + tag
	pieces := file[headerLen:]
	join := func(p ...[]byte) []byte { return bytes.Join(append([][]byte{file[:headerLen]}, p...), nil) }
	flip := func(at int) []byte {
		b := bytes.Clone(file)
		b[at] ^= 1
		return b
	}
	cases := map[string][]byte{
		"cut in the middle of a piece": file[:headerLen+2*full+100],
		"cut where a piece ends":       file[:headerLen+2*full],
		"the last piece gone":          file[:len(file)-len(pieces)%full],
		"one byte short":               file[:len(file)-1],
		"something after the end":      append(bytes.Clone(file), 0),
		"itself after the end":         append(bytes.Clone(file), pieces...),
		"two pieces change places":     join(pieces[:full], pieces[2*full:3*full], pieces[full:2*full], pieces[3*full:]),
		"a piece left out":             join(pieces[:full], pieces[2*full:]),
		"a piece twice":                join(pieces[:2*full], pieces[full:]),
		"a byte in the first piece":    flip(headerLen + 5),
		"a byte in a later piece":      flip(headerLen + 2*full + 5),
		"the last byte":                flip(len(file) - 1),
		"the header only":              file[:headerLen],
		"nothing sealed":               file[:headerLen+3],
	}
	for at := range headerLen {
		cases["header, byte "+string(rune('0'+at/10))+string(rune('0'+at%10))] = flip(at)
	}
	for name, b := range cases {
		if got, err := unsealed(b, password); err == nil {
			t.Errorf("%s: read as whole, %d bytes", name, len(got))
		} else if !errors.Is(err, ErrDamaged) && !errors.Is(err, ErrPassword) && !errors.Is(err, ErrNotFull) && name != "header, byte 16" {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, want := range map[string]error{"cut where a piece ends": ErrDamaged, "a byte in a later piece": ErrDamaged, "something after the end": ErrDamaged,
		"a byte in the first piece": ErrPassword, "the header only": ErrDamaged, "header, byte 00": ErrNotFull} {
		if _, err := unsealed(cases[name], password); !errors.Is(err, want) {
			t.Errorf("%s: %v, want %v", name, err, want)
		}
	}
	for _, b := range [][]byte{nil, []byte("SQLite format 3\x00"), random(5000)} {
		if _, err := unsealed(b, password); !errors.Is(err, ErrNotFull) {
			t.Errorf("no full copy at all: %v", err)
		}
	}
}

// A file made up to take the server's memory or time is refused before any
// work goes into its password.
func TestMadeUpCost(t *testing.T) {
	file := sealed(t, quick(t, password), random(100))
	set := func(at int, v uint32) []byte {
		b := bytes.Clone(file)
		binary.BigEndian.PutUint32(b[at:], v)
		return b
	}
	times, memory := len(magic)+2, len(magic)+6
	for _, b := range [][]byte{set(times, 1<<31), set(times, 0), set(memory, 1<<31), set(memory, 1), set(memory, 0)} {
		worked := false
		if _, err := open(bytes.NewReader(b), func(*Key) { worked = true }); !errors.Is(err, ErrDamaged) || worked {
			t.Errorf("taken: %v, password tried: %v", err, worked)
		}
	}
}

// A size nobody has, made up so that the room it needs does not fit a number,
// is refused before anything is written.
func TestMadeUpSize(t *testing.T) {
	for _, n := range []int64{maxDatabase + 1, 1 << 62, 1<<63 - 1} {
		k := quick(t, password)
		header := k.header(make([]byte, fileSaltLen))
		gcm, err := k.sealWith(header)
		if err != nil {
			t.Fatal(err)
		}
		b := bytes.NewBuffer(header)
		about, _ := json.Marshal(Manifest{Bytes: n})
		s := &sealer{w: b, gcm: gcm, buf: make([]byte, 0, piece)}
		s.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(about))), about...))
		if err := s.flush(true); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(b, password); !errors.Is(err, ErrDamaged) {
			t.Errorf("%d bytes: %v", n, err)
		}
	}
}

// Of a file whose maker lies about its size no more is written than it says.
func TestSizeOfAnother(t *testing.T) {
	k := quick(t, password)
	db := make([]byte, 50*piece) // gzip makes little of it
	var b bytes.Buffer
	if err := Write(&b, k, Manifest{Bytes: 10}, bytes.NewReader(db)); err == nil {
		t.Error("written with a wrong size")
	}
	file := sealed(t, k, db)
	r, err := Open(bytes.NewReader(file), password)
	if err != nil {
		t.Fatal(err)
	}
	r.Manifest.Bytes = 1000
	var out bytes.Buffer
	if err := r.Database(&out); !errors.Is(err, ErrDamaged) || out.Len() > 1001 {
		t.Errorf("%d bytes, %v", out.Len(), err)
	}
}

func TestCreate(t *testing.T) {
	dir := t.TempDir()
	db := filepath.Join(dir, "a.db")
	if err := os.WriteFile(db, random(200000), 0o600); err != nil {
		t.Fatal(err)
	}
	k := quick(t, password)
	dst := filepath.Join(dir, "a"+Ext)
	n, err := Create(dst, k, Manifest{Schema: 80}, db)
	if st, e := os.Stat(dst); err != nil || e != nil || st.Size() != n {
		t.Fatal(n, err, e)
	}
	if full, err := Is(dst); err != nil || !full {
		t.Error("not known again", err)
	}
	if full, err := Is(db); err != nil || full {
		t.Error("the database taken for a full copy", err)
	}
	f, _ := os.Open(dst)
	defer f.Close()
	r, err := Open(f, password)
	if err != nil || r.Manifest.Bytes != 200000 {
		t.Fatal(err)
	}
	if err := r.Database(io.Discard); err != nil {
		t.Fatal(err)
	}
	if _, err := Create(dst, k, Manifest{}, db); err == nil {
		t.Error("over a file that is there")
	}
	if st, err := os.Stat(dst); err != nil || st.Size() != n {
		t.Error("the file that was there is gone", err)
	}
	if _, err := Create(filepath.Join(dir, "b"+Ext), Key{}, Manifest{}, db); err == nil {
		t.Error("sealed without a key")
	}
	if exists(filepath.Join(dir, "b"+Ext)) {
		t.Error("a failed copy stayed")
	}
}
