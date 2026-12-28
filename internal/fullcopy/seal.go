// Package fullcopy: the whole of Mayak in one file under a password (SPEC
// M7.10, queue 93) - its database together with the key the passwords in it
// are encrypted with - and putting such a file, or a plain copy of the
// database, back.
//
// The file: a header in clear (what it is, how much work a guess at the
// password is, two salts), then sealed pieces of 64 KiB.
//
//	password --argon2id, salt--> Key --HKDF, salt of the file, header--> key of this file
//
// Every piece is sealed with AES-256-GCM; its nonce is its number and
// whether it is the last, so no piece can be changed, left out, moved or cut
// off unnoticed. Inside: the length of the manifest, the manifest (JSON), the
// database (gzip).
package fullcopy

import (
	"bufio"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"golang.org/x/crypto/argon2"
)

// Ext: the end of a full copy's file name.
const Ext = ".mayak"

const (
	magic       = "MAYAK FULL COPY\n"
	format      = 1
	saltLen     = 16 // of the password
	fileSaltLen = 32
	headerLen   = len(magic) + 1 + 1 + 4 + 4 + saltLen + fileSaltLen
	piece       = 64 << 10
	tag         = 16
	maxManifest = 32 << 10

	// RFC 9106, the second recommended choice: argon2id, 3 passes over 64 MiB
	argonTime    = 3
	argonMemory  = 64 << 10 // KiB
	argonThreads = 4
)

var (
	// ErrNotFull: not a full copy at all.
	ErrNotFull = errors.New("this is not a full copy of Mayak")
	// ErrPassword: the first piece does not open.
	ErrPassword = errors.New("wrong password of the copy (or the file is damaged)")
	// ErrDamaged: the password is right, the rest of the file is not whole.
	ErrDamaged = errors.New("the copy is damaged or cut off")
)

// Key is what a password becomes. The nightly copies are made with a stored
// one (encrypted), so that the password itself is kept nowhere.
type Key struct {
	Time    uint32 `json:"time"`
	Memory  uint32 `json:"memory"` // KiB
	Threads uint8  `json:"threads"`
	Salt    []byte `json:"salt"`
	Secret  []byte `json:"secret"`
}

// NewKey: password with a salt of its own.
func NewKey(password string) (Key, error) {
	k := Key{Time: argonTime, Memory: argonMemory, Threads: argonThreads, Salt: make([]byte, saltLen)}
	if _, err := rand.Read(k.Salt); err != nil {
		return Key{}, err
	}
	k.derive(password)
	return k, nil
}

func (k *Key) derive(password string) {
	k.Secret = argon2.IDKey([]byte(password), k.Salt, k.Time, k.Memory, k.Threads, 32)
}

func (k Key) valid() bool {
	return len(k.Salt) == saltLen && len(k.Secret) == 32 && k.Time > 0 && k.Memory > 0 && k.Threads > 0
}

func (k Key) header(fileSalt []byte) []byte {
	h := append(make([]byte, 0, headerLen), magic...)
	h = append(h, format, k.Threads)
	h = binary.BigEndian.AppendUint32(h, k.Time)
	h = binary.BigEndian.AppendUint32(h, k.Memory)
	h = append(h, k.Salt...)
	return append(h, fileSalt...)
}

// sealWith: the cipher of one file. The header goes into its key: a changed
// one opens nothing.
func (k Key) sealWith(header []byte) (cipher.AEAD, error) {
	key, err := hkdf.Key(sha256.New, k.Secret, header[headerLen-fileSaltLen:], string(header), 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// Manifest: what is in the file besides the database.
type Manifest struct {
	Made    time.Time `json:"made"`
	Program string    `json:"program"`        // the version of Mayak that made it
	Host    string    `json:"host,omitempty"` // the computer it ran on
	Schema  int       `json:"schema"`
	Bytes   int64     `json:"bytes"` // of the database
	Key     string    `json:"key"`   // hex: what the secrets in the database are encrypted with
	// Start: what the server was started with (Settings, "Set at start"): not
	// in the database, and wanted on a new computer
	Start []map[string]string `json:"start,omitempty"`
}

func nonce(n uint64, last bool) []byte {
	b := make([]byte, 12)
	binary.BigEndian.PutUint64(b[3:], n)
	if last {
		b[11] = 1
	}
	return b
}

type sealer struct {
	w   io.Writer
	gcm cipher.AEAD
	n   uint64
	buf []byte
}

func (s *sealer) Write(p []byte) (int, error) {
	written := len(p)
	for len(p) > 0 {
		if len(s.buf) == piece { // more follows, so it is not the last
			if err := s.flush(false); err != nil {
				return 0, err
			}
		}
		n := min(piece-len(s.buf), len(p))
		s.buf, p = append(s.buf, p[:n]...), p[n:]
	}
	return written, nil
}

func (s *sealer) flush(last bool) error {
	_, err := s.w.Write(s.gcm.Seal(nil, nonce(s.n, last), s.buf, nil))
	s.n, s.buf = s.n+1, s.buf[:0]
	return err
}

// Write makes a full copy: m and the database db, m.Bytes long, sealed with k.
func Write(w io.Writer, k Key, m Manifest, db io.Reader) error {
	if !k.valid() {
		return errors.New("no key for the copy")
	}
	fileSalt := make([]byte, fileSaltLen)
	if _, err := rand.Read(fileSalt); err != nil {
		return err
	}
	header := k.header(fileSalt)
	gcm, err := k.sealWith(header)
	if err != nil {
		return err
	}
	about, err := json.Marshal(m)
	if err != nil {
		return err
	}
	if len(about) > maxManifest {
		return fmt.Errorf("the description of the copy is %d bytes long", len(about))
	}
	if _, err := w.Write(header); err != nil {
		return err
	}
	s := &sealer{w: w, gcm: gcm, buf: make([]byte, 0, piece)}
	if _, err := s.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(about))), about...)); err != nil {
		return err
	}
	z := gzip.NewWriter(s)
	n, err := io.Copy(z, db)
	if err == nil && n != m.Bytes {
		err = fmt.Errorf("the database is %d bytes long, not %d", n, m.Bytes)
	}
	if err == nil {
		err = z.Close()
	}
	if err != nil {
		return err
	}
	return s.flush(true)
}

// Reader: an opened full copy.
type Reader struct {
	Manifest Manifest
	src      *opener
}

type opener struct {
	r     *bufio.Reader
	gcm   cipher.AEAD
	n     uint64
	last  bool
	buf   []byte
	plain []byte // opened, not read yet
}

func (o *opener) Read(p []byte) (int, error) {
	for len(o.plain) == 0 {
		if o.last {
			return 0, io.EOF
		}
		if err := o.next(); err != nil {
			return 0, err
		}
	}
	n := copy(p, o.plain)
	o.plain = o.plain[n:]
	return n, nil
}

func (o *opener) next() error {
	n, err := io.ReadFull(o.r, o.buf)
	switch {
	case err == nil:
		if _, err := o.r.Peek(1); errors.Is(err, io.EOF) {
			o.last = true
		} else if err != nil {
			return err
		}
	case errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, io.EOF):
		o.last = true
	default:
		return err
	}
	o.plain, err = o.gcm.Open(o.buf[:0], nonce(o.n, o.last), o.buf[:n], nil)
	if err != nil {
		o.plain = nil
		if o.n == 0 && n > tag {
			return ErrPassword
		}
		return ErrDamaged
	}
	o.n++
	return nil
}

// Open reads the beginning of a full copy with its password.
func Open(r io.Reader, password string) (*Reader, error) {
	return open(r, func(k *Key) { k.derive(password) })
}

func open(r io.Reader, unlock func(*Key)) (*Reader, error) {
	header := make([]byte, headerLen)
	if _, err := io.ReadFull(r, header); errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, ErrNotFull
	} else if err != nil {
		return nil, err
	}
	rest := header[len(magic):]
	if string(header[:len(magic)]) != magic {
		return nil, ErrNotFull
	}
	if rest[0] != format {
		return nil, errors.New("the full copy is in a form this version of Mayak does not know: install a newer one first")
	}
	k := Key{Threads: rest[1], Time: binary.BigEndian.Uint32(rest[2:]), Memory: binary.BigEndian.Uint32(rest[6:]), Salt: rest[10 : 10+saltLen]}
	// a file made up to take the server's memory or time
	if k.Time < 1 || k.Time > 10 || k.Memory < 8<<10 || k.Memory > 256<<10 || k.Threads < 1 || k.Threads > 16 {
		return nil, ErrDamaged
	}
	unlock(&k)
	gcm, err := k.sealWith(header)
	if err != nil {
		return nil, err
	}
	o := &opener{r: bufio.NewReaderSize(r, piece+tag+1), gcm: gcm, buf: make([]byte, piece+tag)}
	size := make([]byte, 4)
	if _, err := io.ReadFull(o, size); err != nil {
		return nil, wholeErr(err)
	}
	n := binary.BigEndian.Uint32(size)
	if n > maxManifest {
		return nil, ErrDamaged
	}
	about := make([]byte, n)
	if _, err := io.ReadFull(o, about); err != nil {
		return nil, wholeErr(err)
	}
	out := &Reader{src: o}
	if err := json.Unmarshal(about, &out.Manifest); err != nil || out.Manifest.Bytes <= 0 || out.Manifest.Bytes > maxDatabase {
		return nil, ErrDamaged
	}
	return out, nil
}

// maxDatabase: a manifest that promises more is made up; twice its number
// must fit an int64 as well (room).
const maxDatabase = 1 << 44 // 16 TiB

// wholeErr: an end that comes too early is damage.
func wholeErr(err error) error {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return ErrDamaged
	}
	return err
}

// Database writes the database out: nil only when the file was whole to its
// very end. Never more than the manifest says is written.
func (r *Reader) Database(dst io.Writer) error {
	z, err := gzip.NewReader(r.src)
	if err != nil {
		return inside(err)
	}
	z.Multistream(false)
	w := &watched{w: dst}
	n, err := io.Copy(w, io.LimitReader(z, r.Manifest.Bytes+1))
	switch {
	case w.err != nil:
		return w.err
	case err != nil:
		return inside(err)
	case n != r.Manifest.Bytes:
		return ErrDamaged
	}
	if left, err := io.Copy(io.Discard, r.src); err != nil {
		return inside(err)
	} else if left != 0 {
		return ErrDamaged
	}
	return nil
}

// inside: an error of what is read. What the disk said is passed on; all the
// rest (gzip's own words among it) is a damaged file.
func inside(err error) error {
	var disk *os.PathError
	if errors.As(err, &disk) {
		return err
	}
	return ErrDamaged
}

// watched remembers an error of the writing side.
type watched struct {
	w   io.Writer
	err error
}

func (w *watched) Write(p []byte) (int, error) {
	n, err := w.w.Write(p)
	if err != nil {
		w.err = err
	}
	return n, err
}

// Is: whether the file at path begins like a full copy.
func Is(path string) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	b := make([]byte, len(magic))
	if _, err := io.ReadFull(f, b); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return false, nil
		}
		return false, err
	}
	return string(b) == magic, nil
}

// Create makes the full copy dst (it must not exist) of the database file db
// and reads it back whole before it counts; a failed one is removed.
func Create(dst string, k Key, m Manifest, db string) (size int64, err error) {
	in, err := os.Open(db)
	if err != nil {
		return 0, err
	}
	defer in.Close()
	st, err := in.Stat()
	if err != nil {
		return 0, err
	}
	m.Bytes = st.Size()
	out, err := os.OpenFile(dst, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return 0, err
	}
	defer func() {
		err = errors.Join(err, out.Close())
		if err != nil {
			os.Remove(dst)
		}
	}()
	b := bufio.NewWriterSize(out, 1<<20)
	if err := Write(b, k, m, in); err != nil {
		return 0, err
	}
	if err := errors.Join(b.Flush(), out.Sync()); err != nil {
		return 0, err
	}
	if _, err := out.Seek(0, io.SeekStart); err != nil {
		return 0, err
	}
	r, err := open(out, func(x *Key) { x.Secret = k.Secret })
	if err == nil {
		err = r.Database(io.Discard)
	}
	if err != nil {
		return 0, fmt.Errorf("the full copy failed its check: %w", err)
	}
	if st, err = out.Stat(); err != nil {
		return 0, err
	}
	return st.Size(), nil
}
