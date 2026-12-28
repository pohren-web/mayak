// Package geoip says which country an address belongs to (queue 31, a part
// of SPEC M9.5): for the addresses that attack the routers. The table is
// DB-IP's free "IP to Country Lite" (CC BY 4.0: shown with its source),
// fetched once a month and kept in DATA_DIR/geoip; every lookup is local —
// no address is ever sent anywhere.
package geoip

import (
	"bufio"
	"compress/gzip"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"net/netip"
	"sort"
	"strings"
)

// DB: the start of every range in address order, with its country. The
// file covers the whole address space (unassigned space as ZZ), so the
// country of an address is that of the last range starting at or before it.
type DB struct {
	v4     []uint32
	c4     []uint16
	v6hi   []uint64
	v6lo   []uint64
	c6     []uint16
	codes  []string // index → "UA"; 0 = none
	Ranges int
}

// MinRanges: a table with fewer ranges is not the real one (a truncated
// download, an error page) and is not taken. Tests lower it.
var MinRanges = 100000

// MaxRanges: the real table has under a million; a file that goes on and on
// (packed, 64 MB of it can become gigabytes) is given up.
var MaxRanges = 5_000_000

// Parse reads the CSV ("start,end,CC" per line), gzipped or not.
func Parse(r io.Reader) (*DB, error) {
	br := bufio.NewReaderSize(r, 1<<16)
	if head, err := br.Peek(2); err == nil && head[0] == 0x1f && head[1] == 0x8b {
		gz, err := gzip.NewReader(br)
		if err != nil {
			return nil, fmt.Errorf("geoip: %w", err)
		}
		defer gz.Close()
		br = bufio.NewReaderSize(gz, 1<<16)
	}
	db := &DB{codes: []string{""}}
	index := map[string]uint16{}
	code := func(cc string) (uint16, error) {
		if cc == "ZZ" {
			return 0, nil
		}
		if len(cc) != 2 || cc[0] < 'A' || cc[0] > 'Z' || cc[1] < 'A' || cc[1] > 'Z' {
			return 0, fmt.Errorf("country %q", cc)
		}
		if i, ok := index[cc]; ok {
			return i, nil
		}
		db.codes = append(db.codes, cc)
		index[cc] = uint16(len(db.codes) - 1)
		return index[cc], nil
	}
	sc := bufio.NewScanner(br)
	line := 0
	for sc.Scan() {
		line++
		text := strings.TrimSpace(sc.Text())
		if text == "" {
			continue
		}
		parts := strings.Split(text, ",")
		if len(parts) != 3 {
			return nil, fmt.Errorf("geoip: line %d: expected start,end,country", line)
		}
		start, err1 := netip.ParseAddr(parts[0])
		end, err2 := netip.ParseAddr(parts[1])
		cc, err3 := code(strings.Trim(parts[2], `"`))
		if err := errors.Join(err1, err2, err3); err != nil {
			return nil, fmt.Errorf("geoip: line %d: %v", line, err)
		}
		if start.Is4() != end.Is4() || end.Less(start) {
			return nil, fmt.Errorf("geoip: line %d: not a range", line)
		}
		if start.Is4() {
			v := binary.BigEndian.Uint32(start.AsSlice())
			if n := len(db.v4); n > 0 && v <= db.v4[n-1] {
				return nil, fmt.Errorf("geoip: line %d: out of order", line)
			}
			db.v4, db.c4 = append(db.v4, v), append(db.c4, cc)
		} else {
			b := start.As16()
			hi, lo := binary.BigEndian.Uint64(b[:8]), binary.BigEndian.Uint64(b[8:])
			if n := len(db.v6hi); n > 0 && (hi < db.v6hi[n-1] || hi == db.v6hi[n-1] && lo <= db.v6lo[n-1]) {
				return nil, fmt.Errorf("geoip: line %d: out of order", line)
			}
			db.v6hi, db.v6lo, db.c6 = append(db.v6hi, hi), append(db.v6lo, lo), append(db.c6, cc)
		}
		if db.Ranges++; db.Ranges > MaxRanges {
			return nil, fmt.Errorf("geoip: more than %d ranges", MaxRanges)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("geoip: %w", err)
	}
	if db.Ranges < MinRanges {
		return nil, fmt.Errorf("geoip: %d ranges, not a whole table", db.Ranges)
	}
	return db, nil
}

// Country: the two-letter code of a, or "" when it is not known.
func (db *DB) Country(a netip.Addr) string {
	if db == nil || !a.IsValid() {
		return ""
	}
	a = a.Unmap()
	if a.Is4() {
		v := binary.BigEndian.Uint32(a.AsSlice())
		i := sort.Search(len(db.v4), func(i int) bool { return db.v4[i] > v }) - 1
		if i < 0 {
			return ""
		}
		return db.codes[db.c4[i]]
	}
	b := a.As16()
	hi, lo := binary.BigEndian.Uint64(b[:8]), binary.BigEndian.Uint64(b[8:])
	i := sort.Search(len(db.v6hi), func(i int) bool {
		return db.v6hi[i] > hi || db.v6hi[i] == hi && db.v6lo[i] > lo
	}) - 1
	if i < 0 {
		return ""
	}
	return db.codes[db.c6[i]]
}

// Codes: the countries the table knows, sorted.
func (db *DB) Codes() []string {
	if db == nil {
		return nil
	}
	out := append([]string(nil), db.codes[1:]...)
	sort.Strings(out)
	return out
}

// Prefixes: the networks of country cc (queue 34, the list generator of
// SPEC M9.5), IPv4 and/or IPv6, as few prefixes as cover its ranges exactly.
// A range ends where the next one starts (the table covers the whole space),
// so neighbouring ranges of one country are merged first.
func (db *DB) Prefixes(cc string, v4, v6 bool) []netip.Prefix {
	if db == nil {
		return nil
	}
	var out []netip.Prefix
	if v4 {
		n := len(db.v4)
		for i := 0; i < n; i++ {
			if db.codes[db.c4[i]] != cc {
				continue
			}
			j := i
			for j+1 < n && db.c4[j+1] == db.c4[i] {
				j++
			}
			end := u128{0, 0xffffffff}
			if j+1 < n {
				end = u128{0, uint64(db.v4[j+1]) - 1}
			}
			out = appendRange(out, u128{0, uint64(db.v4[i])}, end, 32)
			i = j
		}
	}
	if v6 {
		n := len(db.v6hi)
		for i := 0; i < n; i++ {
			if db.codes[db.c6[i]] != cc {
				continue
			}
			j := i
			for j+1 < n && db.c6[j+1] == db.c6[i] {
				j++
			}
			end := u128{^uint64(0), ^uint64(0)}
			if j+1 < n {
				end = u128{db.v6hi[j+1], db.v6lo[j+1]}.dec()
			}
			out = appendRange(out, u128{db.v6hi[i], db.v6lo[i]}, end, 128)
			i = j
		}
	}
	return out
}

// u128: an address as a number (IPv4 in lo).
type u128 struct{ hi, lo uint64 }

func (a u128) less(b u128) bool { return a.hi < b.hi || a.hi == b.hi && a.lo < b.lo }

func (a u128) dec() u128 {
	if a.lo == 0 {
		return u128{a.hi - 1, ^uint64(0)}
	}
	return u128{a.hi, a.lo - 1}
}

// add 2^k; ok is false when it wraps past the top.
func (a u128) addPow(k int) (u128, bool) {
	if k >= 128 { // one country has the whole space: nothing comes after it
		return a, false
	}
	var hi, lo uint64
	if k < 64 {
		lo = 1 << k
	} else {
		hi = 1 << (k - 64)
	}
	l, c := bits.Add64(a.lo, lo, 0)
	h, c2 := bits.Add64(a.hi, hi, c)
	return u128{h, l}, c2 == 0
}

func (a u128) trailingZeros() int {
	if a.lo != 0 {
		return bits.TrailingZeros64(a.lo)
	}
	if a.hi != 0 {
		return 64 + bits.TrailingZeros64(a.hi)
	}
	return 128
}

// log2 of (b - a + 1), floored; b >= a.
func spanBits(a, b u128) int {
	lo, br := bits.Sub64(b.lo, a.lo, 0)
	hi, _ := bits.Sub64(b.hi, a.hi, br)
	// + 1
	l, c := bits.Add64(lo, 1, 0)
	h, c2 := bits.Add64(hi, 0, c)
	if c2 != 0 { // the whole space
		return 128
	}
	if h != 0 {
		return 64 + bits.Len64(h) - 1
	}
	return bits.Len64(l) - 1
}

// appendRange: the prefixes that cover start..end exactly (width 32 or 128).
func appendRange(out []netip.Prefix, start, end u128, width int) []netip.Prefix {
	for !end.less(start) {
		k := min(start.trailingZeros(), spanBits(start, end), width)
		var a netip.Addr
		if width == 32 {
			a = netip.AddrFrom4([4]byte{byte(start.lo >> 24), byte(start.lo >> 16), byte(start.lo >> 8), byte(start.lo)})
		} else {
			var b [16]byte
			binary.BigEndian.PutUint64(b[:8], start.hi)
			binary.BigEndian.PutUint64(b[8:], start.lo)
			a = netip.AddrFrom16(b)
		}
		out = append(out, netip.PrefixFrom(a, width-k))
		next, ok := start.addPow(k)
		if !ok || (width == 32 && next.lo > 0xffffffff) {
			break
		}
		start = next
	}
	return out
}
