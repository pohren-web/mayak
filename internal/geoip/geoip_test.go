package geoip

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const table = `0.0.0.0,0.255.255.255,ZZ
1.0.0.0,1.0.0.255,AU
1.0.1.0,1.0.3.255,CN
1.0.4.0,203.0.112.255,ZZ
203.0.113.0,203.0.113.255,UA
203.0.114.0,255.255.255.255,ZZ
::,2001:db7:ffff:ffff:ffff:ffff:ffff:ffff,ZZ
2001:db8::,2001:db8:0:ffff:ffff:ffff:ffff:ffff,PL
2001:db8:1::,ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff,ZZ
`

func gz(s string) []byte {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	w.Write([]byte(s))
	w.Close()
	return b.Bytes()
}

func TestCountry(t *testing.T) {
	defer func(n int) { MinRanges = n }(MinRanges)
	MinRanges = 1
	for _, in := range [][]byte{[]byte(table), gz(table)} {
		db, err := Parse(bytes.NewReader(in))
		if err != nil {
			t.Fatal(err)
		}
		for ip, want := range map[string]string{
			"1.0.0.7": "AU", "1.0.2.9": "CN", "203.0.113.50": "UA", "::ffff:203.0.113.9": "UA",
			"203.0.114.1": "", "0.0.0.1": "", "2001:db8::5": "PL", "2001:db8:0:1::": "PL", "2001:db8:1::1": "", "::1": "",
		} {
			if got := db.Country(netip.MustParseAddr(ip)); got != want {
				t.Errorf("%s: %q, want %q", ip, got, want)
			}
		}
	}
	var none *DB
	if none.Country(netip.MustParseAddr("1.0.0.1")) != "" {
		t.Error("no table: no country")
	}
}

func TestParseRefuses(t *testing.T) {
	defer func(n int) { MinRanges = n }(MinRanges)
	MinRanges = 1
	for name, in := range map[string]string{
		"html page": "<html>error</html>",
		"bad code":  "1.0.0.0,1.0.0.255,Ukraine\n",
		"backwards": "1.0.0.9,1.0.0.1,AU\n",
		"unordered": "1.0.1.0,1.0.1.255,AU\n1.0.0.0,1.0.0.255,AU\n",
		"mixed":     "1.0.0.0,::1,AU\n",
		"empty":     "",
	} {
		if _, err := Parse(strings.NewReader(in)); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
	MinRanges = 100
	if _, err := Parse(strings.NewReader(table)); err == nil {
		t.Error("a table far too short was taken")
	}
	defer func(n int) { MaxRanges = n }(MaxRanges)
	MinRanges, MaxRanges = 1, 2
	if _, err := Parse(strings.NewReader(table)); err == nil {
		t.Error("a table without an end was taken")
	}
}

func TestSyncMonths(t *testing.T) {
	defer func(n int) { MinRanges = n }(MinRanges)
	MinRanges = 1
	var asked []string
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		asked = append(asked, r.URL.Path)
		if r.Header.Get("User-Agent") != "Mayak" {
			t.Errorf("User-Agent %q", r.Header.Get("User-Agent"))
		}
		if r.URL.Path != "/c-2026-11.csv.gz" { // December's is not out yet
			http.NotFound(w, r)
			return
		}
		w.Write(gz(table))
	}))
	defer srv.Close()
	dir := t.TempDir()
	now := time.Date(2026, 12, 1, 3, 0, 0, 0, time.UTC)
	s := &Service{Dir: dir, URL: srv.URL + "/c-{month}.csv.gz", Enabled: func() bool { return true }, Now: func() time.Time { return now }}
	if err := s.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if st := s.Status(); st.Month != "2026-11" || st.Ranges != 9 || st.Error != "" {
		t.Fatalf("status %+v", st)
	}
	if s.Country(netip.MustParseAddr("203.0.113.1")) != "UA" {
		t.Fatal("not in use")
	}
	// later the same day: December's still missing, November's kept, not fetched again
	hits.Store(0)
	if err := s.Sync(context.Background()); err != nil || hits.Load() != 1 {
		t.Fatalf("err %v, %d requests", err, hits.Load())
	}
	// a restart reads the kept file
	again := &Service{Dir: dir, Enabled: func() bool { return true }}
	if err := again.Load(); err != nil || again.Country(netip.MustParseAddr("2001:db8::1")) != "PL" || again.Status().Month != "2026-11" {
		t.Fatalf("reload: %v %+v", err, again.Status())
	}
	// a broken download leaves the table in use
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("<html>")) }))
	defer bad.Close()
	now = now.AddDate(0, 1, 0)
	s.URL = bad.URL + "/{month}"
	if err := s.Sync(context.Background()); err == nil {
		t.Fatal("garbage taken")
	}
	if s.Country(netip.MustParseAddr("203.0.113.1")) != "UA" || s.Status().Error == "" {
		t.Fatal("the old table must stay, the error be shown")
	}
}

// TestRealTable: the real monthly file, when given (MAYAK_GEOIP_FILE=path to
// a dbip-country-lite-*.csv.gz); skipped otherwise.
func TestRealTable(t *testing.T) {
	path := os.Getenv("MAYAK_GEOIP_FILE")
	if path == "" {
		t.Skip("MAYAK_GEOIP_FILE not set")
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	start := time.Now()
	db, err := Parse(f)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%d ranges, %d countries, read in %v", db.Ranges, len(db.codes)-1, time.Since(start))
	for ip, want := range map[string]string{"8.8.8.8": "US", "77.88.8.8": "RU", "193.0.6.139": "NL", "2a00:1450:4001:80b::200e": "DE"} {
		if got := db.Country(netip.MustParseAddr(ip)); got == "" {
			t.Errorf("%s: no country (expected something like %s)", ip, want)
		} else {
			t.Logf("%s → %s", ip, got)
		}
	} // the list generator (queue 34): every prefix is of the country, start and end
	for _, cc := range []string{"UA", "CN", "US"} {
		start := time.Now()
		ps := db.Prefixes(cc, true, true)
		t.Logf("%s: %d prefixes in %v", cc, len(ps), time.Since(start))
		checkPrefixes(t, db, cc, ps)
	}
}

// checkPrefixes: each prefix is of cc at its first and last address, and the
// prefixes are in order without overlapping.
func checkPrefixes(t *testing.T, db *DB, cc string, ps []netip.Prefix) {
	t.Helper()
	var prevLast netip.Addr
	for _, p := range ps {
		if p != p.Masked() {
			t.Fatalf("%s: not a network address", p)
		}
		first, last := p.Addr(), lastAddr(p)
		if db.Country(first) != cc || db.Country(last) != cc {
			t.Fatalf("%s: %s..%s is %s..%s, want %s", p, first, last, db.Country(first), db.Country(last), cc)
		}
		if prevLast.IsValid() && prevLast.Is4() == first.Is4() && !prevLast.Less(first) {
			t.Fatalf("%s overlaps or is out of order", p)
		}
		prevLast = last
	}
}

func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

func TestPrefixes(t *testing.T) {
	defer func(n int) { MinRanges = n }(MinRanges)
	MinRanges = 1
	const tbl = `0.0.0.0,0.255.255.255,ZZ
1.0.0.0,1.0.0.255,AU
1.0.1.0,1.0.3.255,CN
1.0.4.0,1.0.4.255,CN
1.0.5.0,255.255.255.127,ZZ
255.255.255.128,255.255.255.255,CN
::,2001:db7:ffff:ffff:ffff:ffff:ffff:ffff,ZZ
2001:db8::,2001:db8:0:ffff:ffff:ffff:ffff:ffff,PL
2001:db8:1::,fffe:ffff:ffff:ffff:ffff:ffff:ffff:ffff,ZZ
ffff::,ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff,CN
`
	db, err := Parse(strings.NewReader(tbl))
	if err != nil {
		t.Fatal(err)
	}
	str := func(ps []netip.Prefix) string {
		var s []string
		for _, p := range ps {
			s = append(s, p.String())
		}
		return strings.Join(s, " ")
	}
	for _, c := range []struct {
		cc     string
		v4, v6 bool
		want   string
	}{
		{"CN", true, false, "1.0.1.0/24 1.0.2.0/23 1.0.4.0/24 255.255.255.128/25"},
		{"CN", false, true, "ffff::/16"},
		{"PL", true, true, "2001:db8::/48"},
		{"AU", true, true, "1.0.0.0/24"},
		{"XX", true, true, ""},
	} {
		got := db.Prefixes(c.cc, c.v4, c.v6)
		if str(got) != c.want {
			t.Errorf("%s v4=%v v6=%v: %q, want %q", c.cc, c.v4, c.v6, str(got), c.want)
		}
		checkPrefixes(t, db, c.cc, got)
	}
	if got := strings.Join(db.Codes(), ","); got != "AU,CN,PL" {
		t.Errorf("codes: %s", got)
	}
}

// One country over the whole of IPv6: found by FuzzTable, it took all the
// memory there was (2^128 is no step an address can make).
func TestPrefixesOfTheWholeSpace(t *testing.T) {
	defer func(n int) { MinRanges = n }(MinRanges)
	MinRanges = 1
	db, err := Parse(strings.NewReader("0.0.0.0,255.255.255.255,UA\n::,ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff,UA\n"))
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(db.Prefixes("UA", true, true)); got != "[0.0.0.0/0 ::/0]" {
		t.Errorf("got %s", got)
	}
}
