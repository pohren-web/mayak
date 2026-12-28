package routeros

// Fuzz tests of the RouterOS output parsers (overnight fuzzing,
// the review of 2026-12-17). A router - or whoever answers in its
// place - chooses these bytes: nothing may panic or hang, and the
// decoders keep their round trips.

import (
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

// fuzzFixtures: every masked real RouterOS output in test/fixtures/routeros.
func fuzzFixtures(f *testing.F, ext string) []string {
	var out []string
	filepath.Walk(filepath.Join("..", "..", "test", "fixtures", "routeros"), func(p string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() && strings.HasSuffix(p, ext) {
			if b, err := os.ReadFile(p); err == nil {
				out = append(out, string(b))
			}
		}
		return nil
	})
	if len(out) == 0 {
		f.Fatalf("no %s fixtures", ext)
	}
	return out
}

var fuzzConsoleSeeds = []string{
	"uptime: 1w2d3h\r\nversion: 7.24.4 (stable)\r\ncpu-load: 5%\r\nfree-memory: 645.1MiB\r\ntotal-memory: 1024.0MiB\r\n",
	"Columns: NAME, VALUE, TYPE\r\n#  NAME             VALUE  TYPE\r\n0  cpu-temperature  45     C\r\n1  voltage          24.1   V\r\n",
	"Flags: X - DISABLED; R - RUNNING\r\n 0  R  name=\"ether1\" type=ether mac-address=02:00:00:00:00:01\r\n      last-link-up-time=2026-09-19 05:30:40\r\n 1 X ;;; spare\r\n      name=ether2\r\n",
	".id=*1;name=a;tagged=ether1;ether2;.id=*2;name=b",
	"0\r\n0",
	"bad command name serialize (line 1 column 2)",
	"failure: (/ip/address/add (address); line 1)",
	"channel: stable\r\ninstalled-version: 7.24.4\r\nlatest-version: 7.25\r\nstatus: New version is available\r\n",
}

// FuzzConsoleOutput: any text an SSH command may print, through every
// console parser and the typed views built on them.
func FuzzConsoleOutput(f *testing.F) {
	for _, s := range fuzzConsoleSeeds {
		f.Add(s)
	}
	for _, s := range fuzzFixtures(f, ".txt") {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, text string) {
		kv := ParseKV(text)
		ResourceFromRecord(kv)
		ResourceFromText(text)
		UpdateCheckFromText(text)
		tab := ParseTable(text)
		s := Sensors(tab)
		s.Temperature()
		s.Voltage()
		if l := s.List(); len(l) > maxSensors {
			t.Fatalf("%d sensors", len(l))
		}
		for _, it := range ParseDetail(text) {
			if it.Fields == nil || it.Flags == nil {
				t.Fatalf("item without maps: %+v", it)
			}
		}
		InterfacesFromDetail(text)
		recs := ParseAsValue(text)
		for _, r := range recs {
			if len(r) == 0 {
				t.Fatalf("an empty record from %q", text)
			}
		}
		ResourceFromAsValue(text)
		InterfacesFromAsValue(text)
		AddressesFromAsValue(text)
		fuzzRecordViews(t, recs)
		if line, failed := CommandFailed(text); failed && !strings.Contains(text, line) {
			t.Fatalf("CommandFailed gave %q, not in the output", line)
		}
		CountOf(text)
		Identity(text)
	})
}

// fuzzRecordViews: the typed views of records, with their invariants.
func fuzzRecordViews(t *testing.T, recs []Record) {
	t.Helper()
	ServicesFromRecords(recs)
	NeighborsFromRecords(recs)
	AddressesFromRecords(recs)
	AddressesByInterface(recs)
	Counters(recs)
	CertsFromRecords(recs)
	BGPSessionsFromRecords(recs)
	Sensors(recs).List()
	for port, r := range VLANRoles(recs) {
		if port == "" || len(r.IDs) > 64 || !sort.IntsAreSorted(r.IDs) {
			t.Fatalf("VLAN role of %q: %+v", port, r)
		}
		switch r.Role {
		case "access", "trunk", "hybrid":
		default:
			t.Fatalf("VLAN role %q", r.Role)
		}
	}
	byMAC := map[string][]Record{}
	for _, r := range recs {
		if m, ok := CleanMAC(r["mac-address"]); ok {
			byMAC[m] = append(byMAC[m], r)
			ARPAddress(recs, m)
		}
	}
	n := NeighborsFromRecords(recs)
	ARPWanted(n, 8)
	FillFromARP(n, byMAC)
}

// FuzzRecordsFromJSON: any answer of `:put [:serialize to=json [...]]`.
func FuzzRecordsFromJSON(f *testing.F) {
	for _, s := range fuzzFixtures(f, ".json") {
		f.Add(s)
	}
	for _, s := range []string{
		`{"name":"main"}`, ``, `bad command name serialize`, `[{"dst-port":23.000000,"chain":"input","uptime":"1970-01-02 03:04:05"}]`,
		`[{"a":[1,"x",true,null,{"b":2}],"secret":"s","pre-shared-key":"k","public-key":"p"}]`, `[1]`, `"x"`, `[{"n":1e400}]`,
		`{"uptime":"1970-01-01 00:00:10","version":"7.24.4 (stable)","cpu-load":3,"free-memory":100,"total-memory":200}`,
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, text string) {
		recs, err := RecordsFromJSON(text)
		if err == nil && recs == nil {
			t.Fatalf("nil records without an error")
		}
		for _, r := range WithoutSecrets(recs) {
			for k := range r {
				if k != "public-key" && secretField.MatchString(k) {
					t.Fatalf("secret field %q kept", k)
				}
			}
		}
		fuzzRecordViews(t, recs)
		ResourceFromJSON(text)
	})
}

// FuzzJSONNumber: a number :serialize wrote keeps its value (the "%f"
// zeros it adds are dropped, nothing else).
func FuzzJSONNumber(f *testing.F) {
	for _, s := range []string{"23.000000", "7.600000", "0.000000", "-1.500000", "100", "1e5", "10.000000", "-0.000000"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		var n json.Number
		if json.Unmarshal([]byte(s), &n) != nil {
			t.Skip()
		}
		got := jsonText(n)
		a, err1 := strconv.ParseFloat(n.String(), 64)
		b, err2 := strconv.ParseFloat(got, 64)
		if err1 == nil && (err2 != nil || a != b) {
			t.Fatalf("number %s read as %q", n, got)
		}
	})
}

// FuzzDuration: every duration form; a duration read back from its
// printed form is the same to the second.
func FuzzDuration(f *testing.F) {
	for _, s := range []string{"1w9h15m28s", "45m", "1s500ms", "1w09:15:28", "3d02:01:00", "09:15:28", "1970-01-08 09:15:28",
		"00:00:32.250", "750ms", "32s250ms", "", "1d", "99999999999999999999w", "-1s", "1w-1d00:00:00"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		BGPUptime(s)
		d, err := ParseDuration(s)
		if err != nil {
			return
		}
		if d < 0 {
			t.Fatalf("ParseDuration(%q) = %v, negative", s, d)
		}
		p := FormatDuration(d)
		back, err := ParseDuration(p)
		if err != nil || back != d.Truncate(time.Second) {
			t.Fatalf("ParseDuration(%q) = %v, printed %q, read back %v (%v)", s, d, p, back, err)
		}
	})
}

// unquote reads a RouterOS string literal as Quote writes it.
func unquote(t *testing.T, q string) string {
	t.Helper()
	if len(q) < 2 || q[0] != '"' || q[len(q)-1] != '"' {
		t.Fatalf("not a literal: %q", q)
	}
	q = q[1 : len(q)-1]
	var b strings.Builder
	for i := 0; i < len(q); i++ {
		c := q[i]
		if c == '"' {
			t.Fatalf("an unescaped quote inside %q", q)
		}
		if c != '\\' {
			b.WriteByte(c)
			continue
		}
		i++
		if i >= len(q) {
			t.Fatalf("a backslash at the end of %q", q)
		}
		switch q[i] {
		case '\\', '"', '$', '?':
			b.WriteByte(q[i])
		case 'n':
			b.WriteByte('\n')
		case 'r':
			b.WriteByte('\r')
		case 't':
			b.WriteByte('\t')
		default:
			if i+1 >= len(q) {
				t.Fatalf("a short escape in %q", q)
			}
			v, err := strconv.ParseUint(q[i:i+2], 16, 8)
			if err != nil {
				t.Fatalf("escape %q in %q", q[i:i+2], q)
			}
			b.WriteByte(byte(v))
			i++
		}
	}
	return b.String()
}

// FuzzQuote: any text as a RouterOS literal - printable ASCII only, no
// "$" or "?" left bare, and read back unchanged.
func FuzzQuote(f *testing.F) {
	for _, s := range []string{"", "a b", `"\$?`, "line1\nline2\r\n", "ü\x00\x7f\xff", "$(x)", "[/system reboot]"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		q := Quote(s)
		for i := 0; i < len(q); i++ {
			if q[i] < 0x20 || q[i] >= 0x7f {
				t.Fatalf("byte %#x in %q", q[i], q)
			}
			if (q[i] == '$' || q[i] == '?') && (i == 0 || q[i-1] != '\\') {
				t.Fatalf("bare %c in %q", q[i], q)
			}
		}
		if back := unquote(t, q); back != s {
			t.Fatalf("Quote(%q) = %s reads back as %q", s, q, back)
		}
		AsScript(s)
		DeployScript(s, s, len(s)%2 == 0, len(s)%3 == 0)
	})
}

var fuzzVersionSeeds = []string{"7.24.4", "7.24", "7.9", "7.10", "7.25beta2", "7.25rc1", "7.25alpha", "6.49.8", "7.24.4 (stable)",
	"7.22.1 (stable) 2026-03-23 14:35:15", "7.25.3 2026-12-07 12:09:26", "", " ", "7..1", "x", "7.13+,6.49.8+"}

// FuzzVersions: CompareVersions is an order (reflexive, antisymmetric,
// transitive); the version helpers never panic; CleanVersion is stable.
func FuzzVersions(f *testing.F) {
	for i, a := range fuzzVersionSeeds {
		f.Add(a, fuzzVersionSeeds[(i+1)%len(fuzzVersionSeeds)], fuzzVersionSeeds[(i+5)%len(fuzzVersionSeeds)])
	}
	f.Fuzz(func(t *testing.T, a, b, c string) {
		if CompareVersions(a, a) != 0 {
			t.Fatalf("%q != itself", a)
		}
		ab, ba := CompareVersions(a, b), CompareVersions(b, a)
		if ab != -ba {
			t.Fatalf("compare(%q, %q) = %d, compare back = %d", a, b, ab, ba)
		}
		bc, ac := CompareVersions(b, c), CompareVersions(a, c)
		if ab <= 0 && bc <= 0 && ac > 0 {
			t.Fatalf("%q <= %q <= %q but %q > %q", a, b, c, a, c)
		}
		Allowed(a, b)
		Allowed(c, a)
		for _, s := range []string{a, b, c} {
			IsRouterOSVersion(s)
			if cv := CleanVersion(s); CleanVersion(cv) != cv {
				t.Fatalf("CleanVersion(%q) = %q, again %q", s, cv, CleanVersion(cv))
			}
		}
	})
}

// FuzzValues: the small decoders of single values.
func FuzzValues(f *testing.F) {
	for _, s := range []string{"645.1MiB", "128.0MiB", "96137216", "1.5 GiB", "2036-10-11 14:07:15", "oct/11/2036 14:07:15", "Oct/11/2036 14:07:15",
		"02:00:00:00:00:01", "02-00-00-00-00-01", "router\x00", "x"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if v, err := ParseBytes(s); err == nil && (v < 0 || math.IsNaN(v)) {
			t.Fatalf("ParseBytes(%q) = %v", s, v)
		}
		parseCertTime(s)
		if m, ok := CleanMAC(s); ok {
			if _, ok2 := CleanMAC(m); !ok2 {
				t.Fatalf("CleanMAC(%q) = %q, not clean itself", s, m)
			}
			if !regexp.MustCompile(`^[0-9A-F:]+$`).MatchString(m) {
				t.Fatalf("CleanMAC(%q) = %q", s, m)
			}
			ARPCommand(m)
			ARPPath(m)
		}
		if id := Identity(s); id != "" && (len(id) > 64 || strings.ContainsAny(id, "\r\n\x00")) {
			t.Fatalf("Identity(%q) = %q", s, id)
		}
		SplitVersion(s)
	})
}
