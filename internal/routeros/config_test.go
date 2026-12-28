package routeros

import "testing"

// SPEC M17.1: :serialize to=json decoded to text: free text whole, durations
// back from their 1970 dates, numbers as written, lists joined; secrets gone.
func TestRecordsFromJSON(t *testing.T) {
	out := `[{".id":"*1","chain":"input","action":"drop","comment":"from WAN; logged","bytes":8812345,"disabled":false,` +
		`"timeout":"1970-01-03 04:05:06","creation-time":"2026-11-21 08:01:12","allowed-address":["10.99.0.2/32","10.99.0.3/32"],` +
		`"dst-port":23.000000,"minimum-version":7.600000,"ratio":0.500000},` +
		`{".id":"*2","chain":"forward","private-key":"x","preshared-key":"y","public-key":"pub","secret":"s","auth-key":"k","key":"z"}]`
	recs, err := RecordsFromJSON(out)
	if err != nil {
		t.Fatal(err)
	}
	r := recs[0]
	for k, want := range map[string]string{"comment": "from WAN; logged", "bytes": "8812345", "disabled": "false", "timeout": "2d4h5m6s",
		"creation-time": "2026-11-21 08:01:12", "allowed-address": "10.99.0.2/32,10.99.0.3/32",
		"dst-port": "23", "minimum-version": "7.6", "ratio": "0.5"} { // CHR 7.24: :serialize writes "%f"
		if r[k] != want {
			t.Errorf("%s = %q, want %q", k, r[k], want)
		}
	}
	s := WithoutSecrets(recs)[1]
	if len(s) != 3 || s["public-key"] != "pub" || s["chain"] != "forward" {
		t.Fatalf("secrets left: %v", s)
	}
	if one, err := RecordsFromJSON(`{"name":"main"}`); err != nil || len(one) != 1 || one[0]["name"] != "main" {
		t.Fatalf("one record: %v %v", one, err)
	}
	if empty, err := RecordsFromJSON(""); err != nil || empty == nil || len(empty) != 0 {
		t.Fatalf("empty: %v %v", empty, err)
	}
	if _, err := RecordsFromJSON("bad command name serialize"); err == nil {
		t.Fatal("an error text decoded")
	}
}

// RouterOS prints a count-only result itself, and :put prints it again
// (CHR 7.24.4): "0\r\n0".
func TestCountOf(t *testing.T) {
	for out, want := range map[string]int{"0\r\n0": 0, "12\r\n12\r\n": 12, "7": 7, " 5 \n": 5} {
		if n, err := CountOf(out); err != nil || n != want {
			t.Errorf("%q → %d %v, want %d", out, n, err, want)
		}
	}
	for _, bad := range []string{"", "1\r\n2", "bad command name", "\r\n"} {
		if _, err := CountOf(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
