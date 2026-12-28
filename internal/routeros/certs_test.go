package routeros

import "testing"

func TestCertsFromRecords(t *testing.T) {
	got := CertsFromRecords([]Record{
		{"name": "www", "common-name": "chr.test", "invalid-after": "2036-10-11 14:07:15"},
		{"name": "old", "common-name": "old.test", "invalid-after": "oct/11/2036 14:07:15"},
		{"name": "request", "common-name": "not signed yet"},
		{"name": "", "invalid-after": "2036-10-11 14:07:15"},
		{"name": "bad", "invalid-after": "soon"},
	})
	if len(got) != 2 {
		t.Fatalf("%d certificates, want 2: %+v", len(got), got)
	}
	for _, c := range got {
		if c.InvalidAfter.UTC().Format("2006-01-02 15:04:05") != "2036-10-11 14:07:15" {
			t.Errorf("%s: %s", c.Name, c.InvalidAfter)
		}
	}
	if got[0].CommonName != "chr.test" {
		t.Errorf("common name %q", got[0].CommonName)
	}
}
