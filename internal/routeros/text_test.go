package routeros

import "testing"

func TestText(t *testing.T) {
	for in, want := range map[string]string{
		"Depo7-\x8f\x8a":          "Depo7-ПК", // 866: what Windows tells the DHCP server
		"\xe1\xaa\xab\xa0\xa4":    "склад",    // 866, small letters
		"\xd1\xea\xeb\xe0\xe4 2":  "Склад 2",  // 1251: WinBox
		"\xb2\xe2\xe0\xed":        "Іван",
		"Склад-\x8f\x8a":          "Склад-ПК", // both in one answer
		"Цех, ether1":             "Цех, ether1",
		"plain":                   "plain",
		"odd \x81\xd8\x81 stays ": "odd \x81\xd8\x81 stays ",
	} {
		if got := Text(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
	recs, err := RecordsFromJSON("[{\"host-name\":\"ASUS-\x8f\x8a\"}]")
	if err != nil || recs[0]["host-name"] != "ASUS-ПК" {
		t.Errorf("JSON: %v %v", recs, err)
	}
	if r := ParseAsValue(".id=*1;host-name=ASUS-\x8f\x8a"); r[0]["host-name"] != "ASUS-ПК" {
		t.Errorf("as-value: %v", r)
	}
}
