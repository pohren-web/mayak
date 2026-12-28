package routeros

import (
	"reflect"
	"testing"
)

func TestParseRates(t *testing.T) {
	out := "ether1|1Gbps\r\nether2|100Mbps\nsfp-sfpplus1|10Gbps\nether3|\nether4|2.5Gbps\nbad line\n|1Gbps\nether5|10G-baseT\n"
	want := map[string]string{"ether1": "1Gbps", "ether2": "100Mbps", "sfp-sfpplus1": "10Gbps", "ether4": "2.5Gbps"}
	if got := ParseRates(out); !reflect.DeepEqual(got, want) {
		t.Fatalf("%v", got)
	}
	if got := ParseRates(""); len(got) != 0 {
		t.Fatalf("empty: %v", got)
	}
	recs := []Record{{"name": "ether1", "rate": "1Gbps", "status": "link-ok"}, {"name": "ether2", "status": "no-link"}, {"rate": "1Gbps"}}
	if got := RatesFromRecords(recs); !reflect.DeepEqual(got, map[string]string{"ether1": "1Gbps"}) {
		t.Fatalf("REST: %v", got)
	}
	eth := []Record{{".id": "*1", "running": "true"}, {".id": "*2", "running": "false"}, {".id": "*3", "running": "true", "disabled": "true"}, {".id": "*4,x", "running": "true"}}
	if got := RunningEthernetIDs(eth); !reflect.DeepEqual(got, []string{"*1"}) {
		t.Fatalf("ids: %v", got)
	}
}
