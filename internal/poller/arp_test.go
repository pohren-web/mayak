package poller

import (
	"errors"
	"fmt"
	"testing"

	"mayak/internal/routeros"
)

// SPEC M16.9: the ARP table is asked one MAC at a time, only for neighbours
// that reported no address, at most arpPerPoll a cycle; the first refused
// read ends it.
func TestFillFromARP(t *testing.T) {
	var asked []string
	read := func(mac string) ([]routeros.Record, error) {
		asked = append(asked, mac)
		return []routeros.Record{{"address": "10.0.0.7", "mac-address": mac, "status": "reachable"}}, nil
	}
	fillFromARP([]routeros.Neighbor{{Address: "10.0.0.2", MAC: "AA:AA:AA:AA:AA:01"}}, read)
	if len(asked) != 0 {
		t.Fatalf("every neighbour had an address, asked %v", asked)
	}

	list := []routeros.Neighbor{{Address: "10.0.0.2", MAC: "AA:AA:AA:AA:AA:01"}, {MAC: "aa:aa:aa:aa:aa:02"}, {MAC: "x; /system reboot"}}
	fillFromARP(list, read)
	if fmt.Sprint(asked) != "[AA:AA:AA:AA:AA:02]" {
		t.Fatalf("asked %v", asked)
	}
	if list[1].Address != "10.0.0.7" || !list[1].FromARP || list[2].Address != "" {
		t.Fatalf("filled %+v", list)
	}

	many := make([]routeros.Neighbor, 40)
	for i := range many {
		many[i].MAC = fmt.Sprintf("AA:AA:AA:AA:AA:%02X", i+16)
	}
	asked = nil
	fillFromARP(many, read)
	if len(asked) != arpPerPoll {
		t.Fatalf("asked %d MACs, want %d", len(asked), arpPerPoll)
	}

	asked = nil
	refused := func(mac string) ([]routeros.Record, error) {
		asked = append(asked, mac)
		return nil, errors.New("no permission")
	}
	fillFromARP(many, refused)
	if len(asked) != 1 {
		t.Fatalf("asked again after a refusal: %v", asked)
	}
	if snaps := neighborSnaps(list); !snaps[1].FromARP || snaps[0].FromARP {
		t.Fatalf("snaps %+v", snaps)
	}
}
