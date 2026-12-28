package poller

// Findings of the independent check of 2026-12-23
// (the review of 2026-12-23): each test failed before.

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"mayak/internal/fleet"
)

// Silent, then the link itself goes down for one probe, then all is well.
func TestSilentDownAnswers(t *testing.T) {
	old := linkBudget
	linkBudget = 20 * time.Second
	defer func() { linkBudget = old }()
	var asked []string
	st, pub, prov := &linkStore{}, &linkEvents{}, deadPinger{dead: map[string]bool{}, asked: &asked}
	p := &Poller{Store: st, Provider: prov, Pub: pub, LinkTargets: func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("192.0.2.1")} }}
	round := func(running bool) {
		p.linkAt.Delete(int64(1))
		p.probeLinks(context.Background(), fleet.Target{ID: 1, Method: "ssh"}, fleet.Snapshot{Status: "online", Interfaces: []fleet.IfaceSnap{{Name: "lte1", Uplink: true, Running: running}}})
	}
	round(true)
	prov.dead["lte1"] = true
	round(true)
	round(false)
	delete(prov.dead, "lte1")
	round(true)
	if len(pub.got) != 2 || !strings.Contains(pub.got[0], "silent") || !strings.Contains(pub.got[1], "answers") {
		t.Errorf("told %v, want silent, then answers", pub.got)
	}
}
