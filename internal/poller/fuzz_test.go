package poller

// Fuzz test of the firewall exposure judgement (overnight fuzzing,
// the review of 2026-12-17): the router's own filter rules and
// interface lists, as :serialize gives them.

import (
	"reflect"
	"testing"
	"time"

	"mayak/internal/routeros"
)

// FuzzExposure: any filter, lists and members; the judgement never panics,
// ends in time, is the same every time, gives one of the four verdicts for
// each service, and a rule it names is one of the filter's.
func FuzzExposure(f *testing.F) {
	f.Add(`[{"chain":"input","action":"accept","connection-state":"established,related,untracked"},{"chain":"input","action":"drop","in-interface-list":"!LAN"}]`,
		`[{"name":"WAN"},{"name":"LAN"},{"name":"WAN2","include":"WAN"}]`, `[{"list":"WAN","interface":"ether1"},{"list":"LAN","interface":"bridge"}]`, uint16(22), "ether1")
	f.Add(`[{"chain":"input","action":"accept","protocol":"tcp","dst-port":"22,8000-9000"},{"chain":"input","action":"drop","src-address-list":"!trusted"}]`,
		`[{"name":"a","include":"b,c","exclude":"d"},{"name":"b","include":"c"},{"name":"c"},{"name":"d","include":"a"}]`, `[{"list":"c","interface":"lte1"}]`, uint16(8291), "lte1")
	f.Add(`[{"chain":"input","action":"jump","jump-target":"x"},{"chain":"input","action":"drop","in-interface-list":"a","src-address":"!10.0.0.0/8","dst-port":"ssh"}]`,
		`[{"name":"a","include":"a"}]`, `[]`, uint16(80), "ether2")
	// queue 182, 184: chains, their ends, and TCP flags
	f.Add(`[{"chain":"input","action":"jump","jump-target":"a","src-address":"!10.0.0.0/8"},{"chain":"a","action":"return","time":"8h"},{"chain":"a","action":"jump","jump-target":"b"},{"chain":"b","action":"drop","port":"0"},{"chain":"b","action":"jump","jump-target":"a"}]`,
		`[]`, `[]`, uint16(22), "ether1")
	f.Add(`[{"chain":"input","action":"drop","protocol":"tcp","tcp-flags":"!fin,!syn,!rst,!ack"},{"chain":"input","action":"accept","tcp-flags":"syn,!ack"},{"chain":"input","action":"return"}]`, `[]`, `[]`, uint16(22), "ether1")
	f.Fuzz(func(t *testing.T, filterJSON, listsJSON, membersJSON string, port uint16, uplink string) {
		filter, err1 := routeros.RecordsFromJSON(filterJSON)
		lists, err2 := routeros.RecordsFromJSON(listsJSON)
		members, err3 := routeros.RecordsFromJSON(membersJSON)
		if err1 != nil || err2 != nil || err3 != nil {
			t.Skip()
		}
		tables := []ConfigTable{{Name: "Filter", Rows: filter}, {Name: "Lists", Rows: lists}, {Name: "Members", Rows: members}}
		svc := []OpenPort{{"ssh", int(port)}, {"winbox", 8291}}
		judge := func() []Exposure {
			done := make(chan []Exposure, 1)
			go func() { done <- ExposureOf(svc, []string{uplink, "ether1"}, tables) }()
			select {
			case out := <-done:
				return out
			case <-time.After(10 * time.Second):
				t.Fatalf("ExposureOf ran for more than 10 s (%d rules, %d lists, %d members)", len(filter), len(lists), len(members))
				return nil
			}
		}
		out := judge()
		if len(out) != len(svc) {
			t.Fatalf("%d verdicts for %d services", len(out), len(svc))
		}
		for _, e := range out {
			switch e.Verdict {
			case "closed", "open", "unclear", "unknown":
			default:
				t.Fatalf("verdict %q", e.Verdict)
			}
			if e.Rule != nil && (*e.Rule < 0 || *e.Rule >= len(filter)) {
				t.Fatalf("rule #%d of %d", *e.Rule, len(filter))
			}
		}
		if again := judge(); !reflect.DeepEqual(out, again) {
			t.Fatalf("two judgements differ:\n%+v\n%+v", out, again)
		}
	})
}
