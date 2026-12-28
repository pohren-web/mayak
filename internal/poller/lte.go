package poller

// LTE (SPEC M4.8, the read part): the LTE interfaces from /interface lte,
// then `monitor ... once` of each — reads only, every few minutes (the slow
// cycle, as SFP): the 5-minute history tier wants one point. A router
// without an LTE interface is never asked to monitor anything; one without
// the lte package refuses the print once and is not asked again (refusing).

import (
	"context"
	"strings"

	"mayak/internal/fleet"
	"mayak/internal/routeros"
)

func lteSnap(p routeros.LTEPort, r routeros.LTEReading) fleet.LTESnap {
	return fleet.LTESnap{Port: p.DefaultName, Name: p.Name, Registration: r.Registration, Operator: r.Operator,
		Technology: r.Technology, Band: r.Band, CellID: r.CellID, PhyCellID: r.PhyCellID,
		RSRP: r.RSRP, RSRQ: r.RSRQ, SINR: r.SINR, RSSI: r.RSSI}
}

// hasLTE: whether the polled interfaces include an LTE one (type "lte"); the
// print is not even asked otherwise.
func hasLTE(ifaces []fleet.IfaceSnap) bool {
	for _, i := range ifaces {
		if strings.EqualFold(i.Type, "lte") {
			return true
		}
	}
	return false
}

// lteSSH: nil when /interface lte was not read (the old value stays).
func lteSSH(run func(string) (string, error)) []fleet.LTESnap {
	out, err := run(":put [/interface lte print as-value]")
	if err != nil {
		return nil
	}
	list := []fleet.LTESnap{}
	for _, p := range routeros.LTEPorts(routeros.ParseAsValue(out)) {
		cmd, ok := routeros.LTEMonitorCommand(p)
		if !ok {
			continue
		}
		text, err := run(cmd)
		if err != nil {
			continue
		}
		if r := routeros.LTEFromRecord(routeros.ParseKV(text)); !r.Empty() {
			list = append(list, lteSnap(p, r))
		}
	}
	return list
}

// lteREST: the same over REST, all LTE interfaces in one monitor request.
func lteREST(ctx context.Context, c *routeros.REST) []fleet.LTESnap {
	var recs []routeros.Record
	if c.Get(ctx, "/interface/lte", &recs) != nil {
		return nil
	}
	ports := routeros.LTEPorts(recs)
	list := []fleet.LTESnap{}
	ids, asked, byName := []string{}, []routeros.LTEPort{}, map[string]routeros.LTEPort{}
	for _, p := range ports {
		if p.ID == "" || strings.ContainsAny(p.ID, ",\"") {
			continue
		}
		ids, asked = append(ids, p.ID), append(asked, p)
		byName[p.Name] = p
	}
	if len(ids) == 0 {
		return list
	}
	var mon []routeros.Record
	if c.Monitor(ctx, "/interface/lte/monitor", strings.Join(ids, ","), &mon) != nil {
		return nil
	}
	for i, r := range mon {
		p, ok := byName[r["name"]]
		if !ok && r["name"] == "" && len(mon) == len(asked) { // an answer without names comes in the order asked
			p, ok = asked[i], true
		}
		if !ok {
			continue
		}
		if rd := routeros.LTEFromRecord(r); !rd.Empty() {
			list = append(list, lteSnap(p, rd))
		}
	}
	return list
}
