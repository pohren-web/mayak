package poller

// SFP optics (SPEC M3.5): the ports with a cage from /interface ethernet,
// then `monitor ... once` of each — reads only, every few minutes (the
// slow cycle): optics change slowly, and the 5-minute history tier wants
// one point. A router without cages is never asked to monitor anything.

import (
	"context"
	"strings"

	"mayak/internal/fleet"
	"mayak/internal/routeros"
)

func sfpSnap(p routeros.SFPPort, r routeros.SFPReading) (fleet.SFPSnap, bool) {
	if !r.Present {
		return fleet.SFPSnap{}, false // an empty cage
	}
	return fleet.SFPSnap{Port: p.DefaultName, Name: p.Name, Vendor: r.Vendor, PartNumber: r.PartNumber, Type: r.Type,
		Wavelength: r.Wavelength, RxLoss: r.RxLoss, RxPower: r.RxPower, TxPower: r.TxPower, Temp: r.Temperature,
		Voltage: r.Voltage, BiasMA: r.BiasMA}, true
}

// sfpSSH: nil when /interface ethernet was not read (the old value stays).
func sfpSSH(run func(string) (string, error)) []fleet.SFPSnap {
	out, err := run(":put [/interface ethernet print as-value]")
	if err != nil {
		return nil
	}
	list := []fleet.SFPSnap{}
	for _, p := range routeros.SFPPorts(routeros.ParseAsValue(out)) {
		cmd, ok := routeros.SFPMonitorCommand(p.DefaultName)
		if !ok {
			continue
		}
		text, err := run(cmd)
		if err != nil {
			continue
		}
		if s, ok := sfpSnap(p, routeros.SFPFromRecord(routeros.ParseKV(text))); ok {
			list = append(list, s)
		}
	}
	return list
}

// sfpREST: the same over REST, all cages in one monitor request.
func sfpREST(ctx context.Context, c *routeros.REST) []fleet.SFPSnap {
	var eth []routeros.Record
	if c.Get(ctx, "/interface/ethernet", &eth) != nil {
		return nil
	}
	ports := routeros.SFPPorts(eth)
	list := []fleet.SFPSnap{}
	if len(ports) == 0 {
		return list
	}
	ids := make([]string, 0, len(ports))
	asked := []routeros.SFPPort{}
	byName := map[string]routeros.SFPPort{}
	for _, p := range ports {
		if p.ID == "" || strings.ContainsAny(p.ID, ",\"") {
			continue
		}
		ids = append(ids, p.ID)
		asked = append(asked, p)
		byName[p.Name] = p
	}
	var recs []routeros.Record
	if len(ids) == 0 || c.Monitor(ctx, "/interface/ethernet/monitor", strings.Join(ids, ","), &recs) != nil {
		return nil
	}
	for i, r := range recs {
		p, ok := byName[r["name"]]
		if !ok && r["name"] == "" && len(recs) == len(asked) { // an answer without names comes in the order asked
			p, ok = asked[i], true
		}
		if !ok {
			continue
		}
		if s, ok := sfpSnap(p, routeros.SFPFromRecord(r)); ok {
			list = append(list, s)
		}
	}
	return list
}

// ratesREST (queue 38): the negotiated rate of the running Ethernet ports,
// one monitor request for all of them; nil when not read.
func ratesREST(ctx context.Context, c *routeros.REST) map[string]string {
	var eth []routeros.Record
	if c.Get(ctx, "/interface/ethernet", &eth) != nil {
		return nil
	}
	ids := routeros.RunningEthernetIDs(eth)
	if len(ids) == 0 {
		return map[string]string{}
	}
	var recs []routeros.Record
	if c.Monitor(ctx, "/interface/ethernet/monitor", strings.Join(ids, ","), &recs) != nil {
		return nil
	}
	return routeros.RatesFromRecords(recs)
}
