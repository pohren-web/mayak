package routeros

// LTE (SPEC M4.8, the read part): which LTE interfaces a router has, and
// what `/interface lte monitor <interface> once` tells about the radio.
// Only reads; the subscriber's identifiers (IMSI, ICCID) and the modem's
// IMEI are never taken.
//
// The text form, from MikroTik's public manual (LTE, "monitor"):
//
//	  registration-status: registered
//	     current-operator: 25503
//	    access-technology: Evolved 3G (LTE)
//	       current-cellid: 44436007
//	           phy-cellid: 304
//	         primary-band: B3@20Mhz earfcn: 1300 phy-cellid: 304
//	                 rssi: -73dBm
//	                 rsrp: -102dBm
//	                 rsrq: -13dB
//	                 sinr: 9dB
//
// REST answers the same keys in a JSON object; the numbers are read with or
// without their unit.

import (
	"regexp"
	"strings"
)

// ltePortRe: the default-name of an LTE interface (lte1, lte2); only these
// characters, so the name is safe inside a command.
var ltePortRe = regexp.MustCompile(`^lte[a-z0-9-]{0,20}$`)

// LTEPort is an LTE interface: its default-name (the key of its history)
// and its name now.
type LTEPort struct {
	ID          string // .id, for REST
	DefaultName string
	Name        string
	ByName      bool // the router listed no default-name: found by its name
}

// LTEPorts picks the LTE interfaces from /interface lte records.
func LTEPorts(recs []Record) []LTEPort {
	var out []LTEPort
	for _, r := range recs {
		dn, byName := r["default-name"], false
		if dn == "" { // a RouterOS that lists none: the name, when it is one
			dn, byName = r["name"], true
		}
		if !ltePortRe.MatchString(dn) {
			continue
		}
		name := r["name"]
		if name == "" {
			name = dn
		}
		out = append(out, LTEPort{ID: r[".id"], DefaultName: dn, Name: name, ByName: byName})
	}
	return out
}

// LTEMonitorCommand: the SSH command that reads one LTE interface once.
func LTEMonitorCommand(p LTEPort) (string, bool) {
	if !ltePortRe.MatchString(p.DefaultName) {
		return "", false
	}
	key := "default-name"
	if p.ByName {
		key = "name"
	}
	return `/interface lte monitor [find ` + key + `="` + p.DefaultName + `"] once`, true
}

// LTEReading is what the modem reports; nil = not reported.
type LTEReading struct {
	Registration, Operator, Technology string
	CellID, PhyCellID, Band            string
	RSRP, RSRQ, SINR, RSSI             *float64
}

// LTEFromRecord reads one monitor answer (text form through ParseKV, or the
// REST object). Only the radio and the network: identifiers are dropped.
//
// A real FG621-EA on RouterOS 7.25.3 gave neither registration-status nor
// access-technology but "status: running" and "data-class: LTE" (seen on the
// installed 0.7.89).
func LTEFromRecord(r Record) LTEReading {
	band, cell := lteBand(r["primary-band"])
	l := LTEReading{
		Registration: clip(r["registration-status"]),
		Operator:     clip(r["current-operator"]),
		Technology:   clip(r["access-technology"]),
		CellID:       clip(r["current-cellid"]),
		PhyCellID:    clip(r["phy-cellid"]),
		Band:         band,
		RSRP:         unitNumber(r["rsrp"], "dBm"),
		RSRQ:         unitNumber(r["rsrq"], "dB"),
		SINR:         unitNumber(r["sinr"], "dB"),
		RSSI:         unitNumber(r["rssi"], "dBm"),
	}
	if l.PhyCellID == "" {
		l.PhyCellID = cell
	}
	if l.Technology == "" {
		l.Technology = clip(r["data-class"])
	}
	if l.Registration == "" && !l.Empty() { // a status alone ("no SIM") is no reading
		l.Registration = clip(r["status"])
	}
	return l
}

// lteBand: "B1@15MHz earfcn: 125 phy-cellid: 465" -> the band and the cell.
func lteBand(v string) (band, cell string) {
	band, _, _ = strings.Cut(v, " earfcn:")
	band, _, _ = strings.Cut(band, " phy-cellid:")
	if _, after, ok := strings.Cut(v, "phy-cellid:"); ok {
		if f := strings.Fields(after); len(f) > 0 {
			cell = clip(f[0])
		}
	}
	return clip(band), cell
}

// Empty: nothing worth keeping (a modem without a SIM, or not answering).
func (l LTEReading) Empty() bool {
	return l.Registration == "" && l.Operator == "" && l.RSRP == nil && l.RSSI == nil && l.SINR == nil && l.RSRQ == nil
}
