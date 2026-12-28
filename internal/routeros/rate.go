package routeros

// The negotiated rate of the running Ethernet ports (queue 38, SPEC M4.1):
// what `/interface ethernet monitor ... once` calls "rate" ("1Gbps",
// "100Mbps", "10Gbps"). Read every few minutes with the slow cycle; only
// running ports are asked, so a router with no link asks nothing.

import (
	"regexp"
	"strings"
)

// EthernetRatesCommand prints "name|rate" for every running Ethernet port,
// in one SSH command: monitor once each, read only.
const EthernetRatesCommand = `:foreach i in=[/interface ethernet find where running] do={:local n [/interface ethernet get $i name]; /interface ethernet monitor $i once do={:put ($n . "|" . $rate)}}`

var rateRe = regexp.MustCompile(`^[0-9]+(\.[0-9]+)?[MG]bps$`)

// ValidRate: a rate as RouterOS writes it; anything else is not kept.
func ValidRate(s string) bool { return rateRe.MatchString(s) }

// ParseRates reads the output of EthernetRatesCommand. A port whose rate is
// empty or not a rate (no link negotiated, a virtual port) is left out.
func ParseRates(out string) map[string]string {
	m := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		name, rate, ok := strings.Cut(strings.TrimSpace(line), "|")
		if !ok || name == "" || !ValidRate(rate) {
			continue
		}
		m[name] = rate
	}
	return m
}

// RatesFromRecords: the same from the REST monitor answer (name, rate).
func RatesFromRecords(recs []Record) map[string]string {
	m := map[string]string{}
	for _, r := range recs {
		if r["name"] != "" && ValidRate(r["rate"]) {
			m[r["name"]] = r["rate"]
		}
	}
	return m
}

// RunningEthernetIDs: the .id of the running ports of /interface/ethernet
// (REST), for one monitor request.
func RunningEthernetIDs(recs []Record) []string {
	var ids []string
	for _, r := range recs {
		if r["running"] == "true" && r["disabled"] != "true" && r[".id"] != "" && !strings.ContainsAny(r[".id"], ",\"") {
			ids = append(ids, r[".id"])
		}
	}
	return ids
}
