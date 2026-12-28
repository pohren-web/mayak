package routeros

// Fuzz tests of what came after 2026-12-17 (queue 132): Wi-Fi, LTE, SFP,
// routing, tunnels, accounts, DHCP pools, the login log, the delay probe.

import (
	"testing"
	"time"
	"unicode/utf8"
)

// readings: a print of the router as the program gets it, in every form.
func readings(text string) (all [][]Record) {
	all = append(all, ParseAsValue(text), ParseTable(text), []Record{ParseKV(text)})
	if recs, err := RecordsFromJSON(text); err == nil {
		all = append(all, recs)
	}
	if recs, err := RecordsFromJSONLines(text); err == nil {
		all = append(all, recs)
	}
	return all
}

func FuzzReadings(f *testing.F) {
	for _, ext := range []string{".txt", ".json"} {
		for _, text := range fuzzFixtures(f, ext) {
			f.Add(text)
		}
	}
	f.Add(`[{"name":"wifi1","configuration.ssid":"a\tb","signal":"-61@6Mbps","mac-address":"02:00:00:00:00:01","uptime":"1w2d","caps-man":"cap1"}]`)
	f.Add(`[{"name":"p","ranges":"10.0.0.2-10.0.0.254,10.1.0.0/16,::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff","used":"-1","total":"0"}]`)
	f.Add(`[{"name":"wg1","interface":"wg","public-key":"x","last-handshake":"99999999999999999999w","dynamic":"true","remote-address":"::1/0"}]`)
	f.Add(`[{"name":"anna","service":"any","disabled":"false","last-logged-out":"dec/24/2026 18:03:11"},{"name":"anna","last-logged-out":"1970-01-01 00:00:00"}]`)
	f.Add("date=2026-12-24;time=01:02:03;gmt-offset=-99:99;sfp-rx-power=-40dBm;rsrp=-120dBm;registration-status=registered")
	f.Fuzz(func(t *testing.T, text string) {
		for _, recs := range readings(text) {
			ports := LTEPorts(recs)
			for _, p := range ports {
				LTEMonitorCommand(p)
			}
			ifaces := []WiFiIface{}
			for _, stack := range []string{"", "wifi", "wireless", "wifiwave2"} {
				ifaces = append(ifaces, WiFiIfaces(stack, recs)...)
				for _, kind := range []string{"", "configuration", "security", "ssid"} {
					ResolveSSIDs(ifaces, WiFiProfiles(stack, kind, recs))
				}
				WiFiClients(stack, true, recs)
				WiFiClients(stack, false, recs)
			}
			WiFiCAPs(recs)
			HostOf(recs, recs)
			for _, p := range SFPPorts(recs) {
				SFPMonitorCommand(p.Name)
			}
			OSPFNeighborsFromRecords(recs)
			RouteCountsFromRecords(recs)
			RatesFromRecords(recs)
			RunningEthernetIDs(recs)
			Accounts(recs, recs)
			for _, u := range PPPUsers(recs, recs) { // queue 183
				if u.Name == "" || u.Service == "" || u.LastOut.Year() == 1970 {
					t.Fatalf("a VPN user: %+v", u)
				}
			}
			for _, p := range DHCPPools(recs, recs) {
				if p.Total < 0 || p.Used < 0 {
					t.Fatalf("a pool with less than nothing: %+v", p)
				}
			}
			WireGuardTunnels(recs)
			IPsecTunnels(recs)
			if len(recs) > 0 {
				LTEFromRecord(recs[0]).Empty()
				SFPFromRecord(recs[0])
				ClockTime(recs[0])
				LoginsFromLog(recs[0], recs)
			}
		}
		RouteCountsFromText(text)
		LoginsFromLines(text)
		ParseRates(text)
		// bytes of no known code page stay as they are (Text says so); what was
		// read once is not read again
		out := Text(text)
		if utf8.ValidString(text) && out != text {
			t.Fatalf("Text(%q) = %q: it was text already", text, out)
		}
		if again := Text(out); again != out {
			t.Fatalf("Text twice: %q, then %q", out, again)
		}
	})
}

// FuzzPing: never more answers than questions, no delay below zero.
func FuzzPing(f *testing.F) {
	f.Add("  SEQ HOST  SIZE TTL TIME STATUS\n    0 1.1.1.1  56  59 12ms345us\n    1 1.1.1.1  timeout\n    sent=2 received=1 packet-loss=50% min-rtt=12ms345us avg-rtt=12ms345us max-rtt=12ms345us\n1\n", 2)
	f.Add("sent=99999999999999999999 received=1 avg-rtt=99999999999999999999ms\n5", 5)
	f.Add("-1", 3)
	f.Fuzz(func(t *testing.T, out string, count int) {
		if count < 1 || count > 100 {
			return
		}
		r, err := ParsePing(out, count)
		if err != nil {
			return
		}
		mean, _ := r.Jitter()
		if r.Received < 0 || r.Received > r.Sent || r.Sent > count || r.Lost() < 0 || min(r.Min, r.Avg, r.Max, mean) < time.Duration(0) {
			t.Fatalf("ParsePing(%q, %d) = %+v, jitter %v", out, count, r, mean)
		}
	})
}
