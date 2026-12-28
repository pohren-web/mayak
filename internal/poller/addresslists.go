package poller

// Address-list counts (SPEC M17.6): every few minutes, for each list named
// in the setting alerts.address_lists or among the device's own limits, the dynamic entries of the router's
// list (those with a timeout - what a router adds by itself); a list without
// one is judged by all its entries. Counted on the router (count-only, a
// query over REST), never read whole: a blocklist may hold 100 000 entries.

import (
	"net/url"
	"regexp"

	"mayak/internal/fleet"
	"mayak/internal/routeros"
)

// listName: what may go into a command (the setting allows no more).
var listName = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,64}$`)

func (l *Live) lists(t fleet.Target) []string {
	if l.AddressLists == nil {
		return nil
	}
	var out []string
	for _, n := range l.AddressLists(t) {
		if listName.MatchString(n) {
			out = append(out, n)
		}
	}
	return out
}

func (l *Live) countListsSSH(t fleet.Target, run func(string) (string, error)) map[string]int {
	names := l.lists(t)
	if len(names) == 0 {
		return nil
	}
	count := func(where string) (int, bool) {
		out, err := run(":put [/ip firewall address-list print count-only where " + where + "]")
		if err != nil {
			return 0, false
		}
		n, err := routeros.CountOf(out)
		return n, err == nil
	}
	got := map[string]int{}
	for _, name := range names {
		n, ok := count(`list="` + name + `" and dynamic`)
		if ok && n == 0 {
			n, ok = count(`list="` + name + `"`)
		}
		if ok {
			got[name] = n
		}
	}
	return got
}

func (l *Live) countListsREST(t fleet.Target, get func(string, any) error) map[string]int {
	names := l.lists(t)
	if len(names) == 0 {
		return nil
	}
	count := func(q string) (int, bool) {
		var recs []routeros.Record
		if err := get("/ip/firewall/address-list?"+q+"&.proplist=.id", &recs); err != nil {
			return 0, false
		}
		return len(recs), true
	}
	got := map[string]int{}
	for _, name := range names {
		q := "list=" + url.QueryEscape(name)
		n, ok := count(q + "&dynamic=true")
		if ok && n == 0 {
			n, ok = count(q)
		}
		if ok {
			got[name] = n
		}
	}
	return got
}
