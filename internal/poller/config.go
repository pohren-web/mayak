package poller

// Configuration read on demand (SPEC M17.1, M17.7): a device-page tab asks
// for one area — DHCP, IPsec, WireGuard, firewall, address lists, routes
// and DNS, bridge, interface lists — and gets the router's tables as it
// answers now, over the device's own polling session (no new login). Only
// fixed print commands and GETs; secrets dropped; a table too big to show
// (a full BGP table, a blocklist of 100 000 entries) is counted, not read.

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"mayak/internal/fleet"
	"mayak/internal/routeros"
)

// MaxConfigRows: the most rows of one table read and shown.
const MaxConfigRows = 5000

// ConfigTable: one table of an area as the router gave it.
type ConfigTable struct {
	Name      string            `json:"name"`
	Rows      []routeros.Record `json:"rows"`
	Total     int               `json:"total"`     // rows on the router; -1 = not counted
	Truncated bool              `json:"truncated"` // more than MaxConfigRows (Rows empty, or only a part)
	Note      string            `json:"note,omitempty"`
	Warning   string            `json:"warning,omitempty"` // worth a look (FastTrack: SPEC M4.10)
	Error     string            `json:"error,omitempty"`   // this table could not be read
}

// ConfigReader reads an area of a device's configuration.
type ConfigReader interface {
	ReadConfig(ctx context.Context, t fleet.Target, area string) ([]ConfigTable, error)
}

type configQuery struct {
	name  string   // the table's name in the answer
	menu  string   // "/ip firewall filter"
	where string   // SSH filter ("static or connect"); REST: rest
	rest  []string // REST query strings without "?", one GET each, joined ("static=true", "connect=true")
	big   bool     // count first, read only when it fits
	one   bool     // the menu is one record, not a list (/ip dns)
	// counters: a plain as-value leaves bytes and packets out (CHR 7.24.4,
	// firewall rules) and "print stats as-value" leaves the matchers out (a
	// real RouterOS 7, 2026-12-16): over SSH both are read, joined by .id
	counters bool
	detail   bool // "print detail": what a plain print leaves out
	stats    bool // "print stats" (the error counters of Ethernet ports); REST gives them anyway
	monitor  bool // "monitor once" of every row, joined by its interface (the STP role of a bridge port)
}

// ConfigAreas: what each tab reads.
var ConfigAreas = map[string][]configQuery{
	"dhcp": {{name: "Leases", menu: "/ip dhcp-server lease", big: true}, {name: "Servers", menu: "/ip dhcp-server"}, {name: "Pools", menu: "/ip pool"}},
	"ipsec": {{name: "Peers", menu: "/ip ipsec peer"}, {name: "Active peers", menu: "/ip ipsec active-peers"},
		{name: "Policies", menu: "/ip ipsec policy"}},
	"wireguard": {{name: "Peers", menu: "/interface wireguard peers", detail: true}}, // the name of a peer is in no plain print (queue 139)
	"firewall": {{name: "Filter", menu: "/ip firewall filter", counters: true}, {name: "NAT", menu: "/ip firewall nat", counters: true},
		{name: "Mangle", menu: "/ip firewall mangle", counters: true}, {name: "Raw", menu: "/ip firewall raw", counters: true}},
	"address-lists": {{name: "Address lists", menu: "/ip firewall address-list", big: true}},
	"routes": {{name: "Routes", menu: "/ip route", where: "static or connect", rest: []string{"static=true", "connect=true"}, big: true},
		{name: "Routing tables", menu: "/routing table"}, {name: "Static DNS", menu: "/ip dns static", big: true}},
	"bridge": {{name: "Hosts", menu: "/interface bridge host", big: true}, {name: "Ports", menu: "/interface bridge port"},
		{name: "Leases", menu: "/ip dhcp-server lease", big: true}}, // the DHCP name of a host's MAC; not shown
	"interface-lists": {{name: "Lists", menu: "/interface list"}, {name: "Members", menu: "/interface list member"},
		{name: "Filter", menu: "/ip firewall filter"}, {name: "NAT", menu: "/ip firewall nat"},
		{name: "Mangle", menu: "/ip firewall mangle"}, {name: "Raw", menu: "/ip firewall raw"}},
	// SPEC M16.8, not a tab: raw and the filter with their matchers (no
	// counters needed), the interface lists, and whether the DNS answers others
	"input": {{name: "Lists", menu: "/interface list"}, {name: "Members", menu: "/interface list member"},
		{name: "Filter", menu: "/ip firewall filter"}, {name: "Raw", menu: "/ip firewall raw"}, {name: "DNS", menu: "/ip dns", one: true}},
	// queue 128, not a tab: what a new WireGuard client needs to know
	"wg-client": {{name: "Interfaces", menu: "/interface wireguard"}, {name: "Peers", menu: "/interface wireguard peers", detail: true},
		{name: "IPv4", menu: "/ip address"}, {name: "IPv6", menu: "/ipv6 address"}},
	// queue 74, not a tab: where a MAC address is seen
	"find": {{name: "Leases", menu: "/ip dhcp-server lease", big: true}, {name: "ARP", menu: "/ip arp", big: true},
		{name: "Hosts", menu: "/interface bridge host", big: true}},
	// SPEC M12, not a tab: what the network map is made of
	"map": {{name: "Hosts", menu: "/interface bridge host", big: true}, {name: "Ports", menu: "/interface bridge port", monitor: true},
		{name: "Leases", menu: "/ip dhcp-server lease", big: true, detail: true}, {name: "ARP", menu: "/ip arp", big: true},
		{name: "Ethernet", menu: "/interface ethernet", stats: true}},
}

// mapCommand: the longest one command of the area "map" may take over SSH.
const mapCommand = 12 * time.Second

// ConfigAreaNames: the areas in the order the device page shows them.
var ConfigAreaNames = []string{"dhcp", "ipsec", "wireguard", "firewall", "address-lists", "routes", "bridge", "interface-lists"}

// AreasOf (SPEC M17.1): the tabs worth showing for a device whose polled
// interfaces have these types. WireGuard and Bridge need an interface of
// their own (RouterOS: type "wg", "bridge"); what the poll does not tell
// (DHCP, IPsec...) is shown and read when opened. Without interfaces read
// yet, every area.
func AreasOf(types []string) []string {
	if len(types) == 0 {
		return slices.Clone(ConfigAreaNames)
	}
	has := map[string]bool{}
	for _, t := range types {
		has[strings.ToLower(t)] = true
	}
	need := map[string]bool{"wireguard": has["wg"] || has["wireguard"], "bridge": has["bridge"]}
	out := []string{}
	for _, a := range ConfigAreaNames {
		if v, ok := need[a]; !ok || v {
			out = append(out, a)
		}
	}
	return out
}

func knownArea(area string) error {
	if _, ok := ConfigAreas[area]; !ok {
		return fmt.Errorf("unknown area %q", area)
	}
	return nil
}

// ReadConfig reads one area of a live device (not a demo device, not SNMP).
func (l *Live) ReadConfig(ctx context.Context, t fleet.Target, area string) ([]ConfigTable, error) {
	if err := knownArea(area); err != nil {
		return nil, err
	}
	if IsDemo(t) {
		return nil, errors.New("demo device: never contacted in live mode")
	}
	if t.Method == "snmp" {
		return nil, errors.New("an SNMP device has no configuration to read")
	}
	if unpinnedSecond(t) {
		return nil, errUnpinnedSecond
	}
	as, err := l.proofOf(t)
	if err != nil {
		return nil, err
	}
	var tables []ConfigTable
	if t.Method == "rest" {
		c := l.restClient(t, as)
		for _, q := range ConfigAreas[area] {
			tables = append(tables, readREST(ctx, c, q))
		}
	} else {
		c := l.session(t, as)
		x := l.extrasOf(t.ID)
		ask := func(cmd string) (string, error) { return c.Run(ctx, cmd) }
		if area == "map" {
			ask = letGo(ctx, mapCommand, c.Run)
		}
		run := refusing(x, t.RouterOS, ask)
		for _, q := range ConfigAreas[area] {
			tables = append(tables, readSSH(run, q))
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
		}
	}
	return finishArea(area, tables), nil
}

// letGo runs commands with a limit each. The map is read every few minutes on
// the session of the polls, which does one command at a time: one that hangs
// must let go before the poll waiting for it gives up, and no other follows.
func letGo(ctx context.Context, limit time.Duration, run func(context.Context, string) (string, error)) func(string) (string, error) {
	slow := false
	return func(cmd string) (string, error) {
		if slow {
			return "", context.DeadlineExceeded
		}
		cctx, cancel := context.WithTimeout(ctx, limit)
		defer cancel()
		out, err := run(cctx, cmd)
		slow = err != nil && cctx.Err() != nil
		return out, err
	}
}

func readSSH(run func(string) (string, error), q configQuery) ConfigTable {
	tb := ConfigTable{Name: q.name, Rows: []routeros.Record{}, Total: -1}
	where := ""
	if q.where != "" {
		where = " where " + q.where
	}
	if q.big {
		out, err := run(":put [" + q.menu + " print count-only" + where + "]")
		if err != nil {
			tb.Error = readError(err)
			return tb
		}
		n, err := routeros.CountOf(out)
		if err != nil {
			tb.Error = err.Error()
			return tb
		}
		tb.Total = n
		if n > MaxConfigRows {
			tb.Truncated = true
			tb.Note = fmt.Sprintf("%d entries: too many to show here", n)
			return tb
		}
	}
	how := " print as-value"
	if q.detail {
		how = " print detail as-value"
	} else if q.stats {
		how = " print stats as-value"
	}
	recs, err := printSSH(run, q.menu+how+where)
	if err != nil {
		tb.Error = readError(err)
		return tb
	}
	if q.monitor && len(recs) > 0 {
		now, err := printSSH(run, q.menu+" monitor [find] once as-value")
		joinMonitor(&tb, recs, now, err)
	}
	if q.counters { // the matchers come with the plain print, the counters with "stats": joined by .id
		stats, err := printSSH(run, q.menu+" print stats as-value"+where)
		if err != nil {
			tb.Note = "counters not read: " + readError(err)
		} else {
			byID := map[string]routeros.Record{}
			for _, r := range stats {
				byID[r[".id"]] = r
			}
			for _, r := range recs {
				for _, k := range []string{"bytes", "packets"} {
					if v, ok := byID[r[".id"]][k]; ok && r[".id"] != "" {
						r[k] = v
					}
				}
			}
		}
	}
	tb.Rows = routeros.WithoutSecrets(nonNilRecs(recs))
	if q.where != "" {
		tb.Note = "only " + q.where + " entries"
	}
	if tb.Total < 0 {
		tb.Total = len(tb.Rows)
	}
	return tb
}

// printSSH runs a print as JSON, or as as-value on a RouterOS without
// :serialize (or when its JSON did not decode).
func printSSH(run func(string) (string, error), print string) ([]routeros.Record, error) {
	out, err := run(":put [:serialize to=json [" + print + "]]")
	if err == nil {
		if recs, err := routeros.RecordsFromJSON(out); err == nil {
			return recs, nil
		}
	}
	out, err = run(":put [" + print + "]")
	if err != nil {
		return nil, err
	}
	return routeros.ParseAsValue(out), nil
}

func readREST(ctx context.Context, c *routeros.REST, q configQuery) ConfigTable {
	tb := ConfigTable{Name: q.name, Rows: []routeros.Record{}, Total: -1}
	path := menuPath(q.menu)
	queries := q.rest
	if len(queries) == 0 {
		queries = []string{""}
	} else {
		tb.Note = "only " + q.where + " entries"
	}
	var recs []map[string]string
	seen := map[string]bool{}
	for _, query := range queries {
		p := path
		if query != "" {
			p += "?" + query
		}
		part := make([]map[string]string, 1)
		var err error
		if q.one {
			err = c.Get(ctx, p, &part[0])
		} else {
			err = c.Get(ctx, p, &part)
		}
		if err != nil {
			tb.Error = readError(err)
			return tb
		}
		for _, r := range part { // a route both static and connected comes once
			if id := r[".id"]; id == "" || !seen[id] {
				seen[id] = true
				recs = append(recs, r)
			}
		}
	}
	if q.monitor && len(recs) > 0 {
		var ids []string
		var now []routeros.Record
		rows := make([]routeros.Record, len(recs))
		for i, r := range recs {
			ids, rows[i] = append(ids, r[".id"]), r
		}
		err := c.Monitor(ctx, path+"/monitor", strings.Join(ids, ","), &now)
		joinMonitor(&tb, rows, now, err)
	}
	tb.Total = len(recs)
	if len(recs) > MaxConfigRows {
		recs, tb.Truncated = recs[:MaxConfigRows], true
		tb.Note = fmt.Sprintf("%d entries: the first %d shown", tb.Total, MaxConfigRows)
	}
	for _, r := range recs {
		tb.Rows = append(tb.Rows, routeros.Record(r))
	}
	tb.Rows = routeros.WithoutSecrets(tb.Rows)
	return tb
}

// joinMonitor adds what a monitor said of each interface to its row; the
// configuration of the row wins where both have a field.
func joinMonitor(tb *ConfigTable, rows, now []routeros.Record, err error) {
	if err != nil {
		tb.Note = "state not read: " + readError(err)
		return
	}
	by := map[string]routeros.Record{}
	for _, r := range now {
		by[r["interface"]] = r
	}
	for _, r := range rows {
		for k, v := range by[r["interface"]] {
			if _, ok := r[k]; !ok {
				r[k] = v
			}
		}
	}
}

func readError(err error) string {
	if errors.Is(err, errNotAsked) {
		return "the router refused this read earlier (a menu its version or package lacks); asked again in a day or after an upgrade"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "no answer in time"
	}
	return err.Error()
}

func nonNilRecs(r []routeros.Record) []routeros.Record {
	if r == nil {
		return []routeros.Record{}
	}
	return r
}

// finishArea: what an area adds to the raw tables. Interface lists (M17.7):
// each list with its members, its include/exclude lists and how many
// firewall rules name it; the firewall tables it was read from are not shown.
func finishArea(area string, tables []ConfigTable) []ConfigTable {
	switch area {
	case "dhcp":
		return poolsUsed(tables)
	case "bridge":
		return hostNames(tables)
	case "firewall":
		return fastTrack(tables)
	case "interface-lists":
	default:
		return tables
	}
	byName := map[string]ConfigTable{}
	for _, t := range tables {
		byName[t.Name] = t
	}
	lists, members := byName["Lists"], byName["Members"]
	rules := map[string]int{}
	var ruleErr []string
	for _, fw := range []string{"Filter", "NAT", "Mangle", "Raw"} {
		t := byName[fw]
		if t.Error != "" {
			ruleErr = append(ruleErr, fw)
		}
		for _, r := range t.Rows {
			for _, k := range []string{"in-interface-list", "out-interface-list"} {
				if v := strings.TrimPrefix(r[k], "!"); v != "" {
					rules[v]++
				}
			}
		}
	}
	for i, l := range lists.Rows {
		var in []string
		for _, m := range members.Rows {
			if m["list"] == l["name"] && m["disabled"] != "true" {
				in = append(in, m["interface"])
			}
		}
		slices.Sort(in)
		r := routeros.Record{}
		for k, v := range l {
			r[k] = v
		}
		r["members"] = strings.Join(in, ",")
		r["firewall-rules"] = strconv.Itoa(rules[l["name"]])
		lists.Rows[i] = r
	}
	if len(ruleErr) > 0 {
		lists.Note = "firewall rules not counted for: " + strings.Join(ruleErr, ", ")
	}
	return []ConfigTable{lists, members, byInterface(lists, members)}
}

// builtinLists: RouterOS's own lists, whose members it decides itself (all,
// none, dynamic, static); an include of one of them is noted, not expanded.
var builtinLists = []string{"all", "none", "dynamic", "static"}

// byInterface (M17.7): for each interface, the lists it is in - its own
// memberships and through include/exclude of other lists - so the ports of
// the Interfaces block can show them.
func byInterface(lists, members ConfigTable) ConfigTable {
	direct := map[string][]string{}
	for _, m := range members.Rows {
		if m["disabled"] != "true" && m["interface"] != "" {
			direct[m["list"]] = append(direct[m["list"]], m["interface"])
		}
	}
	def := map[string]routeros.Record{}
	for _, l := range lists.Rows {
		def[l["name"]] = l
	}
	names := func(v string) []string {
		var out []string
		for _, x := range strings.Split(v, ",") {
			if x = strings.TrimSpace(x); x != "" {
				out = append(out, x)
			}
		}
		return out
	}
	var builtinUsed []string
	var expand func(list string, seen []string) map[string]bool
	expand = func(list string, seen []string) map[string]bool {
		set := map[string]bool{}
		if slices.Contains(seen, list) { // a list including itself, at any depth
			return set
		}
		seen = append(seen, list)
		for _, i := range direct[list] {
			set[i] = true
		}
		l := def[list]
		for _, inc := range names(l["include"]) {
			if slices.Contains(builtinLists, inc) {
				builtinUsed = append(builtinUsed, list+" includes "+inc)
				continue
			}
			for i := range expand(inc, seen) {
				set[i] = true
			}
		}
		for _, exc := range names(l["exclude"]) {
			for i := range expand(exc, seen) {
				delete(set, i)
			}
		}
		return set
	}
	in := map[string][]string{}
	for _, l := range lists.Rows {
		if l["disabled"] == "true" {
			continue
		}
		for i := range expand(l["name"], nil) {
			in[i] = append(in[i], l["name"])
		}
	}
	ifaces := make([]string, 0, len(in))
	for i := range in {
		ifaces = append(ifaces, i)
	}
	slices.Sort(ifaces)
	t := ConfigTable{Name: "By interface", Rows: []routeros.Record{}}
	for _, i := range ifaces {
		slices.Sort(in[i])
		t.Rows = append(t.Rows, routeros.Record{"interface": i, "lists": strings.Join(in[i], ",")})
	}
	t.Total = len(t.Rows)
	if len(builtinUsed) > 0 {
		slices.Sort(builtinUsed)
		t.Note = "members decided by RouterOS not listed: " + strings.Join(slices.Compact(builtinUsed), ", ")
	}
	if lists.Error != "" || members.Error != "" {
		t.Error = "the lists or their members were not read"
		t.Rows = []routeros.Record{}
	}
	return t
}

// configCacheFor: how long a read area is answered again without asking the
// router (a tab clicked twice, two people on one page).
const configCacheFor = 30 * time.Second

// poolsUsed: how full each DHCP pool is - its size from its ranges and the
// leases whose address falls in them (SPEC M17.1, the read part of M4.4).
func poolsUsed(tables []ConfigTable) []ConfigTable {
	var leases []netip.Addr
	for _, t := range tables {
		if t.Name == "Leases" {
			for _, r := range t.Rows {
				if a, err := netip.ParseAddr(r["address"]); err == nil {
					leases = append(leases, a)
				}
			}
		}
	}
	for _, t := range tables {
		if t.Name != "Pools" {
			continue
		}
		for _, r := range t.Rows {
			size, used, ok := 0, 0, true
			for _, rg := range strings.Split(r["ranges"], ",") {
				lo, hi, found := strings.Cut(strings.TrimSpace(rg), "-")
				a, err1 := netip.ParseAddr(lo)
				b, err2 := netip.ParseAddr(hi)
				if !found {
					if p, err := netip.ParsePrefix(lo); err == nil && p.Addr().Is4() { // 10.0.0.0/24
						a, b, err1, err2 = p.Masked().Addr(), lastOf(p), nil, nil
					}
				}
				if err1 != nil || err2 != nil || !a.Is4() || !b.Is4() || b.Less(a) {
					ok = false
					break
				}
				size += int(v4(b)-v4(a)) + 1
				for _, l := range leases {
					if l.Is4() && !l.Less(a) && !b.Less(l) {
						used++
					}
				}
			}
			if ok && size > 0 {
				r["size"], r["used"] = strconv.Itoa(size), fmt.Sprintf("%d (%d%%)", used, used*100/size)
			}
		}
	}
	return tables
}

func v4(a netip.Addr) uint32 {
	b := a.As4()
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

func lastOf(p netip.Prefix) netip.Addr {
	n := v4(p.Masked().Addr()) | (1<<(32-p.Bits()) - 1)
	return netip.AddrFrom4([4]byte{byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)})
}

// hostNames: a bridge host's MAC with the host name its DHCP lease gives;
// the leases themselves are not shown here.
func hostNames(tables []ConfigTable) []ConfigTable {
	names := map[string]string{}
	var out []ConfigTable
	for _, t := range tables {
		if t.Name == "Leases" {
			for _, r := range t.Rows {
				if r["host-name"] != "" {
					names[strings.ToUpper(r["mac-address"])] = r["host-name"]
				}
			}
			continue
		}
		out = append(out, t)
	}
	for _, t := range out {
		if t.Name == "Hosts" {
			for _, r := range t.Rows {
				if n := names[strings.ToUpper(r["mac-address"])]; n != "" {
					r["dhcp-name"] = n
				}
			}
		}
	}
	return out
}

// fastTrack (SPEC M4.10): an enabled fasttrack-connection rule in the filter
// is said on the Filter table: the connections it takes skip the rest of the
// firewall, mangle, queues and IPsec policies after their first packets.
func fastTrack(tables []ConfigTable) []ConfigTable {
	fi, mangle := -1, 0
	for i, t := range tables {
		switch t.Name {
		case "Filter":
			fi = i
		case "Mangle":
			for _, r := range t.Rows {
				if r["disabled"] != "true" {
					mangle++
				}
			}
		}
	}
	if fi < 0 {
		return tables
	}
	var at []string
	for i, r := range tables[fi].Rows {
		if r["action"] == "fasttrack-connection" && r["disabled"] != "true" {
			at = append(at, "#"+strconv.Itoa(i))
		}
	}
	if len(at) == 0 {
		return tables
	}
	w := fmt.Sprintf("FastTrack is on (rule %s): connections it takes skip the rest of the firewall, mangle, queues and IPsec policies after their first packets", strings.Join(at, ", "))
	if mangle > 0 {
		w += fmt.Sprintf("; %d enabled mangle rule(s) see only those first packets", mangle)
	}
	tables[fi].Warning = w
	return tables
}
