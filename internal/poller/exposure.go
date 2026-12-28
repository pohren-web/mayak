package poller

// Is an open IP service closed by the firewall? (SPEC M16.8, M4.10)
//
// A service enabled with no "available from" accepts connections from any
// address unless the IPv4 firewall stops them; so does the router's own DNS
// once it answers others (queue 91). Judged for the first packet of an
// arbitrary address arriving on each uplink of the router (SPEC M17.2),
// walking the enabled rules in order as RouterOS does: raw prerouting, then
// the input chain of the filter. A rule is understood only when every matcher
// on it is one of the few we can decide for such a packet; anything else - a
// jump, a matcher we do not know, a source that may or may not be the
// stranger - is never guessed: the answer is then "unclear", with the rule
// that makes it so. A drop that is not understood is not relied on, and a
// service left open is said together with it (queue 125).
//
// Not judged: IPv6 (its own firewall), NAT (a port sent on to a host behind
// the router), an uplink that is a bridge port (its packets arrive on the
// bridge). Mangle drops nothing.

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"mayak/internal/fleet"
	"mayak/internal/routeros"
)

// Exposure: what the firewall does to one open service.
type Exposure struct {
	Service string `json:"service"`
	Port    int    `json:"port"`
	// closed: every uplink drops it; open: some uplink lets it in;
	// unclear: a rule we cannot decide; unknown: no uplink known; inside: none, an admin said
	Verdict string `json:"verdict"`
	Why     string `json:"why"`
	Rule    *int   `json:"rule,omitempty"` // the filter rule (#, as RouterOS numbers it) that decides, if one does
	// NoLink: open, but only from uplinks with nothing plugged in now (queue
	// 162): a switch keeps ether1 in the list WAN of its default configuration
	NoLink bool   `json:"noLink,omitempty"`
	from   string // the uplink that lets it in
}

// UplinkNames: their names, the ones with a link first, and which have none.
// The judge names the first that lets a stranger in.
func UplinkNames(uplinks []fleet.IfaceSnap) (names []string, idle map[string]bool) {
	names, idle = []string{}, map[string]bool{}
	for _, i := range uplinks {
		if i.Running {
			names = append(names, i.Name)
		}
	}
	for _, i := range uplinks {
		if !i.Running {
			names, idle[i.Name] = append(names, i.Name), true
		}
	}
	return names, idle
}

// WithLinks says of an open service whether the uplink it is open from is idle.
func (e Exposure) WithLinks(idle map[string]bool) Exposure {
	e.NoLink = e.Verdict == "open" && idle[e.from]
	return e
}

// firewall: what the judge needs of a router, from its tables or its backup.
type firewall struct {
	raw, filter []routeros.Record
	lists       ifLists
	notRead     string // why there is nothing to judge by
}

func firewallOf(tables []ConfigTable) firewall {
	var fw firewall
	seen := map[string]bool{}
	for _, t := range tables {
		switch seen[t.Name] = true; t.Name {
		case "Raw":
			fw.raw = t.Rows
		case "Filter":
			fw.filter = t.Rows
		case "Lists":
			fw.lists.lists = t.Rows
		case "Members":
			fw.lists.members = t.Rows
		case kindsTable:
			fw.lists.kinds = map[string]string{}
			for _, r := range t.Rows {
				fw.lists.kinds[r["name"]] = r["type"]
			}
		default:
			continue
		}
		if t.Error != "" {
			fw.notRead = t.Name + ": " + t.Error
		} else if t.Truncated {
			fw.notRead = "the filter has too many rules to read"
		}
	}
	for _, need := range []string{"Filter", "Raw", "Lists", "Members"} {
		if !seen[need] && fw.notRead == "" {
			fw.notRead = "no " + need + " table" // never an empty filter by mistake
		}
	}
	return fw
}

const kindsTable = "Kinds"

// KindsTable: what the uplinks are (RouterOS's own type: ether, pppoe-out,
// ...), as the last poll saw them, for the judge beside the tables of the
// router. Without it a rule for all-ethernet, all-ppp or all-vlan is not
// decided. Nor is it for an interface with no address of its own: a bridge
// port, or a port that carries PPPoE, gives its packets to another interface,
// and a drop for all-ethernet does not stop them.
func KindsTable(uplinks []fleet.IfaceSnap) ConfigTable {
	t := ConfigTable{Name: kindsTable, Rows: []routeros.Record{}}
	for _, i := range uplinks {
		if len(i.Addresses) > 0 {
			t.Rows = append(t.Rows, routeros.Record{"name": i.Name, "type": i.Type})
		}
	}
	return t
}

// groups: which of RouterOS's interface groups an uplink of this type is in.
// Counted on a CHR 7.24.4 (test/chr/exposure.test.js), so only the types seen
// there: another one (lte, bond, wifi, l2tp-out) is not decided.
var groups = map[string]string{"ether": "all-ethernet", "pppoe-out": "all-ppp", "vlan": "all-vlan", "bridge": ""}

// inGroup: does the group (all-ethernet, all-ppp, ...) take what arrives on iface?
func (l ifLists) inGroup(group, iface string) (in, known bool) {
	of, ok := groups[l.kinds[iface]]
	if !ok || !slices.Contains([]string{"all-ethernet", "all-ppp", "all-vlan"}, group) {
		return false, false
	}
	return of == group, true
}

// ExposureOf judges the services (enabled, no "available from") against the
// firewall and interface lists read from the router (the "input" area).
func ExposureOf(services []OpenPort, uplinks []string, tables []ConfigTable) []Exposure {
	fw := firewallOf(tables)
	out := []Exposure{}
	for _, s := range services {
		out = append(out, fw.judge(s.Name, s.Port, "tcp", uplinks))
	}
	return out
}

// PortExposure judges one port of the router itself, proto tcp or udp.
func PortExposure(service string, port int, proto string, uplinks []string, tables []ConfigTable) Exposure {
	return firewallOf(tables).judge(service, port, proto, uplinks)
}

// DNSPort: where a router answers DNS requests, over UDP and TCP.
const DNSPort = 53

// DNSExposure: does the router's own DNS answer strangers (queue 91). Others
// use such a router to flood a third party. answers: it takes requests of
// others at all (/ip dns allow-remote-requests, off by default).
func DNSExposure(uplinks []string, tables []ConfigTable) (e Exposure, answers bool) {
	fw := firewallOf(tables)
	i := slices.IndexFunc(tables, func(t ConfigTable) bool { return t.Name == "DNS" })
	switch {
	case i < 0:
		fw.notRead = "no DNS table"
	case tables[i].Error != "":
		fw.notRead = "DNS: " + tables[i].Error
	case !slices.ContainsFunc(tables[i].Rows, func(r routeros.Record) bool { return off(r["allow-remote-requests"]) }):
		return Exposure{Service: "dns", Port: DNSPort}, false
	}
	udp, tcp := fw.judge("dns", DNSPort, "udp", uplinks), fw.judge("dns", DNSPort, "tcp", uplinks)
	if udp.Verdict == tcp.Verdict {
		if udp.Why != tcp.Why {
			udp.Why, udp.Rule = "UDP: "+udp.Why+"; TCP: "+tcp.Why, nil
		}
		return udp, true
	}
	udp.Why, tcp.Why = "UDP: "+udp.Why, "TCP: "+tcp.Why
	worse := []string{"closed", "unclear", "open"} // the DNS is as open as the more open of the two
	if slices.Index(worse, tcp.Verdict) > slices.Index(worse, udp.Verdict) {
		return tcp, true
	}
	return udp, true
}

// off: a RouterOS yes/no as print and REST give it.
func off(v string) bool { return v == "true" || v == "yes" }

// OpenPort: a service open to any address and its port.
type OpenPort struct {
	Name string
	Port int
}

// Inside: an admin said that no interface of this device leads outside (queue
// 187): a switch or an access point of the local network.
func Inside(service string, port int) Exposure {
	return Exposure{Service: service, Port: port, Verdict: "inside", Why: "an admin said that no interface of this device leads outside"}
}

func (fw firewall) judge(service string, port int, proto string, uplinks []string) Exposure {
	e := Exposure{Service: service, Port: port}
	if fw.notRead != "" {
		e.Verdict, e.Why = "unclear", "not read: "+fw.notRead
		return e
	}
	if len(uplinks) == 0 {
		e.Verdict, e.Why = "unknown", "no uplink is known on this router (a WAN or ISP comment, or one picked on the device page), so there is no side to judge from"
		return e
	}
	var closed []string
	var firstClosed *int
	for _, up := range uplinks {
		v, why, rule := fw.from(packet{proto: proto, port: port, uplink: up, state: "new"})
		switch v {
		case "open":
			e.Verdict, e.Why, e.Rule, e.from = "open", fmt.Sprintf("from %s: %s", up, why), rule, up
			return e
		case "unclear":
			e.Verdict, e.Why, e.Rule = "unclear", fmt.Sprintf("from %s: %s", up, why), rule
		case "closed":
			closed = append(closed, up+": "+why)
			if firstClosed == nil {
				firstClosed = rule
			}
		}
	}
	if e.Verdict == "unclear" {
		return e
	}
	e.Verdict, e.Why, e.Rule = "closed", strings.Join(closed, "; "), firstClosed
	return e
}

// packet: the first one of the stranger's connection.
type packet struct {
	proto  string // tcp, udp
	port   int
	uplink string
	state  string // new; untracked once a raw rule took it out of connection tracking
}

// from judges one packet: raw first, then the filter.
func (fw firewall) from(p packet) (verdict, why string, rule *int) {
	raw := walk(fw.raw, "prerouting", p, fw.lists)
	if raw.stops && raw.doubt == nil {
		return "closed", raw.why, nil // Rule numbers the filter
	}
	filter := walk(fw.filter, "input", p, fw.lists)
	verdict, why, rule = filter.verdict()
	// "accept established, related, untracked", the usual first rule, lets in
	// what a raw rule took out of connection tracking
	if raw.untracked != "" {
		p.state = "untracked"
		untracked := walk(fw.filter, "input", p, fw.lists)
		v, w, r := untracked.verdict()
		if raw.surely {
			filter, verdict, why, rule = untracked, v, w, r
		} else if v != verdict {
			return "unclear", raw.untracked, nil
		}
	}
	if verdict == "open" && raw.doubt != nil && (raw.stops || raw.jumps) {
		return "unclear", *raw.doubt, nil // dropped before the filter, perhaps
	}
	if verdict == "open" {
		for _, s := range slices.Concat(raw.skipped, filter.skipped)[:min(maxSkipped, len(raw.skipped)+len(filter.skipped))] {
			why += "; not counted: " + s
		}
	}
	return verdict, why, rule
}

// maxSkipped: so many drops not understood are named in one answer.
const maxSkipped = 3

// matched: how a rule's matchers fit the stranger's new connection.
type matched int

const (
	no      matched = iota // never: it is not for this packet
	yes                    // always
	some                   // only for some sources (src-address, src-address-list)
	notSome                // for every source but some (a negated source)
	unknown                // a matcher we cannot decide
)

// LineKey: on a rule read from a backup, the line it stands on: an export has
// no numbers, and the rules RouterOS adds itself are not in it.
const LineKey = ".line"

// neutral keys say nothing about which packets a rule takes.
var neutral = map[string]bool{".id": true, LineKey: true, "chain": true, "action": true, "comment": true, "disabled": true, "dynamic": true,
	"invalid": true, "log": true, "log-prefix": true, "bytes": true, "packets": true, "jump-target": true, ".nextid": true,
	"address-list": true, "address-list-timeout": true, "reject-with": true, "default": true}

// ruleName: how a rule is called in an answer.
func ruleName(r routeros.Record, n int, raw bool) string {
	switch {
	case r[LineKey] != "":
		return "on line " + r[LineKey] + " of the backup"
	case raw:
		return fmt.Sprintf("#%d in raw", n)
	}
	return fmt.Sprintf("#%d", n)
}

// walked: where a packet ends up in one chain.
type walked struct {
	accepts, stops bool // by the rule that decides; neither: the chain's end
	why            string
	rule           *int
	doubt          *string // the first rule that may have decided otherwise
	doubtRule      *int
	jumps          bool     // some rule sends it to a chain that is not followed
	untracked      string   // the rule that takes it out of connection tracking, or may
	surely         bool     // ... and it does
	skipped        []string // the drops not understood: they may close what is called open
}

// maxDepth: so many jumps are followed one inside the other.
const maxDepth = 10

// maxSteps: rules looked at for one packet; chains that jump to each other
// many times over would else be walked for hours (queue 189).
const maxSteps = 200_000

// walk follows a packet through a chain of its table and, by jump, through
// the chains it calls (queue 182), as RouterOS does: a chain that decides
// nothing gives the packet back to the rule after the jump.
func walk(rules []routeros.Record, chain string, p packet, l ifLists) walked {
	steps := maxSteps
	w, _ := walkIn(rules, chain, p, l, chain == "prerouting", nil, &steps)
	return w
}

// walkIn: raw: the table is raw (its rules are named so); through: the chains
// this one was called from. back: a return left the chain for sure.
func walkIn(rules []routeros.Record, chain string, p packet, l ifLists, raw bool, through []string, steps *int) (w walked, back bool) {
	doubt := func(n *int, why string) {
		if w.doubt == nil {
			w.doubt, w.doubtRule = &why, n
		}
	}
	for i, r := range rules {
		if *steps--; *steps < 0 {
			doubt(nil, "too many jumps to follow them all")
			w.jumps = true
			return w, false
		}
		if r["chain"] != chain || off(r["disabled"]) || off(r["invalid"]) {
			continue
		}
		act := r["action"]
		if act == "" {
			act = "accept"
		}
		if (act == "drop" || act == "reject" || act == "tarpit") && otherPort(r, p) {
			continue // a stranger takes another port on their side
		}
		m, what := match(r, p, l)
		if m == no {
			continue
		}
		name, n := ruleName(r, i, raw), &i
		if r[LineKey] != "" {
			n = nil // an export has no numbers
		}
		switch act {
		case "accept":
			switch m {
			case yes:
				w.accepts, w.why, w.rule = true, fmt.Sprintf("rule %s accepts it", name), n
				return w, false
			case some:
				continue // open for those sources only
			default: // notSome, unknown: may let the stranger in
				doubt(n, fmt.Sprintf("rule %s may accept it (%s)", name, what))
			}
		case "drop", "reject", "tarpit":
			switch m {
			case yes:
				w.stops, w.why, w.rule = true, fmt.Sprintf(stopsAll[act], name), n
				return w, false
			case notSome:
				w.stops, w.why, w.rule = true, fmt.Sprintf(stopsMost[act], name, what), n
				return w, false
			case unknown:
				w.skipped = append(w.skipped, fmt.Sprintf("rule %s may drop it (%s)", name, what))
			}
			// some, unknown: not for every stranger - go on
		case "notrack":
			if m == some || w.surely {
				continue
			}
			w.untracked, w.surely = fmt.Sprintf("rule %s may take it out of connection tracking", name), m != unknown && w.doubt == nil
		case "passthrough", "log", "add-src-to-address-list", "add-dst-to-address-list":
			continue
		case "return":
			switch m {
			case some:
				continue // for those sources only
			case yes, notSome:
				return w, true
			}
			doubt(n, fmt.Sprintf("rule %s may end the chain here (%s)", name, what))
		case "jump":
			if m == some {
				continue // only those sources go there
			}
			target := r["jump-target"]
			if target == "" || target == chain || slices.Contains(through, target) || len(through) >= maxDepth {
				doubt(n, fmt.Sprintf("rule %s: action %s is not followed here", name, act))
				w.jumps = true
				continue
			}
			sub, _ := walkIn(rules, target, p, l, raw, append(slices.Clone(through), chain), steps)
			w.skipped = append(w.skipped, sub.skipped...)
			if sub.untracked != "" && !w.surely {
				w.untracked, w.surely = sub.untracked, sub.surely && m != unknown && w.doubt == nil
			}
			w.jumps = w.jumps || sub.jumps
			if m == unknown { // it may go there or not: what happens there is only possible
				switch {
				case sub.accepts || sub.doubt != nil:
					doubt(n, fmt.Sprintf("rule %s may send it to the chain %s, which may accept it (%s)", name, target, what))
				case sub.stops:
					w.skipped = append(w.skipped, fmt.Sprintf("rule %s may drop it (%s)", name, what))
				}
				continue
			}
			if sub.doubt != nil && w.doubt == nil {
				w.doubt, w.doubtRule = sub.doubt, sub.doubtRule
			}
			switch {
			case sub.stops:
				w.stops, w.why, w.rule = true, sub.why, sub.rule
				return w, false
			case sub.accepts && m == notSome: // but for the sources that do not go there
				doubt(n, fmt.Sprintf("rule %s may accept it (%s)", name, what))
			case sub.accepts:
				w.accepts, w.why, w.rule = true, sub.why, sub.rule
				return w, false
			}
		default: // what else may come
			doubt(n, fmt.Sprintf("rule %s: action %s is not followed here", name, act))
			w.jumps = true
		}
	}
	return w, false
}

// otherPort: a rule for "port", which is the one of either side, that does not
// hold the port of the service: it takes only who chose such a port himself.
func otherPort(r routeros.Record, p packet) bool {
	v := r["port"]
	if v == "" || strings.HasPrefix(v, "!") {
		return false
	}
	in, known := portIn(p.port, v)
	return known && !in
}

// verdict: of the filter's input chain, which accepts what is left.
func (w walked) verdict() (verdict, why string, rule *int) {
	switch {
	case w.doubt != nil:
		return "unclear", *w.doubt, w.doubtRule
	case w.stops:
		return "closed", w.why, w.rule
	case w.accepts:
		return "open", w.why, w.rule
	}
	return "open", "no input rule drops it (the chain accepts what is left)", nil
}

// What a rule that stops the packet does, in whole sentences: the page
// translates them (public/js/i18n.js, SAID).
var (
	stopsAll = map[string]string{
		"drop":   "rule %s drops it",
		"reject": "rule %s rejects it",
		"tarpit": "rule %s holds it (tarpit)",
	}
	stopsMost = map[string]string{ // for every source but some
		"drop":   "rule %s drops it (except some sources: %s)",
		"reject": "rule %s rejects it (except some sources: %s)",
		"tarpit": "rule %s holds it (tarpit; except some sources: %s)",
	}
	protocols = map[string]string{"tcp": "6", "udp": "17"}
)

// flagsOf: does a rule on these TCP flags take the packet that opens a
// connection (yes), none of the packets of an honest one (no: the traps for
// port scans, queue 184), or perhaps a later one (unknown)? A flag not listed
// is not looked at.
func flagsOf(v string) matched {
	takes := func(set string) bool {
		for _, f := range strings.Split(v, ",") {
			name := strings.TrimPrefix(f, "!")
			if strings.Contains(set, name) == strings.HasPrefix(f, "!") {
				return false
			}
		}
		return true
	}
	for _, f := range strings.Split(v, ",") {
		if !slices.Contains([]string{"syn", "ack", "fin", "rst", "psh", "urg"}, strings.TrimPrefix(f, "!")) {
			return unknown // ece and cwr are the choice of the stranger's computer
		}
	}
	if takes("syn") {
		return yes
	}
	for _, later := range []string{"ack", "psh ack", "psh ack urg", "fin ack", "fin psh ack", "rst", "rst ack"} {
		if takes(later) {
			return unknown
		}
	}
	return no
}

// match: does rule r take the packet, whatever address it comes from? what:
// why it is "notSome" or "unknown".
func match(r routeros.Record, p packet, l ifLists) (matched, string) {
	res := yes
	var doubt []string // matchers not decided: they count only if no other excludes the packet
	for k, v := range r {
		if v == "" || neutral[k] {
			continue
		}
		neg := strings.HasPrefix(v, "!")
		val := strings.TrimPrefix(v, "!")
		var hit bool // the condition without its "!"
		switch k {
		case "protocol":
			hit = val == p.proto || val == protocols[p.proto]
		case "dst-port":
			ok, known := portIn(p.port, val)
			if !known {
				doubt = append(doubt, k+"="+v)
				continue
			}
			hit = ok
		case "port": // of either side: the stranger chooses the other one
			if ok, known := portIn(p.port, val); !known || !ok || neg {
				doubt = append(doubt, k+"="+v)
				continue
			}
			hit = true
		case "connection-state":
			hit = strings.Contains(","+val+",", ","+p.state+",")
		case "ipsec-policy":
			// a stranger's packet comes outside of any IPsec tunnel; the
			// default firewall of IPv6 accepts what came in one
			if val != "in,ipsec" && val != "in,none" {
				doubt = append(doubt, k+"="+v)
				continue
			}
			hit = val == "in,none"
		case "tcp-flags": // a list of its own signs, "!" is for one flag
			switch flagsOf(v) {
			case no:
				return no, ""
			case unknown:
				doubt = append(doubt, k+"="+v)
			}
			continue
		case "connection-nat-state":
			hit = false // a connection to the router itself is not NATed
		case "dst-address":
			// loopback (the default "accept to local loopback for CAPsMAN")
			// never arrives on an uplink; another address is not decided
			if !strings.HasPrefix(val, "127.") {
				doubt = append(doubt, k+"="+v)
				continue
			}
			hit = false
		case "dst-address-type":
			if val != "local" {
				doubt = append(doubt, k+"="+v)
				continue
			}
			hit = true
		case "in-interface":
			if strings.HasPrefix(val, "all-") { // all-ethernet, all-ppp, ...
				in, known := l.inGroup(val, p.uplink)
				if !known {
					doubt = append(doubt, k+"="+v)
					continue
				}
				hit = in
				break
			}
			hit = val == p.uplink
		case "in-interface-list":
			in, known := l.has(val, p.uplink)
			if !known {
				doubt = append(doubt, k+"="+v)
				continue
			}
			hit = in
		case "src-address":
			if val == "0.0.0.0/0" || val == "::/0" {
				hit = true
				break
			}
			if neg {
				res = worst(res, notSome)
				continue
			}
			res = worst(res, some)
			continue
		case "src-address-list":
			if neg {
				res = worst(res, notSome)
				continue
			}
			res = worst(res, some)
			continue
		default:
			doubt = append(doubt, k+"="+v)
			continue
		}
		if hit == neg {
			return no, ""
		}
	}
	if len(doubt) > 0 || res == unknown {
		slices.Sort(doubt)
		return unknown, strings.Join(append(doubt, sourceOfIf(res == unknown, r)...), " ")
	}
	if res == notSome {
		return notSome, sourceOf(r)
	}
	return res, ""
}

// worst: some and notSome on one rule together cannot be decided.
func worst(a, b matched) matched {
	if a == yes {
		return b
	}
	if a != b {
		return unknown
	}
	return a
}

func sourceOfIf(ok bool, r routeros.Record) []string {
	if !ok {
		return nil
	}
	return []string{sourceOf(r)}
}

func sourceOf(r routeros.Record) string {
	var s []string
	for _, k := range []string{"src-address", "src-address-list"} {
		if r[k] != "" {
			s = append(s, k+"="+r[k])
		}
	}
	return strings.Join(s, " ")
}

// portIn: is port in a RouterOS port list ("22,8291", "8000-9000")?
func portIn(port int, list string) (in, known bool) {
	for _, p := range strings.Split(list, ",") {
		p = strings.TrimSpace(p)
		lo, hi, isRange := strings.Cut(p, "-")
		a, err := strconv.Atoi(lo)
		if err != nil {
			return false, false // a service name ("ssh"): not decided here
		}
		b := a
		if isRange {
			if b, err = strconv.Atoi(hi); err != nil {
				return false, false
			}
		}
		if port >= a && port <= b {
			return true, true
		}
	}
	return false, true
}

// ifLists: the router's interface lists and members, and what its interfaces
// are (nil: not said).
type ifLists struct {
	lists, members []routeros.Record
	kinds          map[string]string
}

// has: is iface in list name? known false: a list we cannot resolve.
func (l ifLists) has(name, iface string) (in, known bool) {
	return l.in(name, iface, 0)
}

func (l ifLists) in(name, iface string, depth int) (bool, bool) {
	switch name {
	case "all":
		return true, true
	case "none":
		return false, true
	case "dynamic", "static":
		return false, false
	}
	if depth > 8 {
		return false, false
	}
	var list routeros.Record
	for _, x := range l.lists {
		if x["name"] == name {
			list = x
		}
	}
	if list == nil {
		return false, false // not on the router: the rule is invalid, or read wrong
	}
	in := false
	for _, m := range l.members {
		if m["list"] != name || off(m["disabled"]) {
			continue
		}
		if m["interface"] == iface {
			in = true
		}
		for _, x := range l.lists {
			if x["name"] == m["interface"] {
				return false, false // a list as a member
			}
		}
	}
	for _, inc := range splitList(list["include"]) {
		ok, known := l.in(inc, iface, depth+1)
		if !known {
			return false, false
		}
		in = in || ok
	}
	for _, exc := range splitList(list["exclude"]) {
		ok, known := l.in(exc, iface, depth+1)
		if !known {
			return false, false
		}
		if ok {
			in = false
		}
	}
	return in, true
}

func splitList(s string) []string {
	var out []string
	for _, x := range strings.Split(s, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}
