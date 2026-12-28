package routeros

// The state of the router itself, read every few minutes (queue 63-66): its
// flash memory, clock and NTP, the accounts on it, its address pools and its
// tunnels. Only reads, and nothing secret: no password, no private or
// preshared key is ever asked for. The forms were taken from a CHR 7.24.4
// (lab_health_test.go).

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strconv"
	"strings"
	"time"
)

// JSONList: the SSH command that prints a menu as JSON (RecordsFromJSON).
func JSONList(menu string) string { return ":put [:serialize to=json [" + menu + " print as-value]]" }

// RecordsFromJSONLines: one JSON object a line, as a :foreach with :put
// prints them; a line that is no object is an error.
func RecordsFromJSONLines(text string) ([]Record, error) {
	out := []Record{}
	for _, l := range strings.Split(text, "\n") {
		if l = strings.TrimSpace(l); l == "" {
			continue
		}
		recs, err := RecordsFromJSON(l)
		if err != nil {
			return nil, err
		}
		out = append(out, recs...)
	}
	return out, nil
}

// ClockTime: what the router's clock says (/system clock). The date is
// 2026-12-22, or dec/22/2026 before RouterOS 7.10; the offset seconds over
// SSH, "+02:00" over REST.
func ClockTime(r Record) (time.Time, bool) {
	off, ok := gmtOffset(r["gmt-offset"])
	if !ok {
		return time.Time{}, false
	}
	date := r["date"]
	if len(date) > 3 && date[3] == '/' { // "dec/22/2026": the month capitalised for Parse
		date = strings.ToUpper(date[:1]) + date[1:]
	}
	for _, layout := range []string{"2006-01-02 15:04:05", "Jan/02/2006 15:04:05"} {
		if t, err := time.Parse(layout, date+" "+r["time"]); err == nil {
			return t.Add(-off), true
		}
	}
	return time.Time{}, false
}

// GMTOffset: how far the local time of the router is from UTC; 0 = not said.
func GMTOffset(clock Record) time.Duration {
	off, _ := gmtOffset(clock["gmt-offset"])
	return off
}

func gmtOffset(s string) (time.Duration, bool) {
	if n, err := strconv.Atoi(s); err == nil { // seconds; "+00:00" is none
		return time.Duration(n) * time.Second, true
	}
	sign := time.Duration(1)
	switch {
	case strings.HasPrefix(s, "-"):
		sign, s = -1, s[1:]
	case strings.HasPrefix(s, "+"):
		s = s[1:]
	}
	h, m, ok := strings.Cut(s, ":")
	hours, err1 := strconv.Atoi(h)
	m, _, _ = strings.Cut(m, ":")
	mins, err2 := strconv.Atoi(m)
	if !ok || err1 != nil || err2 != nil {
		return 0, false
	}
	return sign * (time.Duration(hours)*time.Hour + time.Duration(mins)*time.Minute), true
}

// Account is one user account on the router. Rights: "full" may change the
// accounts themselves (the policy "policy"), "write" the configuration,
// "read" neither; "" when the group is not known.
type Account struct {
	Name, Group, Rights, Comment string
	Addresses                    []string // where it may sign in from; empty = anywhere
	Disabled, Expired            bool
	LastLogin                    string // as the router says it; empty until the first one, a REST sign-in is not recorded (CHR 7.24.4)
}

// Accounts joins /user with /user group.
func Accounts(users, groups []Record) []Account {
	rights := map[string]string{}
	for _, g := range groups {
		list := strings.FieldsFunc(g["policy"], func(r rune) bool { return r == ',' || r == ';' })
		switch {
		case slices.Contains(list, "policy"):
			rights[g["name"]] = "full"
		case slices.Contains(list, "write"):
			rights[g["name"]] = "write"
		default:
			rights[g["name"]] = "read"
		}
	}
	out := []Account{}
	for _, u := range users {
		if u["name"] == "" {
			continue
		}
		a := Account{Name: clip(u["name"]), Group: clip(u["group"]), Rights: rights[u["group"]], Comment: clip(u["comment"]), Addresses: []string{},
			Disabled: u["disabled"] == "true", Expired: u["expired"] == "true", LastLogin: clip(u["last-logged-in"])}
		for _, x := range strings.Split(u["address"], ",") {
			if x = strings.TrimSpace(x); x != "" && x != "0.0.0.0/0" && x != "::/0" {
				a.Addresses = append(a.Addresses, x)
			}
		}
		if u["address"] != "" && len(a.Addresses) < len(strings.Split(u["address"], ",")) {
			a.Addresses = []string{} // "everybody" among them: no limit at all
		}
		out = append(out, a)
	}
	slices.SortFunc(out, func(a, b Account) int { return cmp.Compare(a.Name, b.Name) })
	return out
}

// Pool is an address pool a DHCP server hands out, with the pools it goes on
// to when it is full (next-pool) counted in.
type Pool struct {
	Name        string
	Servers     []string // the DHCP servers that use it
	Total, Used int
}

// DHCPPools: the pools of the enabled DHCP servers. A RouterOS that does not
// say how much of a pool is used (total, used) gives none.
func DHCPPools(pools, servers []Record) []Pool {
	by := map[string]Record{}
	for _, p := range pools {
		by[p["name"]] = p
	}
	names := map[string][]string{}
	for _, s := range servers {
		if p := s["address-pool"]; p != "" && p != "static-only" && s["disabled"] != "true" {
			names[p] = append(names[p], s["name"])
		}
	}
	out := []Pool{}
	for name, srv := range names {
		pool, seen := Pool{Name: clip(name), Servers: srv}, map[string]bool{}
		known := by[name] != nil
		for n := name; n != "" && by[n] != nil && !seen[n]; n = by[n]["next-pool"] {
			seen[n] = true
			total, err1 := strconv.Atoi(by[n]["total"])
			used, err2 := strconv.Atoi(by[n]["used"])
			if err1 != nil || err2 != nil {
				known = false
				break
			}
			pool.Total, pool.Used = pool.Total+total, pool.Used+used
		}
		if known && pool.Total > 0 {
			slices.Sort(pool.Servers)
			out = append(out, pool)
		}
	}
	slices.SortFunc(out, func(a, b Pool) int { return cmp.Compare(a.Name, b.Name) })
	return out
}

// Tunnel is a WireGuard peer or an IPsec policy.
type Tunnel struct {
	ID        string // stable while its key (WireGuard) or its networks (IPsec) are
	Kind      string // wireguard | ipsec
	Name      string // its comment, else its name
	Detail    string // the interface; the networks
	Up        bool
	Handshake *time.Duration // WireGuard: how long ago; nil = never
	Phase     string         // IPsec: ph2-state
}

// HandshakeMax: a WireGuard session in use shakes hands every two minutes,
// and is refused by the other end after three; older than this it is down.
const HandshakeMax = 5 * time.Minute

// WireGuardCommand and IPsecCommand print one JSON object a tunnel. Printed
// as a table over SSH, RouterOS leaves out the handshake and the phase; each
// is asked by name, so no key but the public one can come along.
const (
	WireGuardCommand = `:foreach p in=[/interface wireguard peers find where disabled=no] do={:local h "";:local n "";` +
		`:do {:set h [:tostr [/interface wireguard peers get $p last-handshake]]} on-error={};` +
		`:do {:set n [/interface wireguard peers get $p name]} on-error={};` +
		`:put [:serialize to=json {"last-handshake"=$h;"name"=$n;"interface"=[/interface wireguard peers get $p interface];` +
		`"comment"=[:tostr [/interface wireguard peers get $p comment]];"public-key"=[/interface wireguard peers get $p public-key]}]}`
	IPsecCommand = `:foreach p in=[/ip ipsec policy find where disabled=no dynamic=no] do={:if ([:tostr [/ip ipsec policy get $p template]] != "true") do={` +
		`:put [:serialize to=json {"ph2-state"=[:tostr [/ip ipsec policy get $p ph2-state]];"peer"=[:tostr [/ip ipsec policy get $p peer]];` +
		`"src-address"=[:tostr [/ip ipsec policy get $p src-address]];"dst-address"=[:tostr [/ip ipsec policy get $p dst-address]];` +
		`"comment"=[:tostr [/ip ipsec policy get $p comment]]}]}}`
	WireGuardPath = "/interface/wireguard/peers?.proplist=interface,name,comment,disabled,dynamic,public-key,last-handshake"
	IPsecPath     = "/ip/ipsec/policy?.proplist=peer,src-address,dst-address,comment,disabled,dynamic,template,ph2-state"
)

func tunnelID(kind string, parts ...string) string {
	h := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return kind + "-" + hex.EncodeToString(h[:6])
}

func skipTunnel(r Record) bool {
	return r["disabled"] == "true" || r["dynamic"] == "true" || r["template"] == "true"
}

// WireGuardTunnels: the enabled peers.
func WireGuardTunnels(recs []Record) []Tunnel {
	out := []Tunnel{}
	for _, r := range recs {
		if skipTunnel(r) || r["public-key"] == "" {
			continue
		}
		t := Tunnel{ID: tunnelID("wireguard", r["interface"], r["public-key"]), Kind: "wireguard", Detail: clip(r["interface"]),
			Name: clip(cmp.Or(r["comment"], r["name"], r["interface"]))}
		if d, err := ParseDuration(r["last-handshake"]); err == nil {
			t.Handshake, t.Up = &d, d <= HandshakeMax
		}
		out = append(out, t)
	}
	return out
}

// IPsecTunnels: the enabled policies that are no template and were not made
// by RouterOS itself for a client.
func IPsecTunnels(recs []Record) []Tunnel {
	out := []Tunnel{}
	for _, r := range recs {
		if skipTunnel(r) || r["src-address"] == "" {
			continue
		}
		nets := r["src-address"] + " → " + r["dst-address"]
		out = append(out, Tunnel{ID: tunnelID("ipsec", r["peer"], r["src-address"], r["dst-address"]), Kind: "ipsec", Detail: clip(nets),
			Name: clip(cmp.Or(r["comment"], r["peer"], nets)), Phase: clip(r["ph2-state"]), Up: r["ph2-state"] == "established"})
	}
	return out
}
