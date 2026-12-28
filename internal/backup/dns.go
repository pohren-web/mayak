package backup

// Routers whose DNS answers the internet (queue 91, SPEC M16.8). A router
// that takes DNS requests of others (/ip dns allow-remote-requests) answers
// strangers too, unless its firewall stops them on the uplinks; such routers
// are used to flood a third party. Judged from the newest complete backup of
// each device: no router is asked, and one that is away is judged, too. The
// button of the Security page asks the router itself, by the same rules. An
// interface that joins an interface list by itself (a PPP profile's
// interface-list) is not in an export: only the router knows it.

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"sync"

	"mayak/internal/auth"
	"mayak/internal/fleet"
	"mayak/internal/poller"
)

// Resolver: a router whose DNS strangers may reach.
type Resolver struct {
	poller.Exposure
	CheckedAt int64 `json:"checkedAt"` // the router still had this configuration then, epoch ms
}

// DNSReport: what the backups say about the routers asked for.
type DNSReport struct {
	Open map[int64]Resolver `json:"-"`
	// Services: what the firewall does to each IP service that is on, by its
	// name; a router with a backup is in it (queue 174)
	Services map[int64]map[string]Resolver `json:"-"`
	Advice   map[int64]Advised             `json:"-"`        // what to improve (hardening.go); a router with a backup is in it, with nothing to improve, too
	Missed   map[int64][]MissedUplink      `json:"-"`        // interfaces that look like uplinks and are not known as such (missed.go)
	Over6    map[int64]Over6               `json:"-"`        // services open over IPv6 (ipv6.go)
	VPN      map[int64][]OldVPN            `json:"-"`        // old VPN servers strangers may reach (vpn.go)
	Judged   int                           `json:"judged"`   // routers with a complete backup
	Closed   int                           `json:"closed"`   // take requests of others, and the firewall stops strangers
	NoBackup int                           `json:"noBackup"` // routers without one: nothing is known of their DNS
}

// Resolvers judges, and remembers what it found in a backup.
type Resolvers struct {
	Store *fleet.Store

	mu    sync.Mutex
	found map[int64]judgedDNS // device id ->
}

type judgedDNS struct {
	backup   int64
	uplinks  string // their names and types, and whether each has an address
	e        poller.Exposure
	answers  bool
	vpn      []OldVPN
	advice   []Advice
	six      [2]*Over6         // as the export says, and with the reverse proxy on
	ways     map[string]string // missed.go
	services map[string]poller.Exposure
	carried  []string
}

// Advised: what to improve on a router, by the backup it had until CheckedAt.
type Advised struct {
	CheckedAt int64    `json:"checkedAt"`
	Items     []Advice `json:"items"`
}

// Check judges the devices given that u sees.
func (c *Resolvers) Check(ctx context.Context, u *auth.User, ids []int64) (DNSReport, error) {
	out := DNSReport{Open: map[int64]Resolver{}, VPN: map[int64][]OldVPN{}, Advice: map[int64]Advised{}, Over6: map[int64]Over6{}, Missed: map[int64][]MissedUplink{}, Services: map[int64]map[string]Resolver{}}
	latest, err := c.Store.LatestIDs(ctx, u)
	if err != nil {
		return out, err
	}
	uplinks, err := c.Store.UplinksOf(ctx, ids)
	if err != nil {
		return out, err
	}
	others, err := c.Store.OtherInterfaces(ctx, ids)
	if err != nil {
		return out, err
	}
	addrs6, err := c.Store.InterfaceAddresses6(ctx, ids)
	if err != nil {
		return out, err
	}
	polled, err := c.Store.OpenServices(ctx, ids)
	if err != nil {
		return out, err
	}
	proxied := map[int64]bool{}
	for _, o := range polled {
		if o.Name == "reverse-proxy" {
			proxied[o.DeviceID] = true
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.found == nil {
		c.found = map[int64]judgedDNS{}
	}
	for _, id := range ids {
		b, ok := latest[id]
		if !ok {
			out.NoBackup++
			continue
		}
		found, known := uplinks[id]
		ups, idle := poller.UplinkNames(found)
		key := ""
		for _, i := range found {
			key += fmt.Sprintf("%s\x00%s\x00%t\x00%t\x00", i.Name, i.Type, len(i.Addresses) > 0, i.Running)
		}
		f := c.found[id]
		if f.backup != b.BackupID || f.uplinks != key {
			_, text, err := c.Store.GetBackup(ctx, b.BackupID)
			if errors.Is(err, fleet.ErrNotFound) { // removed this moment
				out.NoBackup++
				continue
			}
			if err != nil {
				return out, err
			}
			f = judgedDNS{backup: b.BackupID, uplinks: key}
			commands := Statements(text) // not by its text: an export may wrap a line anywhere
			tables := append(inputTables(commands), poller.KindsTable(found))
			f.e, f.answers = poller.DNSExposure(ups, tables)
			f.e = f.e.WithLinks(idle)
			for _, v := range oldVPN(commands, ups, tables) {
				v.Exposure = v.WithLinks(idle)
				f.vpn = append(f.vpn, v)
			}
			f.advice = advise(commands, ups, tables)
			f.six = [2]*Over6{over6(commands, ups, poller.KindsTable(found), false), over6(commands, ups, poller.KindsTable(found), true)}
			f.services = map[string]poller.Exposure{}
			// each of them, on or not: which are on is said by the poll. A service
			// RouterOS switches on by itself is not in the export (reverse-proxy,
			// seen on 18 routers 2026-12-25)
			said := servicesOf(commands)
			for n, port := range servicePorts {
				f.services[n] = poller.PortExposure(n, cmp.Or(said[n].port, port), "tcp", ups, tables).WithLinks(idle)
			}
			f.ways = ways(commands)
			for _, r := range records(commands, "/interface pppoe-client") {
				f.carried = append(f.carried, r["interface"])
			}
			c.found[id] = f
		}
		out.Judged++
		out.Advice[id] = Advised{CheckedAt: b.CheckedAt, Items: f.advice}
		out.Services[id] = map[string]Resolver{}
		for n, e := range f.services {
			if len(ups) == 0 && known {
				e = poller.Inside(e.Service, e.Port)
			}
			out.Services[id][n] = Resolver{Exposure: e, CheckedAt: b.CheckedAt}
		}
		for _, v := range f.vpn {
			if v.Verdict != "closed" && !(len(ups) == 0 && known) {
				v.CheckedAt = b.CheckedAt
				out.VPN[id] = append(out.VPN[id], v)
			}
		}
		if m := missed(others[id], f.ways, f.carried, len(ups) > 0); len(m) > 0 {
			out.Missed[id] = m
		}
		six := f.six[0]
		if proxied[id] {
			six = f.six[1]
		}
		if six != nil && public6(addrs6[id]) && !(len(ups) == 0 && known) {
			o := *six
			o.CheckedAt = b.CheckedAt
			out.Over6[id] = o
		}
		switch {
		case !f.answers:
		case f.e.Verdict == "closed":
			out.Closed++
		case len(ups) == 0 && known: // said by hand: nothing leads outside from here
		default:
			out.Open[id] = Resolver{Exposure: f.e, CheckedAt: b.CheckedAt}
		}
	}
	return out, nil
}
