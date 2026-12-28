package poller

// The state of the router itself (queue 63-66), read with the slow cycle:
// clock and NTP, accounts, DHCP pools, tunnels (the flash memory comes with
// /system resource in every poll). A router with watched tunnels is asked
// for its tunnels in every poll. Reads only, no secret among them.

import (
	"errors"
	"math"
	"slices"
	"strings"
	"time"

	"mayak/internal/fleet"
	"mayak/internal/routeros"
)

// lister reads a menu, over SSH or REST.
type lister func(menu string) ([]routeros.Record, error)

func sshLister(run func(string) (string, error)) lister {
	return func(menu string) ([]routeros.Record, error) { return printSSH(run, menu+" print as-value") }
}

func restLister(get func(string, any) error) lister {
	return func(menu string) ([]routeros.Record, error) {
		var recs []routeros.Record
		err := get(menuPath(menu), &recs)
		return recs, err
	}
}

// restOne: a menu that is one record over REST (/system clock).
func restOne(get func(string, any) error) lister {
	return func(menu string) ([]routeros.Record, error) {
		var rec routeros.Record
		err := get(menuPath(menu), &rec)
		return []routeros.Record{rec}, err
	}
}

func menuPath(menu string) string {
	return "/" + strings.ReplaceAll(strings.TrimPrefix(menu, "/"), " ", "/")
}

func storageSnap(res routeros.Resource) *fleet.StorageSnap {
	if res.TotalStorage <= 0 {
		return nil
	}
	return &fleet.StorageSnap{Free: res.FreeStorage, Total: res.TotalStorage, BadBlocks: res.BadBlocks}
}

// readClock: how far the router's clock is from ours. Taken half-way
// between asking and the answer, so a slow link moves it by half its delay.
func readClock(one lister) *fleet.ClockSnap {
	c, read := &fleet.ClockSnap{}, false
	before := time.Now()
	recs, err := one("/system clock")
	mid := before.Add(time.Since(before) / 2)
	if err == nil && len(recs) == 1 {
		if at, ok := routeros.ClockTime(recs[0]); ok {
			off := int64(math.Round(at.Sub(mid).Seconds()))
			c.Offset, c.GMT, read = &off, routeros.GMTOffset(recs[0]), true
		}
	}
	if recs, err := one("/system ntp client"); err == nil && len(recs) == 1 && recs[0]["enabled"] != "" {
		on := recs[0]["enabled"] == "true" || recs[0]["enabled"] == "yes"
		c.NTPEnabled, c.NTPStatus, read = &on, recs[0]["status"], true
	}
	if !read {
		return nil
	}
	return c
}

func readAccounts(list lister) []fleet.AccountSnap {
	users, err := list("/user")
	if err != nil || len(users) == 0 { // there is always one: ours
		return nil
	}
	groups, err := list("/user group")
	if err != nil {
		groups = nil // names without rights
	}
	out := []fleet.AccountSnap{}
	for _, a := range routeros.Accounts(users, groups) {
		out = append(out, fleet.AccountSnap{Name: a.Name, Group: a.Group, Rights: a.Rights, Addresses: a.Addresses,
			Disabled: a.Disabled, Expired: a.Expired, Comment: a.Comment, LastLogin: a.LastLogin})
	}
	return out
}

// vpnUsersMost: a router with more is a provider's, and the list is no help.
const vpnUsersMost = 2000

// readVPNUsers: who may dial in over PPP and who is connected (queue 183);
// ask names the fields, so no password is sent.
func readVPNUsers(clock *fleet.ClockSnap, ask func(menu string, fields []string) ([]routeros.Record, error)) []fleet.VPNUserSnap {
	secrets, err := ask("/ppp secret", routeros.PPPSecretFields)
	if err != nil || len(secrets) > vpnUsersMost {
		return nil
	}
	active, err := ask("/ppp active", routeros.PPPActiveFields)
	if err != nil {
		return nil
	}
	out := []fleet.VPNUserSnap{}
	for _, u := range routeros.PPPUsers(secrets, active) {
		s := fleet.VPNUserSnap{Name: u.Name, Service: u.Service, Disabled: u.Disabled, Via: u.Via}
		if !u.LastOut.IsZero() {
			at := u.LastOut // in the local time of the router
			if clock != nil {
				at = at.Add(-clock.GMT)
				if clock.Offset != nil { // a clock that is wrong wrote a wrong time
					// ... unless it went wrong later, by a restart: then nobody
					// can have left in what is still to come
					if right := at.Add(-time.Duration(*clock.Offset) * time.Second); !right.After(time.Now().Add(time.Minute)) {
						at = right
					}
				}
			}
			ms := at.UnixMilli()
			s.LastOut = &ms
		}
		out = append(out, s)
	}
	return out
}

func readPools(list lister, nextPools func() ([]routeros.Record, error)) []fleet.PoolSnap {
	servers, err := list("/ip dhcp-server")
	if err != nil {
		return nil
	}
	out := []fleet.PoolSnap{}
	if len(servers) == 0 {
		return out
	}
	pools, err := list("/ip pool")
	if err != nil {
		return nil
	}
	if nextPools != nil { // over SSH the plain print leaves next-pool out
		if detail, err := nextPools(); err == nil {
			next := map[string]string{}
			for _, d := range detail {
				next[d["name"]] = d["next-pool"]
			}
			for _, p := range pools {
				if v := next[p["name"]]; v != "" && v != "none" {
					p["next-pool"] = v
				}
			}
		}
	}
	for _, p := range routeros.DHCPPools(pools, servers) {
		out = append(out, fleet.PoolSnap{Name: p.Name, Servers: p.Servers, Total: p.Total, Used: p.Used})
	}
	return out
}

// readTunnels: a kind the router refuses to list has no tunnels; any other
// error leaves what was read before (nil).
func readTunnels(ifaces []fleet.IfaceSnap, ask func(kind string) ([]routeros.Record, error)) []fleet.TunnelSnap {
	out := []fleet.TunnelSnap{}
	add := func(kind string, parse func([]routeros.Record) []routeros.Tunnel) bool {
		recs, err := ask(kind)
		if err != nil {
			return refusedRead(err)
		}
		for _, t := range parse(recs) {
			s := fleet.TunnelSnap{ID: t.ID, Kind: t.Kind, Name: t.Name, Detail: t.Detail, Up: t.Up, Phase: t.Phase}
			if t.Handshake != nil {
				age := int64(t.Handshake.Seconds())
				s.HandshakeS = &age
			}
			out = append(out, s)
		}
		return true
	}
	if hasWireGuard(ifaces) && !add("wireguard", routeros.WireGuardTunnels) || !add("ipsec", routeros.IPsecTunnels) {
		return nil
	}
	return out
}

func refusedRead(err error) bool {
	var status routeros.StatusError
	return errors.Is(err, errNotAsked) || routeros.IsCommandError(err) || errors.As(err, &status) && status < 500
}

func hasWireGuard(ifaces []fleet.IfaceSnap) bool {
	for _, i := range ifaces {
		if i.Type == "wg" || i.Type == "wireguard" {
			return true
		}
	}
	return false
}

func tunnelsSSH(ifaces []fleet.IfaceSnap, run func(string) (string, error)) []fleet.TunnelSnap {
	return readTunnels(ifaces, func(kind string) ([]routeros.Record, error) {
		cmd := routeros.IPsecCommand
		if kind == "wireguard" {
			cmd = routeros.WireGuardCommand
		}
		out, err := run(cmd)
		if err != nil {
			return nil, err
		}
		return routeros.RecordsFromJSONLines(out)
	})
}

func tunnelsREST(ifaces []fleet.IfaceSnap, get func(string, any) error) []fleet.TunnelSnap {
	return readTunnels(ifaces, func(kind string) ([]routeros.Record, error) {
		path := routeros.IPsecPath
		if kind == "wireguard" {
			path = routeros.WireGuardPath
		}
		var recs []routeros.Record
		err := get(path, &recs)
		return recs, err
	})
}

// stateSSH and stateREST: the part of the slow cycle.
func stateSSH(run func(string) (string, error), snap *fleet.Snapshot) {
	list := sshLister(run)
	snap.Clock = readClock(list)
	snap.Accounts = readAccounts(list)
	snap.Pools = readPools(list, func() ([]routeros.Record, error) { return printSSH(run, "/ip pool print detail as-value") })
	snap.VPNUsers = readVPNUsers(snap.Clock, func(menu string, fields []string) ([]routeros.Record, error) {
		return printSSH(run, menu+" print as-value proplist="+strings.Join(fields, ","))
	})
}

func stateREST(get func(string, any) error, snap *fleet.Snapshot) {
	snap.Clock = readClock(restOne(get))
	snap.Accounts = readAccounts(restLister(get))
	snap.Pools = readPools(restLister(get), nil)
	snap.VPNUsers = readVPNUsers(snap.Clock, func(menu string, fields []string) ([]routeros.Record, error) {
		var recs []routeros.Record
		err := get(menuPath(menu)+"?.proplist="+strings.Join(fields, ","), &recs)
		return recs, err
	})
}

// tunnelChanges: the watched tunnels that went down or came up since the
// read before; one not read before, or gone from the router, tells nothing.
func tunnelChanges(before map[string]bool, watched []string, list []fleet.TunnelSnap) []fleet.TunnelSnap {
	var out []fleet.TunnelSnap
	for _, t := range list {
		if was, ok := before[t.ID]; ok && was != t.Up && slices.Contains(watched, t.ID) {
			out = append(out, t)
		}
	}
	return out
}
