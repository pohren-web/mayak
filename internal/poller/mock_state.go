package poller

// The simulated state of the router itself (queue 63-66). In order by
// itself; the tags sim-storage-low, sim-clock-off, sim-accounts,
// sim-pool-full, sim-ipsec and sim-tunnel-down make the cases to look at.

import (
	"math"
	"time"

	"mayak/internal/fleet"
)

func mockRouterState(t fleet.Target, seed uint32, s float64, now int64, snap *fleet.Snapshot) {
	const mib = 1 << 20
	bad := 0.0
	snap.Storage = &fleet.StorageSnap{Total: 128 * mib, Free: int64(20+seed%60) * mib, BadBlocks: &bad}
	if hasTag(t, "sim-storage-low") {
		snap.Storage = &fleet.StorageSnap{Total: 16 * mib, Free: 212 << 10, BadBlocks: &bad}
	}
	off, ntp := int64(seed%3)-1, true
	snap.Clock = &fleet.ClockSnap{Offset: &off, NTPEnabled: &ntp, NTPStatus: "synchronized"}
	if hasTag(t, "sim-clock-off") {
		late, no := int64(-754), false
		snap.Clock = &fleet.ClockSnap{Offset: &late, NTPEnabled: &no, NTPStatus: "stopped"}
	}

	poll := t.Username
	if poll == "" {
		poll = "mayak-ro"
	}
	snap.Accounts = []fleet.AccountSnap{
		{Name: poll, Group: "mayak-ro", Rights: "read", Addresses: []string{}},
		{Name: "netadmin", Group: "full", Rights: "full", Addresses: []string{"10.0.0.0/8"}, Comment: "administrators"},
	}
	if hasTag(t, "sim-accounts") {
		snap.Accounts = append(snap.Accounts,
			fleet.AccountSnap{Name: "admin", Group: "full", Rights: "full", Addresses: []string{}, Comment: "system default user"},
			fleet.AccountSnap{Name: "contractor", Group: "write", Rights: "write", Addresses: []string{}, LastLogin: "2026-03-01 10:15:00"},
			fleet.AccountSnap{Name: "old-admin", Group: "full", Rights: "full", Addresses: []string{}, Disabled: true})
	}

	snap.VPNUsers = []fleet.VPNUserSnap{}
	if hasTag(t, "sim-pptp") { // queue 161, 183: the entries of the simulated export
		week, year := time.Now().Add(-7*24*time.Hour).UnixMilli(), time.Now().Add(-365*24*time.Hour).UnixMilli()
		snap.VPNUsers = append(snap.VPNUsers, fleet.VPNUserSnap{Name: "gleb", Service: "any", LastOut: &year}, fleet.VPNUserSnap{Name: "lev", Service: "l2tp", LastOut: &week, Via: "l2tp"},
			fleet.VPNUserSnap{Name: "old", Service: "pptp", Disabled: true, LastOut: &week}, fleet.VPNUserSnap{Name: "vera", Service: "pptp", LastOut: &week})
	}

	used := 40 + int(seed%60) + int(math.Round(wobble(5, 5, s, now)))
	if hasTag(t, "sim-pool-full") {
		used = 190
	}
	snap.Pools = []fleet.PoolSnap{{Name: "dhcp-lan", Servers: []string{"dhcp1"}, Total: 200, Used: used}}

	snap.Tunnels = []fleet.TunnelSnap{}
	up := !hasTag(t, "sim-tunnel-down")
	if hasWireGuard(snap.Interfaces) {
		age := int64(5 + seed%100)
		if !up {
			age = 3725
		}
		snap.Tunnels = append(snap.Tunnels,
			fleet.TunnelSnap{ID: "wg-000000000001", Kind: "wireguard", Name: "branch-1", Detail: "wg-home", Up: up, HandshakeS: &age},
			fleet.TunnelSnap{ID: "wg-000000000002", Kind: "wireguard", Name: "admin phone", Detail: "wg-home"})
	}
	if hasTag(t, "sim-wg-people") { // queue 200: clients made for the people of sim-pptp
		age := int64(30)
		snap.Tunnels = append(snap.Tunnels, fleet.TunnelSnap{ID: "wg-000000000003", Kind: "wireguard", Name: "Vera", Detail: "wg-people", Up: true, HandshakeS: &age},
			fleet.TunnelSnap{ID: "wg-000000000004", Kind: "wireguard", Name: "gleb", Detail: "wg-people"})
	}
	if hasTag(t, "sim-ipsec") {
		phase := "established"
		if !up {
			phase = "no-phase2"
		}
		snap.Tunnels = append(snap.Tunnels, fleet.TunnelSnap{ID: "ipsec-000000000001", Kind: "ipsec", Name: "to the warehouse", Detail: "10.98.1.0/24 → 10.98.2.0/24", Up: up, Phase: phase})
	}
}
