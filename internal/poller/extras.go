package poller

// Device page data beyond the basic poll (SPEC M4.1, M4.3): traffic rates
// from the byte counters of two polls, and — every few minutes, they rarely
// change — IP services, discovery neighbours and the VLAN role of every
// bridge port. Only reads.

import (
	"slices"
	"sync"
	"time"

	"mayak/internal/fleet"
	"mayak/internal/routeros"
)

const slowEvery = 5 * time.Minute

type extras struct {
	mu       sync.Mutex
	counters map[string][2]uint64
	at       time.Time
	slowAt   time.Time
	roles    map[string]routeros.VLANRole
	neighbor map[string]string       // port -> neighbour identity
	lists    map[string][]string     // interface -> the interface lists it is a member of; nil = never read
	speeds   map[string]string       // running Ethernet port -> negotiated rate (queue 38); nil = never read
	declined map[string]declinedRead // a read the router refused
	full     []fleet.IfaceSnap       // interfaces of the last full poll (SNMP first, SPEC M3.6)
	brokeOff time.Time               // when an incomplete SNMP answer was last logged
}

// tellIncomplete: an SNMP answer that broke off is logged once an hour.
func (x *extras) tellIncomplete(now time.Time) bool {
	x.mu.Lock()
	defer x.mu.Unlock()
	if !x.brokeOff.IsZero() && now.Sub(x.brokeOff) < time.Hour {
		return false
	}
	x.brokeOff = now
	return true
}

// keepFull keeps the interfaces of a full poll, for the SNMP polls between
// full ones; the per-poll numbers are left out.
func (x *extras) keepFull(ifaces []fleet.IfaceSnap) {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.full = nil
	if ifaces == nil {
		return
	}
	x.full = make([]fleet.IfaceSnap, len(ifaces))
	for i, f := range ifaces {
		f.RxBps, f.TxBps, f.PoeWatts, f.RxBytes, f.TxBytes, f.Secs = nil, nil, nil, nil, nil, 0
		x.full[i] = f
	}
}

// lastFull: a copy of the interfaces of the last full poll; nil = none yet.
func (x *extras) lastFull() []fleet.IfaceSnap {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.full == nil {
		return nil
	}
	return slices.Clone(x.full)
}

func (l *Live) extrasOf(id int64) *extras {
	v, _ := l.extra.LoadOrStore(id, &extras{})
	return v.(*extras)
}

type declinedRead struct {
	version string // the RouterOS version that refused it
	at      time.Time
}

// refusedFor: how long a refused read is not asked again.
const refusedFor = 24 * time.Hour

// refused: the router answered this read with an error while running this
// version — a command or a value its model lacks. An upgrade may bring it and
// an account may get the permission: another version is asked again, and the
// same one once a day.
func (x *extras) refused(cmd, version string, now time.Time) bool {
	x.mu.Lock()
	defer x.mu.Unlock()
	r, ok := x.declined[cmd]
	return ok && r.version == version && now.Sub(r.at) < refusedFor
}

func (x *extras) refuse(cmd, version string, now time.Time) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.declined == nil {
		x.declined = map[string]declinedRead{}
	}
	x.declined[cmd] = declinedRead{version, now}
}

// slowDue: time to read services, neighbours and VLANs again.
func (x *extras) slowDue(now time.Time) bool {
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.slowAt.IsZero() || now.Sub(x.slowAt) >= slowEvery
}

// rates turns the byte counters of this poll and the previous one into bits
// per second, and keeps the bytes between them (uplink traffic, SPEC M17.2);
// a counter that went back (reboot, reset) gives neither.
func (x *extras) rates(ifaces []fleet.IfaceSnap, now map[string][2]uint64, at time.Time) {
	x.mu.Lock()
	defer x.mu.Unlock()
	dt := at.Sub(x.at).Seconds()
	for i := range ifaces {
		cur, ok := now[ifaces[i].Name]
		prev, had := x.counters[ifaces[i].Name]
		if !ok || !had || dt <= 0 || cur[0] < prev[0] || cur[1] < prev[1] {
			continue
		}
		drx, dtx := cur[0]-prev[0], cur[1]-prev[1]
		rx, tx := float64(drx)*8/dt, float64(dtx)*8/dt
		ifaces[i].RxBps, ifaces[i].TxBps = &rx, &tx
		ifaces[i].RxBytes, ifaces[i].TxBytes, ifaces[i].Secs = &drx, &dtx, dt
	}
	x.counters, x.at = now, at
}

// slow stores what was read this time (nil = not read) and applies the
// latest roles and neighbours to the interfaces.
func (x *extras) slow(at time.Time, vlans []routeros.Record, neighbors []routeros.Neighbor, read bool) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if !read {
		return
	}
	x.slowAt = at
	if vlans != nil {
		x.roles = routeros.VLANRoles(vlans)
	}
	if neighbors != nil {
		x.neighbor = map[string]string{}
		for _, n := range neighbors {
			if n.Interface != "" && x.neighbor[n.Interface] == "" {
				name := n.Identity
				if name == "" {
					name = n.Address
				}
				x.neighbor[n.Interface] = name
			}
		}
	}
}

// members stores /interface list member as read (nil = not read this
// time): the lists of each interface, for the uplinks (SPEC M17.2).
func (x *extras) members(recs []routeros.Record) {
	if recs == nil {
		return
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	x.lists = map[string][]string{}
	for _, r := range recs {
		if r["disabled"] == "true" || r["list"] == "" || r["interface"] == "" {
			continue
		}
		x.lists[r["interface"]] = append(x.lists[r["interface"]], r["list"])
	}
}

// speedsRead stores the negotiated rates as read (nil = not read this time).
func (x *extras) speedsRead(m map[string]string) {
	if m == nil {
		return
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	x.speeds = m
}

func (x *extras) apply(ifaces []fleet.IfaceSnap) {
	x.mu.Lock()
	defer x.mu.Unlock()
	for i := range ifaces {
		// the rate of a port that runs; one that went down since is shown without
		if s, ok := x.speeds[ifaces[i].Name]; ok && ifaces[i].Running && ifaces[i].Speed == "" {
			ifaces[i].Speed = s
		}
		if x.lists != nil {
			ifaces[i].Lists = x.lists[ifaces[i].Name]
			if ifaces[i].Lists == nil {
				ifaces[i].Lists = []string{}
			}
		}
		if r, ok := x.roles[ifaces[i].Name]; ok {
			ifaces[i].VlanRole, ifaces[i].VlanIDs = r.Role, r.IDs
		}
		if n, ok := x.neighbor[ifaces[i].Name]; ok {
			ifaces[i].Neighbor = n
		}
	}
}

// withAddresses gives each interface its addresses (nil: not read).
func withAddresses(ifaces []fleet.IfaceSnap, byIface map[string][]string) {
	if byIface == nil {
		return
	}
	for i := range ifaces {
		ifaces[i].Addresses = byIface[ifaces[i].Name]
		if ifaces[i].Addresses == nil {
			ifaces[i].Addresses = []string{}
		}
	}
}

func serviceSnaps(list []routeros.Service) []fleet.ServiceSnap {
	out := make([]fleet.ServiceSnap, 0, len(list))
	for _, s := range list {
		out = append(out, fleet.ServiceSnap{Name: s.Name, Port: s.Port, Disabled: s.Disabled, Allowed: s.From})
	}
	return out
}

// arpPerPoll: at most this many MACs are looked up in the ARP table a cycle.
const arpPerPoll = 16

// fillFromARP: the address of each neighbour that reported none, from the
// router's ARP entries for its MAC (SPEC M12, M16.9), one MAC per read; the
// first refused read ends it (the rest stay without an address).
func fillFromARP(list []routeros.Neighbor, read func(mac string) ([]routeros.Record, error)) {
	wanted := routeros.ARPWanted(list, arpPerPoll)
	if len(wanted) == 0 {
		return
	}
	byMAC := map[string][]routeros.Record{}
	for _, m := range wanted {
		recs, err := read(m)
		if err != nil {
			break
		}
		byMAC[m] = recs
	}
	routeros.FillFromARP(list, byMAC)
}

func neighborSnaps(list []routeros.Neighbor) []fleet.NeighborSnap {
	out := make([]fleet.NeighborSnap, 0, len(list))
	for _, n := range list {
		out = append(out, fleet.NeighborSnap{Interface: n.Interface, Address: n.Address, MAC: n.MAC, Identity: n.Identity,
			Platform: n.Platform, Board: n.Board, Version: n.Version, FromARP: n.FromARP, FoundBy: n.FoundBy, Port: n.Port, Caps: n.Caps})
	}
	return out
}
