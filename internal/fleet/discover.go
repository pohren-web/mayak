package fleet

// Discovery (SPEC M12, M2.8): routers that are not devices here yet, from
// the neighbours the polls stored and from a scan of addresses. Here only
// what the database knows: which device an address (or a MAC, or a name)
// belongs to, and what the neighbour tables say about an address. Nothing
// is asked of a router.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"mayak/internal/auth"
	"mayak/internal/routeros"
)

// Known: the device here an address belongs to.
type Known struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

// Candidate: a neighbour that no device here is, merged across the devices
// that see it.
type Candidate struct {
	Key      string   `json:"key"`
	Address  string   `json:"address,omitempty"`
	FromARP  bool     `json:"fromArp,omitempty"` // the address is a router's ARP entry for its MAC
	MAC      string   `json:"mac,omitempty"`
	Identity string   `json:"identity,omitempty"`
	Platform string   `json:"platform,omitempty"`
	Board    string   `json:"board,omitempty"`
	Version  string   `json:"version,omitempty"`
	MikroTik bool     `json:"mikrotik"`
	SeenBy   []string `json:"seenBy"` // the devices that list it (of those the user sees)
}

// deviceIndex: every device by address (host, second address, interface
// addresses), MAC and name; 0 marks a key two devices share.
type deviceIndex struct {
	names                 map[int64]string
	byAddr, byMAC, byName map[string]int64
	hostNames             map[string]int64 // hosts that are DNS names, lower case
}

func (s *Store) index(ctx context.Context) (*deviceIndex, error) {
	ix := &deviceIndex{names: map[int64]string{}, byAddr: map[string]int64{}, byMAC: map[string]int64{},
		byName: map[string]int64{}, hostNames: map[string]int64{}}
	rows, err := s.DB.QueryContext(ctx, "SELECT id, name, host, COALESCE(host2, '') FROM devices ORDER BY id")
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id int64
		var name, host, host2 string
		if err := rows.Scan(&id, &name, &host, &host2); err != nil {
			rows.Close()
			return nil, err
		}
		ix.names[id] = name
		for _, h := range []string{host, host2} {
			if h == "" {
				continue
			}
			k := normAddr(h)
			ix.byAddr[k] = id
			if !isAddr(k) {
				ix.hostNames[k] = id
			}
		}
		if prev, dup := ix.byName[strings.ToLower(name)]; dup && prev != id {
			ix.byName[strings.ToLower(name)] = 0
		} else {
			ix.byName[strings.ToLower(name)] = id
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows, err = s.DB.QueryContext(ctx, "SELECT device_id, COALESCE(mac, ''), COALESCE(addresses, '[]') FROM interfaces")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var mac, addrs string
		if err := rows.Scan(&id, &mac, &addrs); err != nil {
			return nil, err
		}
		if m := normMAC(mac); m != "" && m != "00:00:00:00:00:00" {
			if other, seen := ix.byMAC[m]; seen && other != id {
				ix.byMAC[m] = 0
			} else {
				ix.byMAC[m] = id
			}
		}
		var list []string
		if json.Unmarshal([]byte(addrs), &list) == nil {
			for _, a := range list {
				if k := normAddr(a); k != "" {
					if _, seen := ix.byAddr[k]; !seen {
						ix.byAddr[k] = id
					}
				}
			}
		}
	}
	return ix, rows.Err()
}

func isAddr(k string) bool { _, err := netip.ParseAddr(k); return err == nil }

// match: the device a neighbour (or a scanned address) is, by MAC, then
// address, then name; 0 for none.
func (ix *deviceIndex) match(mac, addr, identity string) int64 {
	if v := ix.byMAC[normMAC(mac)]; mac != "" && v != 0 {
		return v
	}
	if v := ix.byAddr[normAddr(addr)]; addr != "" && v != 0 {
		return v
	}
	if v := ix.byName[strings.ToLower(strings.TrimSpace(identity))]; identity != "" && v != 0 {
		return v
	}
	return 0
}

func (ix *deviceIndex) known(id int64) *Known {
	if id == 0 {
		return nil
	}
	return &Known{ID: id, Name: ix.names[id]}
}

type neighbourRow struct {
	device                                             string
	addr, mac, identity, platform, board, version, key string
	fromARP                                            bool
}

// neighbours: the neighbour rows of the devices u sees (all with u nil).
func (s *Store) neighbours(ctx context.Context, u *auth.User) ([]neighbourRow, error) {
	where, args := "1", []any(nil)
	if u != nil {
		where, args = u.DeviceFilter("d")
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT d.name, COALESCE(n.address, ''), COALESCE(n.mac, ''), COALESCE(n.identity, ''),
		COALESCE(n.platform, ''), COALESCE(n.board, ''), COALESCE(n.version, ''), n.address_from_arp
		FROM device_neighbors n JOIN devices d ON d.id = n.device_id WHERE `+where+` ORDER BY d.name`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []neighbourRow
	for rows.Next() {
		var n neighbourRow
		if err := rows.Scan(&n.device, &n.addr, &n.mac, &n.identity, &n.platform, &n.board, &n.version, &n.fromARP); err != nil {
			return nil, err
		}
		n.addr = normAddr(n.addr)
		switch {
		case normMAC(n.mac) != "":
			n.key = "n:" + normMAC(n.mac)
		case n.identity != "":
			n.key = "n:" + strings.ToLower(n.identity)
		default:
			n.key = "n:" + n.addr
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// mikrotik: the platform says so, or the version reads as RouterOS (a
// MikroTik neighbour may report no platform).
func mikrotik(platform, version string) bool {
	return strings.Contains(strings.ToLower(platform), "mikrotik") || routeros.IsRouterOSVersion(version)
}

// Candidates: the neighbours seen by the devices u sees that are no device
// here (of any site: one a user does not see is left out, not named), those
// that report an address first, MikroTik first.
func (s *Store) Candidates(ctx context.Context, u *auth.User) ([]Candidate, error) {
	ix, err := s.index(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := s.neighbours(ctx, u)
	if err != nil {
		return nil, err
	}
	byKey := map[string]*Candidate{}
	var order []string
	for _, n := range rows {
		if n.addr == "" && n.mac == "" && n.identity == "" {
			continue
		}
		if ix.match(n.mac, n.addr, n.identity) != 0 {
			continue
		}
		c := byKey[n.key]
		if c == nil {
			c = &Candidate{Key: n.key, SeenBy: []string{}}
			byKey[n.key] = c
			order = append(order, n.key)
		}
		fill := func(dst *string, v string) {
			if *dst == "" {
				*dst = v
			}
		}
		if c.Address == "" && n.addr != "" {
			c.Address, c.FromARP = n.addr, n.fromARP
		}
		fill(&c.MAC, strings.ToUpper(normMAC(n.mac)))
		fill(&c.Identity, n.identity)
		fill(&c.Platform, n.platform)
		fill(&c.Board, n.board)
		fill(&c.Version, n.version)
		if !contains(c.SeenBy, n.device) {
			c.SeenBy = append(c.SeenBy, n.device)
		}
	}
	out := make([]Candidate, 0, len(order))
	for _, k := range order {
		c := byKey[k]
		c.MikroTik = mikrotik(c.Platform, c.Version)
		c.Version = routeros.CleanVersion(c.Version) // rows stored before 0.7.12 carry the build time
		out = append(out, *c)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if (a.Address != "") != (b.Address != "") {
			return a.Address != ""
		}
		if a.MikroTik != b.MikroTik {
			return a.MikroTik
		}
		return strings.ToLower(a.Identity+a.Address) < strings.ToLower(b.Identity+b.Address)
	})
	return out, nil
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// Seen: what is known here about a scanned address — the device it is
// (by its address, or by the MAC or name a neighbour table gives for it,
// or a DNS name that resolves to it), and that neighbour entry.
type Seen struct {
	Device    *Known     `json:"device,omitempty"`
	Neighbour *Candidate `json:"neighbour,omitempty"`
}

// Recognise looks up each address (normalised). resolved maps the DNS-name
// hosts here (lower case) to the addresses they resolve to; nil: none.
func (s *Store) Recognise(ctx context.Context, addrs []string, resolved map[string][]string) (map[string]Seen, error) {
	ix, err := s.index(ctx)
	if err != nil {
		return nil, err
	}
	for name, list := range resolved {
		if id := ix.hostNames[name]; id != 0 {
			for _, a := range list {
				if k := normAddr(a); k != "" {
					if _, seen := ix.byAddr[k]; !seen {
						ix.byAddr[k] = id
					}
				}
			}
		}
	}
	rows, err := s.neighbours(ctx, nil)
	if err != nil {
		return nil, err
	}
	byAddr := map[string]*Candidate{}
	for _, n := range rows {
		if n.addr == "" {
			continue
		}
		c := byAddr[n.addr]
		if c == nil {
			c = &Candidate{Key: n.key, Address: n.addr, SeenBy: []string{}}
			byAddr[n.addr] = c
		}
		if c.MAC == "" {
			c.MAC = strings.ToUpper(normMAC(n.mac))
		}
		if c.Identity == "" {
			c.Identity = n.identity
		}
		if c.Platform == "" {
			c.Platform = n.platform
		}
		if c.Board == "" {
			c.Board = n.board
		}
		if c.Version == "" {
			c.Version = n.version
		}
		if !contains(c.SeenBy, n.device) {
			c.SeenBy = append(c.SeenBy, n.device)
		}
	}
	out := map[string]Seen{}
	for _, a := range addrs {
		k := normAddr(a)
		var seen Seen
		if c := byAddr[k]; c != nil {
			c.MikroTik = mikrotik(c.Platform, c.Version)
			c.Version = routeros.CleanVersion(c.Version)
			cc := *c
			seen.Neighbour = &cc
			seen.Device = ix.known(ix.match(c.MAC, k, c.Identity))
		} else {
			seen.Device = ix.known(ix.match("", k, ""))
		}
		if seen.Device != nil || seen.Neighbour != nil {
			out[k] = seen
		}
	}
	return out, nil
}

// DNSHosts: the hosts here that are DNS names (lower case), to resolve.
func (s *Store) DNSHosts(ctx context.Context) ([]string, error) {
	ix, err := s.index(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(ix.hostNames))
	for h := range ix.hostNames {
		out = append(out, h)
	}
	sort.Strings(out)
	return out, nil
}

// DemoHosts: the addresses of devices tagged "demo" (any case), never to be
// contacted outside the mock provider (REVIEW SEC-16).
func (s *Store) DemoHosts(ctx context.Context) (map[string]bool, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT host, COALESCE(host2, '') FROM devices d
		WHERE EXISTS (SELECT 1 FROM json_each(CASE WHEN json_valid(d.tags) THEN d.tags ELSE '[]' END) WHERE lower(trim(value)) = 'demo')`)
	if err != nil {
		return nil, fmt.Errorf("demo hosts: %w", err)
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var h1, h2 string
		if err := rows.Scan(&h1, &h2); err != nil {
			return nil, err
		}
		for _, h := range []string{h1, h2} {
			if h != "" {
				out[normAddr(h)] = true
			}
		}
	}
	return out, rows.Err()
}
