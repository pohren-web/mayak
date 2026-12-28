package fleet

// The map of the whole fleet (SPEC M12, queue 100): the sites and the tunnels
// between them, from what the polls stored. A router does not say who is at
// the other end of its tunnel; two of its own answers together do:
//
//   - the addresses of the tunnel interfaces: 10.99.0.1/30 here, 10.99.0.2/30
//     there. In a network of many the one with the most tunnels is the middle.
//   - the networks of an IPsec policy: from A to B here, from B to A there.

import (
	"context"
	"encoding/json"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"

	"mayak/internal/auth"
)

type SiteNode struct {
	ID      int64  `json:"id"` // 0: the devices without a site
	Name    string `json:"name"`
	Devices int    `json:"devices"` // switched off ones aside
	Down    int    `json:"down"`    // not online
	Clients int    `json:"clients"` // things connected now
	Loose   int    `json:"loose"`   // tunnels whose other end is not known here
}

// SiteTunnel: one tunnel between two sites, A of the link's site A.
type SiteTunnel struct {
	Kind    string `json:"kind"` // wireguard | ipsec | the type of the interface
	ADevice int64  `json:"aDevice"`
	AName   string `json:"aName"`
	APort   string `json:"aPort"`
	BDevice int64  `json:"bDevice"`
	BName   string `json:"bName"`
	BPort   string `json:"bPort"`
	Up      bool   `json:"up"`
	Since   *int64 `json:"since,omitempty"`
	// tunnels on the interface of each end; 0: no interface of its own (IPsec)
	APeers int `json:"aPeers"`
	BPeers int `json:"bPeers"`
	// the changes of the last TunnelDays: how often it was lost, and the last
	// TunnelTold of them, the latest first; nil WasFrom: a tunnel
	// whose state no router tells (GRE): nothing is remembered
	Lost    int         `json:"lost"`
	Was     []TunnelWas `json:"was"`
	WasFrom *int64      `json:"wasFrom,omitempty"`
}

type SiteLink struct {
	A       int64        `json:"a"`
	B       int64        `json:"b"`
	Tunnels []SiteTunnel `json:"tunnels"`
}

type SiteMap struct {
	Sites []SiteNode `json:"sites"`
	Links []SiteLink `json:"links"`
	// how admins arranged it: the places, of the direction asked for, and the
	// site the tree starts from; both only of what u sees
	Layout map[string]TopoPos `json:"layout"`
	Root   string             `json:"root"`
}

// tunnelType: an interface type that is a tunnel to another router.
func tunnelType(typ string) bool {
	t := strings.ToLower(typ)
	if t == "wg" || t == "wireguard" {
		return true
	}
	for _, p := range []string{"gre", "ipip", "eoip", "l2tp", "sstp", "ovpn", "pptp", "vxlan"} {
		if strings.HasPrefix(t, p) {
			return true
		}
	}
	return false
}

// SitesView: the key the arranged map of the sites is kept under.
func SitesView(down bool) string {
	if down {
		return "sites:down"
	}
	return "sites"
}

type tunnelEnd struct {
	dev     int64
	port    string
	kind    string
	addr    netip.Addr
	up      bool
	since   *int64
	tunnels int
	used    bool
}

// SiteMap of what u sees.
func (s *Store) SiteMap(ctx context.Context, u *auth.User, down bool) (*SiteMap, error) {
	where, args := u.DeviceFilter("d")
	nodes := map[int64]*SiteNode{}
	sites, err := s.ListSites(ctx, u)
	if err != nil {
		return nil, err
	}
	for _, x := range sites {
		nodes[x.ID] = &SiteNode{ID: x.ID, Name: x.Name}
	}
	siteOf, names, status := map[int64]int64{}, map[int64]string{}, map[int64]string{}
	rows, err := s.DB.QueryContext(ctx, `SELECT d.id, d.name, COALESCE(d.site_id, 0), COALESCE(d.status, 'unknown'),
		(SELECT COUNT(*) FROM map_hosts h WHERE h.device_id = d.id AND h.online = 1) FROM devices d WHERE d.enabled = 1 AND `+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id, site int64
		var name, now string
		var clients int
		if err := rows.Scan(&id, &name, &site, &now, &clients); err != nil {
			return nil, err
		}
		n := nodes[site]
		if n == nil {
			n = &SiteNode{ID: site}
			nodes[site] = n
		}
		siteOf[id], names[id], status[id] = site, name, now
		n.Devices++
		if now != "online" {
			n.Down++
		} else {
			n.Clients += clients
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	tunnels, err := s.FleetTunnels(ctx, u)
	if err != nil {
		return nil, err
	}
	type key struct {
		dev  int64
		port string
	}
	pasts, err := s.tunnelPasts(ctx, u)
	if err != nil {
		return nil, err
	}
	wg := map[key][]TunnelSnap{}
	var ipsec []FleetTunnel
	for _, t := range tunnels {
		switch {
		case t.Gone:
		case t.Kind == "wireguard":
			wg[key{t.DeviceID, t.Detail}] = append(wg[key{t.DeviceID, t.Detail}], t.TunnelSnap)
		case t.Kind == "ipsec":
			ipsec = append(ipsec, t)
		}
	}
	nets := map[netip.Prefix][]*tunnelEnd{}
	var ends []*tunnelEnd
	irows, err := s.DB.QueryContext(ctx, `SELECT i.device_id, i.name, COALESCE(i.type,''), i.running, COALESCE(i.addresses,'[]')
		FROM interfaces i JOIN devices d ON d.id = i.device_id WHERE i.disabled = 0 AND d.enabled = 1 AND `+where+` ORDER BY i.device_id, i.name`, args...)
	if err != nil {
		return nil, err
	}
	defer irows.Close()
	for irows.Next() {
		var e tunnelEnd
		var addrs string
		if err := irows.Scan(&e.dev, &e.port, &e.kind, &e.up, &addrs); err != nil {
			return nil, err
		}
		if !tunnelType(e.kind) {
			continue
		}
		e.tunnels = 1
		if list := wg[key{e.dev, e.port}]; len(list) > 0 {
			e.kind, e.tunnels = "wireguard", len(list)
			e.up = slices.ContainsFunc(list, func(t TunnelSnap) bool { return t.Up })
			if len(list) == 1 {
				e.since = list[0].Since
			}
		} else if t := strings.ToLower(e.kind); t == "wg" || t == "wireguard" {
			e.kind, e.tunnels = "wireguard", 0
		}
		var list []string
		if json.Unmarshal([]byte(addrs), &list) != nil {
			continue
		}
		p := &e
		ends = append(ends, p)
		for _, a := range list {
			if pre, err := netip.ParsePrefix(a); err == nil && !pre.IsSingleIP() && !pre.Addr().IsLinkLocalUnicast() {
				p.addr = pre.Addr()
				nets[pre.Masked()] = append(nets[pre.Masked()], p)
			}
		}
	}
	if err := irows.Err(); err != nil {
		return nil, err
	}

	// both: a tunnel between a and b works. What a router said last holds only
	// while it answers; the end that does tells for the other. told: it is the
	// tunnel it tells of (a WireGuard handshake, an IPsec SA) - of a tunnel
	// that merely runs (GRE without keepalive) it knows nothing.
	both := func(a, b int64, aUp, bUp, told bool) bool {
		readA, readB := status[a] == "online", status[b] == "online"
		dead := status[a] == "offline" || status[b] == "offline"
		switch {
		case readA && readB:
			return aUp && bUp
		case dead && !told:
			return false
		case readA:
			return aUp
		case readB:
			return bUp
		}
		return !dead && aUp && bUp
	}
	// upTo: what a hub says of its tunnel to one device. Of several peers it is
	// the one named after the device; without a name, that some peer is up says
	// nothing of a device that does not answer.
	upTo := func(hub *tunnelEnd, dev int64) bool {
		if hub.tunnels < 2 {
			return hub.up
		}
		for _, t := range wg[key{hub.dev, hub.port}] {
			if strings.EqualFold(strings.TrimSpace(t.Name), strings.TrimSpace(names[dev])) {
				return t.Up
			}
		}
		return hub.up && status[dev] != "offline"
	}
	// peerOf: the tunnel of an end that leads to a device, "" when it cannot be told
	peerOf := func(e *tunnelEnd, to int64) string {
		list := wg[key{e.dev, e.port}]
		if len(list) == 1 {
			return list[0].ID
		}
		for _, t := range list {
			if strings.EqualFold(strings.TrimSpace(t.Name), strings.TrimSpace(names[to])) {
				return t.ID
			}
		}
		return ""
	}
	links, joined := map[[2]int64]*SiteLink{}, map[[5]any]bool{}
	join := func(kind string, a, b int64, aPort, bPort string, up bool, since *int64, aPeers, bPeers int, aID, bID string) {
		x, y := siteOf[a], siteOf[b]
		if x == y {
			return
		}
		if x > y {
			x, y, a, b, aPort, bPort, aPeers, bPeers, aID, bID = y, x, b, a, bPort, aPort, bPeers, aPeers, bID, aID
		}
		id := [5]any{kind, a, aPort, b, bPort} // IPv4 and IPv6 in one tunnel are one
		if joined[id] {
			return
		}
		joined[id] = true
		k := [2]int64{x, y}
		if links[k] == nil {
			links[k] = &SiteLink{A: x, B: y}
		}
		t := SiteTunnel{Kind: kind, ADevice: a, AName: names[a], APort: aPort, BDevice: b, BName: names[b], BPort: bPort, Up: up, Since: since, APeers: aPeers, BPeers: bPeers, Was: []TunnelWas{}}
		// both ends tell of the same tunnel: the one that saw more, not both added
		for _, id := range []tunnelID{{a, aID}, {b, bID}} {
			if p := pasts[id]; p != nil && id.tunnel != "" && (t.WasFrom == nil || len(p.was) > len(t.Was)) {
				from := p.from
				t.WasFrom = &from
				t.Was = append([]TunnelWas{}, p.was...)
			}
		}
		for _, w := range t.Was {
			if !w.Up && !w.Back {
				t.Lost++
			}
		}
		t.Was = t.Was[:min(len(t.Was), TunnelTold)]
		links[k].Tunnels = append(links[k].Tunnels, t)
	}
	for _, list := range nets {
		alike := map[netip.Addr]bool{} // the same address twice: two networks that only look the same
		twice := false
		for _, e := range list {
			twice = twice || alike[e.addr]
			alike[e.addr] = true
		}
		if len(list) < 2 || twice {
			continue
		}
		hub := list[0]
		for _, e := range list {
			if e.tunnels > hub.tunnels {
				hub = e
			}
		}
		for _, e := range list {
			if e != hub && e.dev != hub.dev {
				join(e.kind, hub.dev, e.dev, hub.port, e.port, both(hub.dev, e.dev, upTo(hub, e.dev), e.up, e.kind == "wireguard"), e.since, hub.tunnels, e.tunnels, peerOf(hub, e.dev), peerOf(e, hub.dev))
				e.used, hub.used = true, true
			}
		}
	}
	// two pairs of routers with the same networks: nobody knows whose is whose
	alike := map[string]int{}
	for _, t := range ipsec {
		alike[t.Detail]++
	}
	paired := map[int]bool{}
	for i, t := range ipsec {
		src, dst, ok := strings.Cut(t.Detail, " → ")
		if !ok || paired[i] {
			continue
		}
		for j := i + 1; j < len(ipsec); j++ {
			if o := ipsec[j]; !paired[j] && o.DeviceID != t.DeviceID && o.Detail == dst+" → "+src && alike[t.Detail] == 1 && alike[o.Detail] == 1 {
				join("ipsec", t.DeviceID, o.DeviceID, t.Name, o.Name, both(t.DeviceID, o.DeviceID, t.Up, o.Up, true), t.Since, 0, 0, t.ID, o.ID)
				paired[i], paired[j] = true, true
				break
			}
		}
		if !paired[i] {
			nodes[siteOf[t.DeviceID]].Loose++
		}
	}
	for _, e := range ends {
		if n := nodes[siteOf[e.dev]]; !e.used && n != nil {
			n.Loose += e.tunnels
		}
	}

	out := &SiteMap{Sites: []SiteNode{}, Links: []SiteLink{}}
	seen := func(node string) bool {
		id, err := strconv.ParseInt(strings.TrimPrefix(node, "site:"), 10, 64)
		return err == nil && nodes[id] != nil
	}
	if out.Layout, err = s.layout(ctx, SitesView(down), seen); err != nil {
		return nil, err
	}
	shown, err := s.topologyShown(ctx, SitesView(false), seen)
	if err != nil {
		return nil, err
	}
	out.Root = shown.Root
	for _, n := range nodes {
		out.Sites = append(out.Sites, *n)
	}
	sort.Slice(out.Sites, func(i, j int) bool { return out.Sites[i].ID < out.Sites[j].ID })
	for _, l := range links {
		sort.Slice(l.Tunnels, func(i, j int) bool {
			a, b := l.Tunnels[i], l.Tunnels[j]
			if a.AName != b.AName {
				return a.AName < b.AName
			}
			return a.APort+a.BPort < b.APort+b.BPort
		})
		out.Links = append(out.Links, *l)
	}
	sort.Slice(out.Links, func(i, j int) bool {
		if out.Links[i].A != out.Links[j].A {
			return out.Links[i].A < out.Links[j].A
		}
		return out.Links[i].B < out.Links[j].B
	})
	return out, nil
}
