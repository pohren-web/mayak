package poller

// The simulator's configuration (SPEC M17.1, M17.7): plausible tables per
// area, stable per device, so the device page's tabs can be shown and
// tested without a router. Secrets go through the same filter as a real
// router's answer.

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"mayak/internal/fleet"
	"mayak/internal/routeros"
)

type rec = routeros.Record

func (m Mock) ReadConfig(_ context.Context, t fleet.Target, area string) ([]ConfigTable, error) {
	if err := knownArea(area); err != nil {
		return nil, err
	}
	seed := fnv1a32(fmt.Sprintf("%d:%s", t.ID, t.Host))
	if seed%17 == 0 || mockCut(t.ID) {
		return nil, errors.New("simulated: no response")
	}
	lan := mockLAN(seed)
	tb := func(name string, rows ...rec) ConfigTable {
		if rows == nil {
			rows = []rec{}
		}
		return ConfigTable{Name: name, Rows: routeros.WithoutSecrets(rows), Total: len(rows)}
	}
	var out []ConfigTable
	leases := mockLeasesOf(t.ID, seed)
	switch area {
	case "map":
		return m.mapTables(t), nil
	case "dhcp":
		out = []ConfigTable{tb("Leases", leases...),
			tb("Servers", rec{".id": "*1", "name": "dhcp-lan", "interface": "bridge-local", "address-pool": "pool-lan", "lease-time": "30m", "disabled": "false"}),
			tb("Pools", rec{".id": "*1", "name": "pool-lan", "ranges": lan + ".100-" + lan + ".199"})}
	case "ipsec":
		out = []ConfigTable{
			tb("Peers", rec{".id": "*1", "name": "to-hq", "address": "198.51.100.10/32", "exchange-mode": "ike2", "profile": "default", "disabled": "false"},
				rec{".id": "*2", "name": "to-branch", "address": "203.0.113.20/32", "exchange-mode": "ike2", "profile": "default", "disabled": "false"}),
			tb("Active peers", rec{".id": "*1", "remote-address": "198.51.100.10", "state": "established", "uptime": "3h12m4s", "rx-bytes": "1048576", "tx-bytes": "524288"}),
			tb("Policies", rec{".id": "*1", "peer": "to-hq", "src-address": lan + ".0/24", "dst-address": "10.0.0.0/16", "tunnel": "true", "action": "encrypt", "ph2-state": "established"},
				rec{".id": "*2", "peer": "to-hq", "src-address": lan + ".0/24", "dst-address": "10.1.0.0/16", "tunnel": "true", "action": "encrypt", "ph2-state": "no-phase2"},
				rec{".id": "*3", "peer": "to-branch", "src-address": lan + ".0/24", "dst-address": "10.20.0.0/24", "tunnel": "true", "action": "encrypt", "ph2-state": "no-phase2"})}
	case "wireguard":
		out = []ConfigTable{tb("Peers", mockWGPeers(t.ID)...)}
	case "wg-client":
		if hasTag(t, "sim-no-wireguard") {
			out = []ConfigTable{tb("Interfaces"), tb("Peers"), tb("IPv4"), tb("IPv6")}
			break
		}
		return []ConfigTable{tb("Interfaces", rec{".id": "*9", "name": "wg-home", "listen-port": "13231", "disabled": "false", "private-key": "never-shown", "public-key": "jfMJYG1rM8yai++Vc7abUN8bLSExdXvNJHteQZYyDnc="}),
			tb("Peers", mockWGPeers(t.ID)...),
			tb("IPv4", rec{".id": "*1", "address": lan + ".1/24", "interface": "bridge-local", "disabled": "false"}, rec{".id": "*2", "address": "10.99.0.1/24", "interface": "wg-home", "disabled": "false"},
				rec{".id": "*3", "address": "198.51.100.2/30", "interface": "ether1", "disabled": "false"}),
			tb("IPv6", rec{".id": "*1", "address": "fe80::1/64", "interface": "wg-home"}, rec{".id": "*2", "address": "fd99::1/64", "interface": "wg-home", "disabled": "false"})}, nil
	case "firewall", "interface-lists", "input":
		filter := []rec{
			{".id": "*1", "chain": "input", "action": "accept", "connection-state": "established,related", "bytes": "8812345", "packets": "61234"},
			{".id": "*2", "chain": "input", "action": "accept", "protocol": "icmp", "bytes": "12034", "packets": "120"},
			{".id": "*3", "chain": "input", "action": "drop", "in-interface-list": "WAN", "comment": "drop the rest from WAN", "bytes": "0", "packets": "0"},
			{".id": "*4", "chain": "forward", "action": "fasttrack-connection", "connection-state": "established,related", "bytes": "99123456", "packets": "812345"},
			{".id": "*5", "chain": "forward", "action": "drop", "in-interface-list": "!LAN", "connection-nat-state": "!dstnat", "bytes": "2048", "packets": "16"},
		}
		nat := []rec{{".id": "*1", "chain": "srcnat", "action": "masquerade", "out-interface-list": "WAN", "bytes": "77123456", "packets": "512345"}}
		out = []ConfigTable{tb("Filter", filter...), tb("NAT", nat...), tb("Mangle"), tb("Raw",
			rec{".id": "*1", "chain": "prerouting", "action": "drop", "src-address-list": "mayak-blocklist", "comment": "Mayak blocklist", "bytes": "4096", "packets": "64"})}
		if area == "input" {
			if hasTag(t, "sim-open-dns") { // queue 91: as its export says (Mock.Export)
				filter = append([]rec{{".id": "*6", "chain": "input", "action": "accept", "protocol": "udp", "dst-port": "53", "comment": "DNS"}}, filter...)
			}
			if hasTag(t, "sim-odd-drops") { // queue 125: a drop by a group of interfaces, one nobody can decide
				filter = []rec{{".id": "*7", "chain": "input", "action": "drop", "time": "0s-8h,mon"},
					{".id": "*8", "chain": "input", "action": "drop", "protocol": "tcp", "dst-port": "22", "in-interface": "all-ethernet"}}
			}
			return []ConfigTable{tb("Lists", rec{".id": "*1", "name": "WAN", "include": "", "exclude": ""}, rec{".id": "*2", "name": "LAN", "include": "", "exclude": ""}),
				tb("Members", rec{".id": "*1", "list": "WAN", "interface": "ether1"}, rec{".id": "*2", "list": "LAN", "interface": "bridge-local"}),
				tb("Filter", filter...), out[3], tb("DNS", rec{"allow-remote-requests": "true", "servers": "1.1.1.1,9.9.9.9"})}, nil
		}
		if area == "interface-lists" {
			out = append([]ConfigTable{tb("Lists", rec{".id": "*1", "name": "WAN", "include": "", "exclude": ""}, rec{".id": "*2", "name": "LAN", "include": "", "exclude": ""}),
				tb("Members", rec{".id": "*1", "list": "WAN", "interface": "ether1"}, rec{".id": "*2", "list": "LAN", "interface": "bridge-local"})}, out...)
			return finishArea(area, out), nil
		}
	case "address-lists":
		out = []ConfigTable{tb("Address lists",
			rec{".id": "*1", "list": "mayak-blocklist", "address": "203.0.113.66", "dynamic": "true", "timeout": "2d23h10m", "creation-time": "2026-11-21 08:01:12", "comment": "Mayak: 12 failed logins"},
			rec{".id": "*2", "list": "trusted", "address": lan + ".0/24", "dynamic": "false"})}
	case "routes":
		out = []ConfigTable{tb("Routes",
			rec{".id": "*1", "dst-address": "0.0.0.0/0", "gateway": "198.51.100.1", "distance": "1", "routing-table": "main", "static": "true", "active": "true", "comment": "ISP"},
			rec{".id": "*2", "dst-address": lan + ".0/24", "gateway": "bridge-local", "distance": "0", "routing-table": "main", "connect": "true", "active": "true"}),
			tb("Routing tables", rec{".id": "*1", "name": "main", "fib": "true"}),
			tb("Static DNS", rec{".id": "*1", "name": "router.lan", "address": lan + ".1", "ttl": "1d"})}
		out[0].Note = "only static or connect entries"
	case "find": // the leases' things on ether2 and ether3; sim-host-<12 hex digits> puts one more on ether5
		hosts := []rec{}
		arp := []rec{}
		for i, l := range leases[:3] {
			hosts = append(hosts, rec{"mac-address": l["mac-address"], "on-interface": fmt.Sprintf("ether%d", 2+i%2), "bridge": "bridge-local", "vid": "10", "local": "false"})
			arp = append(arp, rec{"address": l["address"], "mac-address": l["mac-address"], "interface": "bridge-local", "status": "reachable", "dynamic": "true"})
		}
		for _, tag := range t.Tags {
			if h, ok := strings.CutPrefix(tag, "sim-host-"); ok {
				hosts = append(hosts, rec{"mac-address": h, "on-interface": "ether5", "bridge": "bridge-local", "local": "false"})
			}
		}
		out = []ConfigTable{tb("Leases", leases...), tb("ARP", arp...), tb("Hosts", hosts...)}
	case "bridge":
		out = []ConfigTable{tb("Hosts",
			rec{".id": "*1", "mac-address": fmt.Sprintf("02:00:00:%02X:00:00", seed&255), "on-interface": "ether2", "bridge": "bridge-local", "vid": "10", "local": "false"},
			rec{".id": "*2", "mac-address": fmt.Sprintf("02:00:00:%02X:00:01", seed&255), "on-interface": "ether3", "bridge": "bridge-local", "vid": "10", "local": "false"}),
			tb("Ports", rec{".id": "*1", "interface": "ether2", "bridge": "bridge-local", "role": "designated-port", "status": "in-bridge", "pvid": "10"},
				rec{".id": "*2", "interface": "ether3", "bridge": "bridge-local", "role": "designated-port", "status": "in-bridge", "pvid": "10"}),
			tb("Leases", leases...)}
	}
	return finishArea(area, out), nil
}
