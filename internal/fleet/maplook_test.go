package fleet

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

// The map of queue 101 and 102: providers, and a hint about a slow port.

func TestProviderName(t *testing.T) {
	for _, c := range [][3]string{
		{"WAN1: ISP_ACME static 192.0.2.5/30", "ether1", "Acme"},
		{"WAN uplink", "ether1", ""},
		{"ISP: Omega Net", "ether1", "Omega Net"},
		{"", "ether1-isp-delta", "delta"},
		{"uplink", "sfp-sfpplus1", ""},
		{"WAN", "ether2-omega", "omega"},
		{"Omega (backup) gw=192.0.2.1", "ether2", "Omega"},
		{"ТЕЛЕКОМ основной", "ether1", "Телеком основной"},
		{"to provider Acme", "ether1", "Acme"},
		{"WAN2", "ether2", ""},
	} {
		if got := ProviderName(c[0], c[1]); got != c[2] {
			t.Errorf("%q on %q: %q, want %q", c[0], c[1], got, c[2])
		}
	}
}

func TestProviders(t *testing.T) {
	ctx := context.Background()
	fresh := time.Now().UnixMilli()
	s := mapStore(t, "INSERT INTO sites (id, name) VALUES (1, 'A'), (2, 'B')",
		`INSERT INTO devices (id, name, host, site_id, method, status, cpu) VALUES
			(1, 'gw', '10.0.0.1', 1, 'ssh', 'online', 12.6), (2, 'sw', '10.0.0.2', 1, 'ssh', 'online', NULL),
			(3, 'old', '10.0.0.3', 1, 'ssh', 'offline', 40), (4, 'far', '10.9.0.1', 2, 'ssh', 'online', 5), (5, 'sw-free', '10.0.0.5', 1, 'ssh', 'online', NULL)`,
		"UPDATE devices SET role = 'switch' WHERE id IN (2, 5)",
		`INSERT INTO interfaces (device_id, name, type, mac, speed, running, disabled, uplink, comment, rx_bps, tx_bps) VALUES
			(1, 'ether1', 'ether', 'AA:00:00:00:00:01', '1Gbps', 1, 0, 1, 'WAN: Acme', 100, 50),
			(1, 'ether2', 'ether', '', '1Gbps', 0, 0, 1, 'WAN: Delta', 0, 0),
			(1, 'ether3', 'ether', '', '1Gbps', 1, 0, 1, 'WAN: Omega', 1, 1),
			(1, 'ether4', 'ether', '', '1Gbps', 1, 0, 1, 'WAN: Sigma', 1, 1),
			(1, 'ether10', 'ether', '', '1Gbps', 0, 1, 1, 'WAN: switched off', 0, 0),
			(1, 'ether5', 'ether', '', '1Gbps', 1, 0, 0, '', 0, 0),
			(2, 'ether1', 'ether', 'AA:00:00:00:00:02', '1Gbps', 1, 0, 1, '', 0, 0), (5, 'ether1', 'ether', '', '1Gbps', 0, 0, 1, '', 0, 0),
			(3, 'ether1', 'ether', 'AA:00:00:00:00:03', '1Gbps', 1, 0, 1, 'WAN: Acme', 9, 9),
			(4, 'ether1', 'ether', 'AA:00:00:00:00:04', '1Gbps', 1, 0, 1, 'WAN: Beta', 9, 9),
			(4, 'ether2', 'ether', '', '1Gbps', 1, 0, 0, '', 9, 9)`,
		// sw's uplink ends at gw; far is seen from site A; a stranger on ether1 of gw is the provider's own box
		`INSERT INTO device_neighbors (device_id, interface, address, mac, identity, platform) VALUES
			(2, 'ether1', '10.0.0.1', 'AA:00:00:00:00:01', 'gw', 'MikroTik'), (1, 'ether5', '10.0.0.2', 'AA:00:00:00:00:02', 'sw', 'MikroTik'),
			(4, 'ether2', '10.0.0.1', '', 'gw', 'MikroTik'), (1, 'ether1', '', 'BB:00:00:00:00:01', 'isp-box', '')`,
		fmt.Sprintf(`INSERT INTO uplink_probes (device_id, iface, state, at) VALUES (1, 'ether3', 'silent', %d), (1, 'ether4', 'silent', %d)`, fresh, fresh-30*24*3600_000))
	show := func(site int64) string {
		top, err := s.Topology(ctx, nil, &site, false, false)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, p := range top.Providers {
			x := fmt.Sprintf("%s %s %q %s %s", p.Key, p.Device, p.Name, p.State, p.Speed)
			if p.RxBps != nil {
				x += fmt.Sprintf(" %g/%g", *p.RxBps, *p.TxBps)
			}
			out = append(out, x)
		}
		return strings.Join(out, "\n")
	}
	want := strings.Join([]string{
		`i:1:ether1 d:1 "Acme" up 1Gbps 100/50`,
		`i:1:ether2 d:1 "Delta" down `,
		`i:1:ether3 d:1 "Omega" silent 1Gbps 1/1`,
		`i:1:ether4 d:1 "Sigma" up 1Gbps 1/1`, // that answer is a month old
		`i:3:ether1 d:3 "Acme" unknown 1Gbps`,
	}, "\n")
	if got := show(1); got != want {
		t.Errorf("site A:\n%s\nwant\n%s", got, want)
	}
	if got := show(2); got != `i:4:ether1 d:4 "Beta" up 1Gbps 9/9` { // gw is outside of it
		t.Errorf("site B: %s", got)
	}

	a := int64(1)
	top, _ := s.Topology(ctx, nil, &a, false, false)
	for _, n := range top.Nodes {
		if got, want := fmt.Sprint(n.CPU != nil), map[string]string{"gw": "true", "far": "true"}[n.Name]; n.Managed && (got == "true") != (want == "true") {
			t.Errorf("%s: processor load told: %s", n.Name, got)
		}
		if n.Name == "gw" && *n.CPU != 13 {
			t.Errorf("gw: %d %%", *n.CPU)
		}
	}

	// each direction keeps places of its own; those of a provider that is gone are not told
	if err := s.SaveTopologyLayout(ctx, TopologyView(&a, false, true), map[string]TopoPos{"i:1:ether1": {X: 1, Y: 2}, "i:1:ether9": {X: 3, Y: 4}, "d:1": {X: 5, Y: 6}}); err != nil {
		t.Fatal(err)
	}
	down, _ := s.Topology(ctx, nil, &a, false, true)
	if len(down.Layout) != 2 || down.Layout["i:1:ether1"] != (TopoPos{X: 1, Y: 2}) {
		t.Errorf("down: %+v", down.Layout)
	}
	if right, _ := s.Topology(ctx, nil, &a, false, false); len(right.Layout) != 0 {
		t.Errorf("right: %+v", right.Layout)
	}
}

// RouterOS says 100Mbps, not 100M: on real routers the hint never came.
func TestSlowPortHint(t *testing.T) {
	s := mapStore(t, "INSERT INTO sites (id, name) VALUES (1, 'A')",
		`INSERT INTO devices (id, name, host, site_id, method, status, board) VALUES
			(1, 'core', '10.0.0.1', 1, 'ssh', 'online', 'CRS326-24G-2S+'), (2, 'sw', '10.0.0.2', 1, 'ssh', 'online', 'RB4011iGS+'),
			(3, 'lite', '10.0.0.3', 1, 'ssh', 'online', 'hAP lite'), (4, 'gig', '10.0.0.4', 1, 'ssh', 'online', 'hAP ac^2')`,
		`INSERT INTO interfaces (device_id, name, type, mac, speed, running) VALUES
			(1, 'ether1', 'ether', 'AA:00:00:00:00:01', '100Mbps', 1), (1, 'ether2', 'ether', '', '100Mbps', 1), (1, 'ether3', 'ether', '', '100Mbps', 1), (1, 'ether4', 'ether', '', '1Gbps', 1), (1, 'ether5', 'ether', '', '100Mbps', 1),
			(2, 'ether1', 'ether', 'AA:00:00:00:00:02', '100Mbps', 1), (3, 'ether1', 'ether', 'AA:00:00:00:00:03', '100Mbps', 1), (4, 'ether1', 'ether', 'AA:00:00:00:00:04', '100Mbps', 1)`,
		`INSERT INTO device_neighbors (device_id, interface, address, mac, identity, platform) VALUES
			(1, 'ether5', '10.0.0.9', 'BB:00:00:00:00:05', 'desk-phone', ''), (1, 'ether1', '10.0.0.2', 'AA:00:00:00:00:02', 'sw', 'MikroTik'), (1, 'ether2', '10.0.0.3', 'AA:00:00:00:00:03', 'lite', 'MikroTik'), (1, 'ether3', '10.0.0.4', 'AA:00:00:00:00:04', 'gig', 'MikroTik')`)
	if _, err := s.DB.Exec("UPDATE device_neighbors SET caps = 'bridge,telephone' WHERE identity = 'desk-phone'"); err != nil {
		t.Fatal(err)
	}
	for port, want := range map[string]bool{"ether1": true, "ether2": false, "ether3": true, "ether4": false, "ether5": false} {
		got := false
		for _, h := range portOf(t, s, 1, port).Hints {
			got = got || h.Kind == "slow"
		}
		if got != want {
			t.Errorf("%s: slow %v, want %v (%+v)", port, got, want, portOf(t, s, 1, port))
		}
	}
	for board, want := range map[string]bool{"hAP lite": true, "hEX lite": true, "RB951Ui-2HnD": true, "RB750r2": true, "RB750Gr3": false, "hAP ac^2": false, "hAP ax^2": false,
		"RB951G-2HnD": false, "cAP ax": false, "cAP lite": true, "CRS326-24G-2S+": false, "hEX S": false, "RB941-2nD": true, "RB952Ui-5ac2nD": true, "RB5009UPr+S+IN": false} {
		if got := fastBoard.MatchString(board); got != want {
			t.Errorf("%s: only 100M ports %v, want %v", board, got, want)
		}
	}
}
