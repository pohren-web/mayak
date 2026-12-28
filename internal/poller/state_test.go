package poller

import (
	"errors"
	"strings"
	"testing"
	"time"

	"mayak/internal/fleet"
	"mayak/internal/routeros"
)

// Queue 63-66 over SSH: what is asked, and what of it is kept (the answers
// are a CHR 7.24.4's); a read that fails keeps the old value, a menu the
// router refuses is no tunnel.
func TestStateSSH(t *testing.T) {
	answers := map[string]string{
		"/system clock print":      `{"date":"2020-01-01","gmt-offset":7200,"time":"20:03:56"}`,
		"/system ntp client print": `{"enabled":false,"mode":"unicast","servers":[],"status":"stopped"}`,
		"/user print":              `[{".id":"*1","address":["10.0.0.0/8"],"disabled":false,"expired":false,"group":"full","last-logged-in":"2026-12-22 18:20:37","name":"ivan"}]`,
		"/user group print":        `[{"name":"full","policy":["write","policy"]}]`,
		"/ip dhcp-server print":    `[{"address-pool":"lan","disabled":false,"name":"dhcp1"}]`,
		"/ip pool print as-value":  `[{".id":"*1","name":"lan","ranges":["10.0.0.10-10.0.0.19"],"total":10,"used":10},{".id":"*2","name":"spare","total":10,"used":0}]`,
		"/ip pool print detail":    `[{".id":"*1","name":"lan","next-pool":"spare"},{".id":"*2","name":"spare"}]`,
		"/ppp secret print as-value proplist=name,service,disabled,last-logged-out": `[{"name":"anna","service":"any","disabled":false,"last-logged-out":"2026-12-22 18:20:37"},{"name":"boris","service":"pptp","disabled":true,"last-logged-out":"1970-01-01 00:00:00"}]`,
		"/ppp active print as-value proplist=name,service":                          `[{"name":"boris","service":"pptp"}]`,
		"wireguard peers find": `{"comment":"","interface":"wg1","last-handshake":"00:00:13","name":"peer1","public-key":"BBB="}`,
	}
	fails := map[string]error{"/ip ipsec policy": errNotAsked}
	run := func(cmd string) (string, error) {
		for k, err := range fails {
			if strings.Contains(cmd, k) {
				return "", err
			}
		}
		for k, v := range answers {
			if strings.Contains(cmd, k) {
				return v, nil
			}
		}
		t.Errorf("asked: %s", cmd)
		return "", errors.New("?")
	}
	var snap fleet.Snapshot
	stateSSH(run, &snap)
	if snap.Clock == nil || *snap.Clock.Offset > -86400*365 || *snap.Clock.NTPEnabled || snap.Clock.NTPStatus != "stopped" {
		t.Errorf("clock: %+v", snap.Clock)
	}
	if len(snap.Accounts) != 1 || snap.Accounts[0].Rights != "full" || snap.Accounts[0].Addresses[0] != "10.0.0.0/8" || snap.Accounts[0].LastLogin != "2026-12-22 18:20:37" {
		t.Errorf("accounts: %+v", snap.Accounts)
	}
	if len(snap.Pools) != 1 || snap.Pools[0].Total != 20 || snap.Pools[0].Percent() != 50 {
		t.Errorf("pools, with the next one: %+v", snap.Pools)
	}
	if v := snap.VPNUsers; len(v) != 2 || v[0].Name != "anna" || time.UnixMilli(*v[0].LastOut).UTC().Format(time.DateTime) != "2026-12-22 16:20:37" || v[0].Via != "" || v[1].LastOut != nil || v[1].Via != "pptp" || !v[1].Disabled {
		t.Errorf("who dials in, the time from the local one of the router: %+v", v)
	}
	wg := []fleet.IfaceSnap{{Name: "wg1", Type: "wg"}}
	if got := tunnelsSSH(wg, run); len(got) != 1 || !got[0].Up || *got[0].HandshakeS != 13 {
		t.Errorf("tunnels, ipsec refused: %+v", got)
	}
	if got := tunnelsSSH(nil, run); got == nil || len(got) != 0 {
		t.Errorf("no WireGuard interface: not asked: %+v", got)
	}
	fails["/ip ipsec policy"] = errors.New("connection lost")
	if got := tunnelsSSH(wg, run); got != nil {
		t.Errorf("a broken connection is not \"no tunnels\": %+v", got)
	}
	fails["/user"], fails["/ip pool"], fails["/system"] = errors.New("x"), errors.New("x"), errors.New("x")
	fails["/ppp active"] = errors.New("x")
	snap = fleet.Snapshot{}
	stateSSH(run, &snap)
	if snap.Clock != nil || snap.Accounts != nil || snap.Pools != nil || snap.VPNUsers != nil {
		t.Errorf("nothing was read: %+v", snap)
	}
	if !refusedRead(routeros.StatusError(400)) || refusedRead(routeros.StatusError(500)) {
		t.Error("REST: only a 4xx is a refusal")
	}
}

// Queue 186: the time a user hung up is put right by how wrong the clock is.
func TestVPNUsersOfARouterWithAWrongClock(t *testing.T) {
	off := int64(-86400 * 365)
	got := readVPNUsers(&fleet.ClockSnap{Offset: &off, GMT: 2 * time.Hour}, func(menu string, _ []string) ([]routeros.Record, error) {
		if menu == "/ppp active" {
			return nil, nil
		}
		return []routeros.Record{{"name": "anna", "last-logged-out": "2025-12-22 18:20:37"}}, nil
	})
	if at := time.UnixMilli(*got[0].LastOut).UTC().Format(time.DateTime); at != "2026-12-22 16:20:37" {
		t.Error(at)
	}
}

func TestTunnelChanges(t *testing.T) {
	list := []fleet.TunnelSnap{{ID: "a", Up: false}, {ID: "b", Up: true}, {ID: "c", Up: false}, {ID: "new", Up: false}}
	got := tunnelChanges(map[string]bool{"a": true, "b": false, "c": true, "gone": true}, []string{"a", "b", "new", "gone"}, list)
	if len(got) != 2 || got[0].ID != "a" || got[1].ID != "b" {
		t.Errorf("%+v", got) // c is not watched, new was not read before
	}
}
