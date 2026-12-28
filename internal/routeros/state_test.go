package routeros

import (
	"strings"
	"testing"
	"time"
)

// The answers below are a CHR 7.24.4's (queue 63-66, lab_health_test.go).

func TestClockTime(t *testing.T) {
	want := time.Date(2026, 12, 22, 18, 3, 56, 0, time.UTC)
	for name, r := range map[string]Record{
		"ssh":         {"date": "2026-12-22", "time": "20:03:56", "gmt-offset": "7200"},
		"rest":        {"date": "2026-12-22", "time": "20:03:56", "gmt-offset": "+02:00"},
		"before 7.10": {"date": "dec/22/2026", "time": "20:03:56", "gmt-offset": "+02:00"},
		"west":        {"date": "2026-12-22", "time": "14:33:56", "gmt-offset": "-03:30"},
		"utc":         {"date": "2026-12-22", "time": "18:03:56", "gmt-offset": "0"},
	} {
		if got, ok := ClockTime(r); !ok || !got.Equal(want) {
			t.Errorf("%s: %v %v", name, got, ok)
		}
	}
	for _, r := range []Record{{}, {"date": "2026-12-22", "time": "20:03:56"}, {"date": "soon", "time": "20:03:56", "gmt-offset": "0"}} {
		if _, ok := ClockTime(r); ok {
			t.Errorf("%v read as a time", r)
		}
	}
}

func TestResourceStorage(t *testing.T) {
	r, err := ResourceFromJSON(`{"architecture-name":"x86_64","board-name":"CHR","cpu-count":1,"cpu-load":9,"free-hdd-space":72478720,"free-memory":49889280,"total-hdd-space":93564928,"total-memory":268435456,"uptime":"00:00:40","version":"7.24.4 (stable)"}`)
	if err != nil || r.FreeStorage != 72478720 || r.TotalStorage != 93564928 || r.BadBlocks != nil {
		t.Errorf("chr: %+v %v", r, err)
	}
	base := Record{"uptime": "1d", "version": "7.24.4 (stable)", "cpu-load": "1", "free-memory": "10", "total-memory": "20", "free-hdd-space": "200.0KiB", "total-hdd-space": "16.0MiB"}
	for in, want := range map[string]float64{"0%": 0, "0.1%": 0.1, "2": 2} {
		base["bad-blocks"] = in
		if r, err := ResourceFromRecord(base); err != nil || r.BadBlocks == nil || *r.BadBlocks != want || r.FreeStorage != 200*1024 {
			t.Errorf("bad blocks %s: %+v %v", in, r, err)
		}
	}
}

func TestAccounts(t *testing.T) {
	users, err := RecordsFromJSON(`[{".id":"*1","address":[],"comment":"system default user","disabled":false,"expired":true,"group":"full","inactivity-policy":"none","name":"admin"},{".id":"*2","address":[],"disabled":false,"expired":false,"group":"mayak-ro","name":"mayak-ro"},{".id":"*5","address":["10.0.0.0/8","192.0.2.7/32"],"comment":"a; b","disabled":false,"expired":false,"group":"read","name":"lab-limited"},{".id":"*6","address":["10.0.0.0/8","0.0.0.0/0"],"disabled":true,"expired":false,"group":"gone","name":"lab-off"}]`)
	if err != nil {
		t.Fatal(err)
	}
	groups, err := RecordsFromJSON(`[{"name":"read","policy":["local","ssh","read","!ftp","!write","!policy"]},{"name":"full","policy":["local","write","policy"]},{"name":"mayak-ro","policy":["ssh","read","!write","!policy"]}]`)
	if err != nil {
		t.Fatal(err)
	}
	got := Accounts(users, groups)
	if len(got) != 4 || got[0].Name != "admin" || got[0].Rights != "full" || !got[0].Expired || len(got[0].Addresses) != 0 {
		t.Fatalf("%+v", got)
	}
	if x := got[1]; x.Name != "lab-limited" || x.Rights != "read" || strings.Join(x.Addresses, " ") != "10.0.0.0/8 192.0.2.7/32" || x.Comment != "a; b" {
		t.Errorf("%+v", x)
	}
	if x := got[2]; !x.Disabled || x.Rights != "" || len(x.Addresses) != 0 {
		t.Errorf("everybody among the addresses, an unknown group: %+v", x)
	}
	if rest := Accounts([]Record{{"name": "u", "group": "g", "address": "10.0.0.0/8,192.0.2.7/32", "disabled": "false"}}, []Record{{"name": "g", "policy": "ssh,write,!policy"}}); rest[0].Rights != "write" || len(rest[0].Addresses) != 2 {
		t.Errorf("rest: %+v", rest)
	}
}

func TestDHCPPools(t *testing.T) {
	pools := []Record{{"name": "lan", "total": "10", "used": "9", "next-pool": "spare"}, {"name": "spare", "total": "10", "used": "1", "next-pool": "lan"},
		{"name": "guest", "total": "8", "used": "8"}, {"name": "vpn", "total": "5", "used": "5"}, {"name": "old"}}
	servers := []Record{{"name": "s1", "address-pool": "lan"}, {"name": "s2", "address-pool": "guest", "disabled": "false"}, {"name": "s3", "address-pool": "lan"},
		{"name": "off", "address-pool": "vpn", "disabled": "true"}, {"name": "st", "address-pool": "static-only"}, {"name": "o", "address-pool": "old"}, {"name": "x", "address-pool": "gone"}}
	got := DHCPPools(pools, servers)
	if len(got) != 2 || got[0].Name != "guest" || got[0].Used != 8 || got[1].Name != "lan" || got[1].Total != 20 || got[1].Used != 10 || len(got[1].Servers) != 2 {
		t.Errorf("%+v", got)
	}
}

func TestTunnels(t *testing.T) {
	recs, err := RecordsFromJSONLines("{\"last-handshake\":\"\",\"interface\":\"wg1\",\"name\":\"dead\",\"comment\":\"\",\"public-key\":\"AAA=\"}\r\n" +
		"{\"last-handshake\":\"00:00:13\",\"interface\":\"wg1\",\"name\":\"peer1\",\"comment\":\"to ; lab2\",\"public-key\":\"BBB=\"}\r\n{\"last-handshake\":\"1d02:03:04\",\"interface\":\"wg1\",\"name\":\"stale\",\"comment\":\"\",\"public-key\":\"CCC=\"}\r\n")
	if err != nil {
		t.Fatal(err)
	}
	wg := WireGuardTunnels(recs)
	if len(wg) != 3 || wg[0].Up || wg[0].Handshake != nil || wg[0].Name != "dead" || !wg[1].Up || wg[1].Name != "to ; lab2" || wg[2].Up || *wg[2].Handshake != 26*time.Hour+3*time.Minute+4*time.Second {
		t.Fatalf("%+v", wg)
	}
	rest := WireGuardTunnels([]Record{{"interface": "wg1", "last-handshake": "12s", "name": "renamed", "public-key": "BBB=", "disabled": "false", "dynamic": "false"}, {"interface": "wg1", "public-key": "D=", "disabled": "true"}})
	if len(rest) != 1 || !rest[0].Up || rest[0].ID != wg[1].ID {
		t.Errorf("over REST the same peer is another one: %+v", rest)
	}
	ip := IPsecTunnels([]Record{{"template": "true", "src-address": "::/0", "dst-address": "::/0"},
		{"peer": "lab-ipsec", "src-address": "10.98.1.0/24", "dst-address": "10.98.2.0/24", "comment": "lab policy", "ph2-state": "no-phase2"},
		{"peer": "p2", "src-address": "10.98.1.0/24", "dst-address": "10.98.3.0/24", "ph2-state": "established"}, {"peer": "road", "dynamic": "true", "src-address": "a", "dst-address": "b"}})
	if len(ip) != 2 || ip[0].Up || ip[0].Name != "lab policy" || !ip[1].Up || ip[1].Name != "p2" || ip[0].ID == ip[1].ID {
		t.Errorf("%+v", ip)
	}
	for _, cmd := range []string{WireGuardCommand, IPsecCommand, WireGuardPath, IPsecPath} {
		for _, secret := range []string{"private", "preshared", "secret"} {
			if strings.Contains(cmd, secret) {
				t.Errorf("%s asks for a secret", cmd)
			}
		}
	}
}
