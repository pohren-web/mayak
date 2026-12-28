package api

import (
	"testing"
	"time"

	"mayak/internal/backup"
	"mayak/internal/fleet"
	"mayak/internal/poller"
)

// Queue 200: the WireGuard client of a person, by its name.
func TestWireGuardOf(t *testing.T) {
	at, ago, long := int64(1_000_000_000), int64(60), int64(7200)
	st := &fleet.RouterState{TunnelsAt: &at, Tunnels: []fleet.TunnelSnap{{Kind: "wireguard", Name: "Anna", HandshakeS: &long}, {Kind: "wireguard", Name: "anna ", Up: true, HandshakeS: &ago},
		{Kind: "wireguard", Name: "boris"}, {Kind: "ipsec", Name: "carl", Up: true}}}
	if x := wireGuardOf(st, "anna"); x == nil || !x.Up || *x.SeenAt != at-60_000 {
		t.Errorf("anna: %+v", x)
	}
	if x := wireGuardOf(st, "boris"); x == nil || x.Up || x.SeenAt != nil {
		t.Errorf("boris: %+v", x)
	}
	for _, name := range []string{"carl", "nobody"} {
		if x := wireGuardOf(st, name); x != nil {
			t.Errorf("%s: %+v", name, x)
		}
	}
	if wireGuardOf(&fleet.RouterState{}, "anna") != nil {
		t.Error("the tunnels were not read")
	}
}

// Queue 186: "it can be switched off" only from a fresh reading, with nobody
// left and no RADIUS server that lets in others.
func TestOldVPNCanBeSwitchedOff(t *testing.T) {
	now := time.Now()
	ms := func(d time.Duration) *int64 { v := now.Add(-d).UnixMilli(); return &v }
	const day = 24 * time.Hour
	gone, here := fleet.VPNUser{Name: "a", Service: "any", UsedAt: ms(40 * day)}, fleet.VPNUser{Name: "b", Service: "pptp", UsedAt: ms(2 * day)}
	moved := here
	moved.MovedAt = ms(day)
	for name, c := range map[string]struct {
		list         []fleet.VPNUser
		read         time.Duration
		radius       bool
		counted, off bool
	}{
		"not read":                  {nil, 0, false, false, false},
		"nobody for a month":        {[]fleet.VPNUser{gone}, time.Minute, false, true, true},
		"somebody":                  {[]fleet.VPNUser{here, gone}, time.Minute, false, true, false},
		"somebody, moved":           {[]fleet.VPNUser{moved, gone}, time.Minute, false, true, true},
		"a RADIUS server":           {[]fleet.VPNUser{gone}, time.Minute, true, true, false},
		"a router away for 40 days": {[]fleet.VPNUser{here}, 40 * day, false, false, false},
	} {
		for i := range c.list {
			c.list[i].ReadAt = *ms(c.read)
		}
		row := oldVPNRow{OldVPN: backup.OldVPN{Exposure: poller.Exposure{Service: "vpn-pptp"}, Radius: c.radius}}
		row.count(c.list, now)
		if (row.Left != nil) != c.counted || row.Off != c.off || (row.ReadAt != nil) != (c.list != nil) {
			t.Errorf("%s: %+v", name, row)
		}
	}
}
