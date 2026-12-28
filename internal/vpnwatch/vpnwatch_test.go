package vpnwatch

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mayak/internal/fleet"
	"mayak/internal/store"
)

func TestRefused(t *testing.T) {
	for _, c := range []struct{ topics, message, kind, name string }{
		{"pptp,ppp,error", "<2>: user mayak-vpn-pptp authentication failed", "pptp", "mayak-vpn-pptp"}, // a CHR 7.24.4
		{"l2tp,ppp,error", "<l2tp-0>: user anna b authentication failed", "l2tp", "anna b"},
		{"pppoe,ppp,error", "<7>: user x authentication failed - radius timeout", "pppoe", "x"},
		{"ppp,error", "user x authentication failed", "ppp", "x"},
		{"pptp,ppp,info", "<2>: user x authentication failed", "", ""},                          // no error
		{"system,error,critical", "login failure for user x from 192.0.2.1 via ssh", "", ""},    // another watch's
		{"pptp,ppp,error", "terminating... - failed to authenticate ourselves to peer", "", ""}, // the router's own client
	} {
		kind, name, ok := Refused(c.topics, c.message)
		if kind != c.kind || name != c.name || ok != (c.kind != "") {
			t.Errorf("%q: %q %q %v", c.message, kind, name, ok)
		}
	}
	if _, name, _ := Refused("ppp,error", "user "+strings.Repeat("ж", 500)+" authentication failed"); len(name) > nameMax+3 {
		t.Errorf("a name of %d bytes", len(name))
	}
}

func service(t *testing.T) (*Service, int64, *[]Attack) {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "mayak.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	r, err := db.Exec("INSERT INTO devices (name, host) VALUES ('r', '192.0.2.1')")
	if err != nil {
		t.Fatal(err)
	}
	id, _ := r.LastInsertId()
	told := &[]Attack{}
	return &Service{Store: &fleet.Store{DB: db}, Threshold: func() int { return 5 }, OnAttack: func(a Attack) { *told = append(*told, a) }}, id, told
}

func line(id int64, at time.Time, topics, message string) fleet.LogRow {
	return fleet.LogRow{TS: at.UnixMilli(), DeviceID: &id, Topics: &topics, Message: message}
}

// Told once an attack, with the address when there was one; again after an
// hour of quiet.
func TestAttackIsToldOnce(t *testing.T) {
	ctx := context.Background()
	s, id, told := service(t)
	base := time.Now().Add(-6 * time.Hour).Truncate(time.Hour)
	try := func(at time.Time, name string, from ...string) {
		rows := []fleet.LogRow{}
		for _, a := range from {
			rows = append(rows, line(id, at, "pptp,info", "TCP connection established from "+a))
		}
		s.Observe(ctx, append(rows, line(id, at.Add(time.Second), "pptp,ppp,error", "<2>: user "+name+" authentication failed")))
	}
	for i := range 20 {
		try(base.Add(time.Duration(i)*time.Minute/2), fmt.Sprintf("u%d", i%3), "203.0.113.7")
	}
	if len(*told) != 1 || (*told)[0] != (Attack{DeviceID: id, Failures: 5, Names: 3, Address: "203.0.113.7"}) {
		t.Fatalf("%+v", *told)
	}
	for i := range 5 { // two at once: whose refusal it is, is not known
		try(base.Add(2*time.Hour+time.Duration(i)*time.Minute), "anna", "203.0.113.7", "198.51.100.9")
	}
	if len(*told) != 2 || (*told)[1] != (Attack{DeviceID: id, Failures: 5, Names: 1}) {
		t.Fatalf("%+v", *told)
	}
	for i := range 40 { // one every five minutes: never five within the window
		try(base.Add(4*time.Hour+time.Duration(i)*5*time.Minute), "slow")
	}
	if len(*told) != 2 {
		t.Fatalf("a slow trickle: %+v", *told)
	}
}

// Many made-up names fill no database: beyond a hundred an hour they are
// counted together, and none is lost.
func TestManyNames(t *testing.T) {
	ctx := context.Background()
	s, id, _ := service(t)
	at := time.Now().Truncate(time.Hour)
	for i := range 300 {
		s.Observe(ctx, []fleet.LogRow{line(id, at.Add(time.Duration(i)*time.Second), "l2tp,ppp,error", fmt.Sprintf("<l2tp-%d>: user n%d authentication failed", i, i))})
	}
	list, err := s.Store.VPNFailures(ctx, at.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, f := range list {
		n += f.N
	}
	if n != 300 || len(list) > 101 {
		t.Errorf("%d counted in %d rows", n, len(list))
	}
	if err := s.Store.PruneVPNFailures(ctx, at.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if list, _ := s.Store.VPNFailures(ctx, time.UnixMilli(0)); len(list) != 0 {
		t.Errorf("left: %d", len(list))
	}
}
