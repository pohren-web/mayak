package syslog

// Finding I2 of the independent audit of 2026-12-22
// (the review of 2026-12-22): the only thing that makes a
// sender "sure" is its IP address over TCP. A host behind the router's own
// masquerade has that address too, so its lines read as proven. Since queue
// 80 that is not enough: the router's own log is asked before a write.

import (
	"context"
	"fmt"
	"net"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"mayak/internal/fleet"
	"mayak/internal/ids"
	"mayak/internal/poller"
	"mayak/internal/routeros"
)

func TestAuditATCPClientWithTheRoutersAddressBlocksNobody(t *testing.T) {
	st, r := dnsFixture(t)
	addNamed(t, st, "gw", "127.0.0.1") // the router's public address; here both the router and the host behind its NAT come from it
	r.Lookup = func(context.Context, string) ([]string, error) { return nil, nil }
	if _, err := st.AddWhitelist(context.Background(), "192.0.2.0/24", "admins"); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveLearned(context.Background(), "192.0.2.200", time.Now().UnixMilli()); err != nil {
		t.Fatal(err)
	}
	var gw int64
	err := st.DB.QueryRow("SELECT id FROM devices WHERE name='gw'").Scan(&gw)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetIDSBlock(context.Background(), []int64{gw}, true); err != nil {
		t.Fatal(err)
	}
	// nothing else keeps it from a block (queue 85): only its own log does
	if err := st.SetIDSSource(context.Background(), []int64{gw}, true); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveOwnOn(context.Background(), gw, time.Now().UnixMilli(), "192.0.2.200"); err != nil {
		t.Fatal(err)
	}
	var writes, sure, reads atomic.Int32
	watch := &ids.Service{Store: st, Config: func() ids.Config {
		return ids.Config{Mode: "auto", Threshold: 5, Window: 10 * time.Minute, Timeout: time.Hour, MaxPerHour: 20}
	}, Logins: func(context.Context, int64) ([]routeros.LoginRecord, error) { // the router itself saw no login
		reads.Add(1)
		return nil, nil
	}, Blocker: &ids.Blocker{Store: st, Exec: countExec{&writes}}}
	r.Watch = func(ctx context.Context, device int64, at time.Time, e Entry, ok bool) {
		watch.ObserveSyslog(ctx, device, at, e.Message, ids.Proof{CEF: e.CEF, Outcome: e.Outcome, Src: e.Src}, ok)
		if ok {
			sure.Add(1)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); r.Run(ctx) }()
	go watch.Run(ctx)
	defer func() { cancel(); <-done }()
	var c net.Conn
	for i := 0; i < 100; i++ {
		if c, err = net.Dial("tcp", r.Addr); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for i := 0; i < 5; i++ { // what any program can write
		fmt.Fprint(c, "Nov 13 18:53:18 gw CEF:0|MikroTik|x|7.24.4 (stable)|10|system,error,critical|High|dvchost=gw dvc=192.0.2.1 "+
			"msg=login failure for user admin from 198.51.100.77 via ssh app=ssh duser=admin outcome=failure src=198.51.100.77 \r\n")
	}
	unconfirmed := func() bool {
		log, err := st.ListActivity(ctx, nil, 50)
		return err == nil && slices.ContainsFunc(log, func(a fleet.Activity) bool { return a.Action == "ids-unconfirmed" })
	}
	for i := 0; i < 100 && !unconfirmed(); i++ {
		time.Sleep(50 * time.Millisecond)
	}
	if !unconfirmed() || sure.Load() != 5 || reads.Load() == 0 {
		t.Errorf("%d lines from the router's address, its log read %d times", sure.Load(), reads.Load())
	}
	if n := writes.Load(); n != 0 {
		t.Errorf("%d writes to routers for lines typed by a program", n)
	}
}

type countExec struct{ n *atomic.Int32 }

func (e countExec) Exec(context.Context, fleet.Target, poller.Cred, string) (string, error) {
	e.n.Add(1)
	return "", nil
}
