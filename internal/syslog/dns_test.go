package syslog

import (
	"context"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"testing"
	"time"

	"mayak/internal/fleet"
	"mayak/internal/secret"
	"mayak/internal/store"
)

func dnsFixture(t *testing.T) (*fleet.Store, *Receiver) {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "mayak.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	box, _ := secret.New(make([]byte, 32))
	st := &fleet.Store{DB: db, Box: box, DefaultSSHPort: 22, DefaultAPIPort: 443}
	return st, &Receiver{Store: st, Addr: freeAddr(t), Strict: func() bool { return true }}
}

// freeAddr: a port nobody has over UDP nor over TCP; the receiver listens on
// both, and one free for UDP alone was taken over TCP once (2026-12-25).
func freeAddr(t *testing.T) string {
	t.Helper()
	for range 50 {
		udp, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := udp.LocalAddr().String()
		tcp, err := net.Listen("tcp", addr)
		udp.Close()
		if err == nil {
			tcp.Close()
			return addr
		}
	}
	t.Fatal("no port free over UDP and TCP")
	return ""
}

func addNamed(t *testing.T, st *fleet.Store, name, host string) {
	t.Helper()
	user, pw := "u", "x"
	if _, err := st.CreateDevice(context.Background(), fleet.DeviceInput{Name: &name, Host: &host, Username: &user, Password: &pw}); err != nil {
		t.Fatal(err)
	}
}

func rowsStored(st *fleet.Store) (n int) {
	st.DB.QueryRow("SELECT COUNT(*) FROM logs").Scan(&n)
	return n
}

// Audit D51: a DNS server that does not answer holds up no messages, and an
// address known before stays when the DNS fails.
func TestSlowDNSHoldsNothingUp(t *testing.T) {
	st, r := dnsFixture(t)
	addNamed(t, st, "gw", "127.0.0.1")
	stuck := make(chan struct{})
	defer close(stuck)
	r.Lookup = func(ctx context.Context, host string) ([]string, error) {
		<-stuck // not even its own deadline ends it
		return nil, errors.New("late")
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); r.Run(ctx) }()
	c, err := net.Dial("udp", r.Addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for i := 0; rowsStored(st) == 0; i++ {
		if i > 200 {
			t.Fatal("nothing stored at all")
		}
		fmt.Fprint(c, "<14>first")
		time.Sleep(50 * time.Millisecond)
	}
	for i := 0; i < 5; i++ {
		addNamed(t, st, fmt.Sprintf("named-%d", i), fmt.Sprintf("r%d.example.test", i))
	}
	r.DevicesChanged()
	time.Sleep(200 * time.Millisecond)
	before, start := rowsStored(st), time.Now()
	fmt.Fprint(c, "<14>while the DNS is stuck")
	for rowsStored(st) == before && time.Since(start) < 10*time.Second {
		time.Sleep(20 * time.Millisecond)
	}
	if took := time.Since(start); took > 2500*time.Millisecond {
		t.Errorf("a message waited %v for the DNS", took)
	}
	cancel()
	<-done
}

func TestAddressStaysWhenTheDNSFails(t *testing.T) {
	st, r := dnsFixture(t)
	addNamed(t, st, "gw", "gw.example.test")
	r.queue, r.kick = make(chan item, 10), make(chan struct{}, 1)
	r.dns, r.dnsBusy, r.dnsSlots = map[string]dnsEntry{}, map[string]bool{}, make(chan struct{}, 1)
	r.Lookup = func(context.Context, string) ([]string, error) { return []string{"127.0.0.1"}, nil }
	ctx := context.Background()
	r.resolveFirst(ctx)
	r.refresh(ctx)
	if !r.known("127.0.0.1") {
		t.Fatal("the address of a named device is not known after the first look")
	}
	r.Lookup = func(context.Context, string) ([]string, error) { return nil, errors.New("no DNS") }
	r.dns["gw.example.test"] = dnsEntry{addrs: []string{"127.0.0.1"}} // old
	r.lookup(ctx, "gw.example.test")
	r.refresh(ctx)
	if !r.known("127.0.0.1") {
		t.Error("the address is lost with the DNS")
	}
}

// Audit D51: what was received before the stop is stored.
func TestQueueIsStoredAtTheStop(t *testing.T) {
	st, r := dnsFixture(t)
	addNamed(t, st, "gw", "127.0.0.1")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); r.Run(ctx) }()
	for i := 0; r.Status().UDP != "listening" || !r.known("127.0.0.1"); i++ {
		if i > 200 {
			t.Fatal("not listening")
		}
		time.Sleep(20 * time.Millisecond)
	}
	const n = 5000
	for i := 0; i < n; i++ {
		r.enqueue("127.0.0.1", "<14>one of many", false)
	}
	cancel()
	<-done
	if got := rowsStored(st); got != n {
		t.Errorf("%d of %d stored", got, n)
	}
}
