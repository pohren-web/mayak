package syslog

import (
	"context"
	"net"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"mayak/internal/fleet"
	"mayak/internal/secret"
	"mayak/internal/store"
)

// Audit D6: an error of the program in the log rules, or in the watch over
// one message, takes nothing else with it: the messages are stored, the
// watch sees the others, the receiver goes on.
func TestErrorsWhileHandlingABatch(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "mayak.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	box, _ := secret.New(make([]byte, 32))
	st := &fleet.Store{DB: db, Box: box, DefaultSSHPort: 22, DefaultAPIPort: 443}
	name, host, user, pw := "gw", "127.0.0.1", "u", "x"
	if _, err := st.CreateDevice(context.Background(), fleet.DeviceInput{Name: &name, Host: &host, Username: &user, Password: &pw}); err != nil {
		t.Fatal(err)
	}
	var rules, seen atomic.Int32
	r := &Receiver{Store: st, Addr: "127.0.0.1:0",
		Rules: func(context.Context, []fleet.LogRow) { rules.Add(1); var m map[string]int; m["x"] = 1 },
		Watch: func(_ context.Context, _ int64, _ time.Time, e Entry, _ bool) {
			if strings.Contains(e.Message, "bad") {
				panic("an unexpected message")
			}
			seen.Add(1)
		}}
	// a port of its own: Run listens where Addr says
	free, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r.Addr = free.LocalAddr().String()
	free.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); r.Run(ctx) }()
	c, err := net.Dial("udp", r.Addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	stored := func() (n int) {
		db.QueryRow("SELECT COUNT(*) FROM logs").Scan(&n)
		return n
	}
	deadline := time.Now().Add(15 * time.Second)
	for sent := 0; seen.Load() < 6 || rules.Load() < 2; sent++ { // UDP: sent again until enough came
		if time.Now().After(deadline) {
			t.Fatalf("watched %d, rules called %d times, stored %d", seen.Load(), rules.Load(), stored())
		}
		for _, m := range []string{"<30>good one", "<30>bad one", "<30>good two"} {
			c.Write([]byte(m))
		}
		time.Sleep(200 * time.Millisecond)
	}
	if n := stored(); n < 9 {
		t.Errorf("%d messages stored", n)
	}
	cancel()
	<-done
}
