package syslog

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"mayak/internal/fleet"
)

// RouterOS keeps its remote-log TCP connection open between messages and
// does not notice when the receiver closes it: the next message goes into a
// closed connection and, behind a firewall that drops instead of resetting,
// the router retransmits for a quarter of an hour, its messages lost. A
// switch that logs once an hour must therefore not be cut for being quiet;
// an address of no device still is (attack review A7: it must not hold a
// place). A dead router is found by TCP keep-alive instead.
func TestQuietDeviceConnectionStaysOpen(t *testing.T) {
	old := strangerIdle
	strangerIdle = 300 * time.Millisecond
	r := &Receiver{queue: make(chan item, 16), kick: make(chan struct{}, 1)}
	// put back only when no connection reads it any more (the last deferred
	// call: both ends below are closed by then)
	defer func() {
		for end := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
			r.openMu.Lock()
			n := len(r.open)
			r.openMu.Unlock()
			if n == 0 {
				break
			}
			if time.Now().After(end) {
				t.Errorf("%d connections still read after both ends were closed", n)
				return
			}
		}
		strangerIdle = old
	}()

	r.byIP = map[string][]fleet.Sender{"127.0.0.1": {{ID: 1, Name: "sw", Host: "127.0.0.1"}}}
	r.fresh.Store(time.Now().UnixNano())
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go r.serveTCP(ctx, ln)

	// a device: quiet for twice the strangers' time, still connected, and
	// the message after the quiet still arrives
	dev, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer dev.Close()
	dev.SetReadDeadline(time.Now().Add(2 * strangerIdle))
	if _, err := dev.Read(make([]byte, 1)); !isTimeout(err) {
		t.Fatalf("a quiet device connection was closed by the receiver: %v", err)
	}
	if _, err := dev.Write([]byte("<30>system,info after an hour of quiet\n")); err != nil {
		t.Fatal(err)
	}
	select {
	case it := <-r.queue:
		if it.src != "127.0.0.1" || !it.tcp {
			t.Fatalf("queued %+v", it)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the message after the quiet never arrived")
	}

	// an address of no device: closed once quiet for strangerIdle
	r.mu.Lock()
	r.byIP = map[string][]fleet.Sender{}
	r.mu.Unlock()
	r.fresh.Store(time.Now().UnixNano())
	str, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer str.Close()
	str.SetReadDeadline(time.Now().Add(5 * strangerIdle))
	if _, err := str.Read(make([]byte, 1)); !errors.Is(err, io.EOF) && !isReset(err) {
		t.Fatalf("a quiet connection of no device was kept: %v", err)
	}
}

// When Mayak stops, its routers' connections are reset, not closed: RouterOS
// ignores a FIN (the connection stayed in FIN_WAIT_2 on the server) and
// writes on into it - after the restart, behind a firewall that drops
// packets of a connection it no longer knows, it stalled for a quarter of an
// hour. A reset ends the connection on the router at once, so its next
// message opens a new one. serveTCP returns only after the resets are out.
func TestStopResetsConnections(t *testing.T) {
	r := &Receiver{queue: make(chan item, 16), kick: make(chan struct{}, 1)}
	r.byIP = map[string][]fleet.Sender{"127.0.0.1": {{ID: 1, Name: "sw", Host: "127.0.0.1"}}}
	r.fresh.Store(time.Now().UnixNano())
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.serveTCP(ctx, ln); close(done) }()

	dev, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer dev.Close()
	if _, err := dev.Write([]byte("<30>system,info before the stop\n")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-r.queue:
	case <-time.After(2 * time.Second):
		t.Fatal("the connection was never served")
	}

	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("serveTCP did not return after the stop")
	}
	dev.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, err = dev.Read(make([]byte, 1))
	if err == nil || errors.Is(err, io.EOF) || isTimeout(err) {
		t.Fatalf("the router's connection was not reset at the stop (read: %v) - a FIN it would ignore", err)
	}
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func isReset(err error) bool {
	var oe *net.OpError
	return errors.As(err, &oe) && !oe.Timeout()
}
