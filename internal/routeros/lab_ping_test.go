//go:build lab

package routeros

import (
	"context"
	"net/netip"
	"testing"
	"time"
)

// What the uplink probe (SPEC M16.3) rests on, on the throw-away CHR only:
// the table a ping prints is read whole, a reply that comes later than the
// interval counts as lost, and a read that comes meanwhile waits for that one
// ping only (the driver sends a router one command at a time). 10.0.2.2 is
// the gateway of QEMU's user network, 10.0.2.99 is nobody.
func TestLabPing(t *testing.T) {
	ask := labAdmin(t)
	env := loadLabEnv(t)
	c := New(Config{Addr: env.addr, User: env.user, Password: env.password})
	defer c.Close()
	gw, nobody := netip.MustParseAddr("10.0.2.2"), netip.MustParseAddr("10.0.2.99")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	ping := func(cmd string, count int) PingResult {
		t.Helper()
		out, err := c.Run(ctx, cmd)
		if err != nil {
			t.Fatalf("%s: %v", cmd, err)
		}
		r, err := ParsePing(out, count)
		if err != nil {
			t.Fatalf("%s: %v\n%q", cmd, err, out)
		}
		return r
	}

	r := ping(PingCommand(gw, "ether1", 10, 500*time.Millisecond), 10)
	if j, pairs := r.Jitter(); r.Sent != 10 || r.Received != 10 || pairs != 9 || j <= 0 || r.Min <= 0 || r.Min > r.Avg || r.Avg > r.Max || r.Max > 500*time.Millisecond {
		t.Errorf("answered: %+v, jitter %v of %d pairs", r, j, pairs)
	}
	if r = ping(PingCommand(nobody, "ether1", 3, time.Second), 3); r.Sent != 3 || r.Received != 0 || len(r.RTT) != 3 {
		t.Errorf("nobody there: %+v", r)
	}

	// a queue lets one packet of 1400 bytes out in 112 ms, the next is sent
	// after 100: each waits longer than the one before
	ask(`/ip firewall mangle add chain=postrouting protocol=icmp action=mark-packet new-packet-mark=lab-icmp passthrough=no comment=mayak-lab;` +
		`/queue tree add name=mayak-lab parent=ether1 packet-mark=lab-icmp max-limit=100k queue=default-small`)
	r = ping(`:put [/ping address=10.0.2.2 interface="ether1" count=40 interval=100ms size=1400]`, 40)
	ask(`/queue tree remove [find where name="mayak-lab"]; /ip firewall mangle remove [find where comment="mayak-lab"]`)
	t.Logf("held back: %+v", r)
	if r.Lost() == 0 || r.Received == 0 || r.Max > 100*time.Millisecond || len(r.RTT) != 40 {
		t.Errorf("a reply later than the interval is not lost: %+v", r)
	}

	pinged := make(chan error, 1)
	go func() {
		_, err := c.Run(ctx, PingCommand(gw, "ether1", 10, 500*time.Millisecond))
		pinged <- err
	}()
	time.Sleep(500 * time.Millisecond)
	at := time.Now()
	out, err := c.Run(ctx, ":put [/system identity get name]")
	if took := time.Since(at); err != nil || out == "" || took > 6*time.Second {
		t.Errorf("a read that came during a ping: %q %v after %v", out, err, took)
	}
	select {
	case err := <-pinged:
		if err != nil {
			t.Errorf("the ping, with a read waiting: %v", err)
		}
	case <-time.After(time.Second):
		t.Error("the read went before the ping was over")
	}
}
