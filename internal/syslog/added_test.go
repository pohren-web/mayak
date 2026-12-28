package syslog

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"mayak/internal/fleet"
)

// slowSenders: reading the devices waits until it is let go, or fails.
type slowSenders struct {
	*fleet.Store
	hold    chan struct{}
	reading chan struct{}
	slow    atomic.Bool
	fail    atomic.Bool
}

func (s *slowSenders) Senders(ctx context.Context) ([]fleet.Sender, error) {
	if s.fail.Swap(false) {
		return nil, errors.New("the database is busy")
	}
	if s.slow.Swap(false) {
		s.reading <- struct{}{}
		<-s.hold
	}
	return s.Store.Senders(ctx)
}

// Queue 194: the first messages of a device added a moment ago are stored,
// also those that come while the devices are being read, and when that
// reading fails once. Before, they were refused as a stranger's.
func TestFirstMessagesOfAnAddedDevice(t *testing.T) {
	for _, how := range []string{"a slow reading", "a failed reading"} {
		t.Run(how, func(t *testing.T) {
			st, r := dnsFixture(t)
			s := &slowSenders{Store: st, hold: make(chan struct{}), reading: make(chan struct{}, 1)}
			r.Store = s
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			go func() { defer close(done); r.Run(ctx) }()
			defer func() { cancel(); <-done }()
			for i := 0; r.Status().UDP != "listening"; i++ {
				if i > 200 {
					t.Fatal("not listening")
				}
				time.Sleep(20 * time.Millisecond)
			}
			c, err := net.Dial("udp", r.Addr)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			addNamed(t, st, "gw", "127.0.0.1")
			if how == "a slow reading" {
				s.slow.Store(true)
				r.DevicesChanged()
				<-s.reading // now: the change is taken, the devices are not known yet
			} else {
				s.fail.Store(true)
				r.DevicesChanged()
				for s.fail.Load() {
					time.Sleep(5 * time.Millisecond)
				}
				time.Sleep(50 * time.Millisecond)
			}
			for i := range 5 {
				fmt.Fprintf(c, "<14>first %d", i)
			}
			time.Sleep(200 * time.Millisecond)
			close(s.hold)
			for start := time.Now(); rowsStored(st) < 5 && time.Since(start) < 10*time.Second; {
				time.Sleep(20 * time.Millisecond)
			}
			if n := rowsStored(st); n != 5 {
				t.Errorf("%d of 5 messages stored", n)
			}
		})
	}
}
