package mapread

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"mayak/internal/fleet"
	"mayak/internal/poller"
	"mayak/internal/routeros"
	"mayak/internal/secret"
	"mayak/internal/store"
)

// fake: a core (1) and a switch (2) with a computer in ether5.
type fake struct {
	mu       sync.Mutex
	bad, cut bool // the switch: no answer; a table too long to read
}

func host(port, mac string) routeros.Record {
	return routeros.Record{"mac-address": mac, "on-interface": port, "bridge": "br"}
}

const pc = "00:1B:21:00:00:01"

func (f *fake) ReadConfig(_ context.Context, t fleet.Target, _ string) ([]poller.ConfigTable, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if t.ID == 1 {
		return []poller.ConfigTable{{Name: "Hosts", Rows: []routeros.Record{host("ether3", "48:00:00:00:00:02"), host("ether3", pc)}}}, nil
	}
	if f.bad {
		return nil, errors.New("no answer")
	}
	if f.cut {
		return []poller.ConfigTable{{Name: "Hosts", Truncated: true, Note: "6000 entries: too many to show here"}}, nil
	}
	return []poller.ConfigTable{{Name: "Hosts", Rows: []routeros.Record{host("ether1", "48:00:00:00:00:01"), host("ether5", pc)}}}, nil
}

func open(t *testing.T) *fleet.Store {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "m.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	box, err := secret.New(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{"INSERT INTO sites (id,name) VALUES (1,'A')",
		"INSERT INTO devices (id,name,host,site_id,method,status,enabled) VALUES (1,'core','10.0.0.1',1,'ssh','online',1),(2,'sw','10.0.0.2',1,'ssh','online',1)",
		"INSERT INTO interfaces (device_id,name,type,mac,running) VALUES (1,'ether3','ether','48:00:00:00:00:01',1),(2,'ether1','ether','48:00:00:00:00:02',1)"} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	return &fleet.Store{DB: db, Box: box, DefaultSSHPort: 22, DefaultAPIPort: 443}
}

func service(s *fleet.Store, f *fake, every time.Duration) *Service {
	return &Service{Store: s, Reader: f, Every: func() time.Duration { return every }, Keep: func() time.Duration { return 24 * time.Hour }, First: time.Hour, Tick: 10 * time.Millisecond}
}

// A round in which the switch does not answer, also right after a restart,
// and one whose table is too long move nothing.
func TestAFailedReadMovesNothing(t *testing.T) {
	ctx, s, f := context.Background(), open(t), &fake{}
	first := int64(0)
	check := func(what string) {
		t.Helper()
		var dev, since int64
		var port string
		if err := s.DB.QueryRow("SELECT device_id, iface, first_seen FROM map_hosts WHERE mac=? AND online=1", pc).Scan(&dev, &port, &since); err != nil {
			t.Fatal(what, err)
		}
		if first == 0 {
			first = since
		}
		if dev != 2 || port != "ether5" || since != first {
			t.Errorf("%s: at %d %s since %d", what, dev, port, since-first)
		}
	}
	a := service(s, f, 10*time.Minute)
	a.Round(ctx, 10*time.Minute, nil)
	check("read")
	f.bad = true
	a.Round(ctx, 10*time.Minute, nil)
	check("no answer")
	b := service(s, f, 10*time.Minute)
	b.Round(ctx, 10*time.Minute, nil)
	check("no answer after a restart")
	f.bad, f.cut = false, true
	b.Round(ctx, 10*time.Minute, nil)
	check("a table too long")
	var problem string
	if err := s.DB.QueryRow("SELECT error FROM map_reads WHERE device_id=2").Scan(&problem); err != nil || problem == "" {
		t.Errorf("a table too long is told: %q %v", problem, err)
	}
	f.cut = false
	b.Round(ctx, 10*time.Minute, nil)
	check("read again")
}

// Reading switched off: what is known of people's devices still goes in time.
func TestForgottenWithReadingOff(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	s := open(t)
	service(s, &fake{}, 10*time.Minute).Round(ctx, 10*time.Minute, nil)
	if _, err := s.DB.Exec("UPDATE map_hosts SET last_seen = last_seen - 2*86400000"); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { defer close(done); service(s, &fake{}, 0).Run(ctx) }()
	n := 1
	for end := time.Now().Add(20 * time.Second); n > 0 && time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if err := s.DB.QueryRow("SELECT COUNT(*) FROM map_hosts").Scan(&n); err != nil {
			t.Fatal(err)
		}
	}
	cancel()
	<-done
	if n != 0 {
		t.Errorf("%d kept", n)
	}
}
