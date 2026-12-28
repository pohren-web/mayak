package notify

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"mayak/internal/auth"
	"mayak/internal/fleet"
	"mayak/internal/secret"
	"mayak/internal/store"
)

// An offline router held back by the webhook's hold time is not forgotten
// by a restart of Mayak: told after the restart if still down (after the
// first polls had their chance), and not told if its return comes after
// the restart.
func TestHeldOfflineSurvivesARestart(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(filepath.Join(t.TempDir(), "mayak.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	box, _ := secret.New(make([]byte, 32))
	st := &fleet.Store{DB: db, Box: box, DefaultSSHPort: 22, DefaultAPIPort: 443}
	name, host := "r1", "10.9.0.1"
	id, err := st.CreateDevice(ctx, fleet.DeviceInput{Name: &name, Host: &host})
	if err != nil {
		t.Fatal(err)
	}
	status := func(s string) {
		t.Helper()
		ts, err := st.PollTargets(ctx)
		if err != nil || len(ts) != 1 {
			t.Fatal(ts, err)
		}
		if _, err := st.RecordPoll(ctx, ts[0], fleet.Snapshot{Status: s}); err != nil {
			t.Fatal(err)
		}
	}
	status("online")

	var mu sync.Mutex
	var got []string
	recv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		got = append(got, string(b))
		mu.Unlock()
	}))
	t.Cleanup(recv.Close)
	told := func() []string { mu.Lock(); defer mu.Unlock(); return append([]string(nil), got...) }
	if _, err := st.SaveWebhook(ctx, 0, fleet.WebhookInput{Name: "held", Format: "ntfy", URL: recv.URL + "/topic",
		Events: []string{"device.offline", "device.online"}, HoldOfflineS: 60}, "", "test"); err != nil {
		t.Fatal(err)
	}
	heldRows := func() int {
		var n int
		db.QueryRow("SELECT COUNT(*) FROM webhook_held").Scan(&n)
		return n
	}
	wait := func(what string, ok func() bool) {
		t.Helper()
		for end := time.Now().Add(30 * time.Second); !ok(); time.Sleep(20 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatal("waited in vain for " + what)
			}
		}
	}
	start := func(grace time.Duration) (*Service, context.CancelFunc) {
		c, stop := context.WithCancel(ctx)
		s := &Service{Store: st, Client: http.DefaultClient, RestoreGrace: grace}
		done := make(chan struct{})
		go func() { s.Run(c); close(done) }()
		return s, func() { stop(); <-done }
	}

	// 1. offline, held; Mayak stops before the hold time is over
	s, stop := start(time.Hour)
	status("offline")
	s.Emit(Event{Type: "device.offline", DeviceID: id})
	wait("the held row", func() bool { return heldRows() == 1 })
	stop()
	// the hold time ran out while Mayak was stopped
	db.Exec("UPDATE webhook_held SET due_at = 0")

	// 2. the next start tells it, after the grace for the first polls
	_, stop = start(100 * time.Millisecond)
	wait("the held offline told", func() bool { return len(told()) == 1 })
	if b := told()[0]; !strings.Contains(b, "r1") || !strings.Contains(b, "(for 1m0s)") {
		t.Fatalf("told %q", b)
	}
	if heldRows() != 0 {
		t.Fatal("a told event stays held")
	}
	stop()

	// 3. held again, Mayak restarts, the router is back: neither is told
	s, stop = start(time.Hour)
	s.Emit(Event{Type: "device.offline", DeviceID: id})
	wait("the held row", func() bool { return heldRows() == 1 })
	stop()
	s, stop = start(300 * time.Millisecond)
	status("online")
	s.Emit(Event{Type: "device.online", DeviceID: id})
	wait("the held row released", func() bool { return heldRows() == 0 })
	time.Sleep(600 * time.Millisecond) // past the grace: nothing more
	stop()
	if n := len(told()); n != 1 {
		t.Fatalf("%d told, want 1: %q", n, told())
	}

	// 4. a held row whose router is back by the time it is due (its return
	// seen by a poll, but not as an event): not told
	db.Exec("INSERT INTO webhook_held (webhook_id, device_id, iface, event, due_at) SELECT id, ?, '', '{\"type\":\"device.offline\",\"at\":0,\"deviceId\":"+strconv.FormatInt(id, 10)+",\"summary\":\"x\"}', 0 FROM webhooks", id)
	_, stop = start(50 * time.Millisecond)
	wait("the held row dropped", func() bool { return heldRows() == 0 })
	time.Sleep(200 * time.Millisecond)
	stop()
	if n := len(told()); n != 1 {
		t.Fatalf("%d told, want 1 (the router is online): %q", n, told())
	}
}

// Queue 42: a lower uplink speed waits the hold time like a link down; the
// speed back within it tells neither; one still low when the time is over is
// told, a higher speed at once. Found with it: a held uplink.silent was never
// told (the check after the hold looked for an uplink named "probe:…").
func TestHeldSpeedAndProbe(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(filepath.Join(t.TempDir(), "mayak.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	box, _ := secret.New(make([]byte, 32))
	st := &fleet.Store{DB: db, Box: box, DefaultSSHPort: 22, DefaultAPIPort: 443}
	name, host := "r1", "10.9.0.1"
	id, err := st.CreateDevice(ctx, fleet.DeviceInput{Name: &name, Host: &host})
	if err != nil {
		t.Fatal(err)
	}
	speed := func(v string) {
		t.Helper()
		ts, err := st.PollTargets(ctx)
		if err != nil || len(ts) != 1 {
			t.Fatal(ts, err)
		}
		if _, err := st.RecordPoll(ctx, ts[0], fleet.Snapshot{Status: "online",
			Interfaces: []fleet.IfaceSnap{{Name: "ether1", Uplink: true, Running: true, Speed: v, Comment: "ISP"}}}); err != nil {
			t.Fatal(err)
		}
	}
	speed("1Gbps")

	var mu sync.Mutex
	var got []string
	recv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		got = append(got, string(b))
		mu.Unlock()
	}))
	t.Cleanup(recv.Close)
	told := func() []string { mu.Lock(); defer mu.Unlock(); return append([]string(nil), got...) }
	if _, err := st.SaveWebhook(ctx, 0, fleet.WebhookInput{Name: "held", Format: "ntfy", URL: recv.URL + "/topic",
		Events: []string{"port.speed", "uplink.silent", "uplink.answers"}, HoldOfflineS: 60}, "", "test"); err != nil {
		t.Fatal(err)
	}
	heldRows := func() int {
		var n int
		db.QueryRow("SELECT COUNT(*) FROM webhook_held").Scan(&n)
		return n
	}
	wait := func(what string, ok func() bool) {
		t.Helper()
		for end := time.Now().Add(30 * time.Second); !ok(); time.Sleep(20 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatal("waited in vain for " + what)
			}
		}
	}
	c, stop := context.WithCancel(ctx)
	s := &Service{Store: st, Client: http.DefaultClient, RestoreGrace: time.Hour}
	done := make(chan struct{})
	go func() { s.Run(c); close(done) }()
	t.Cleanup(func() { stop(); <-done })
	ev := func(from, to string, slower bool) Event {
		return Event{Type: "port.speed", DeviceID: id, Data: map[string]any{"interface": "ether1", "comment": "ISP", "from": from, "to": to, "slower": slower}}
	}
	due := func() { // the hold time is over: what is held fires now
		t.Helper()
		db.Exec("UPDATE webhook_held SET due_at = 0")
		s.mu.Lock()
		for _, tm := range s.held {
			tm.Reset(0)
		}
		s.mu.Unlock()
	}

	// 1. down to 100M and back within the hold: neither told
	speed("100Mbps")
	s.Emit(ev("1Gbps", "100Mbps", true))
	wait("the held speed", func() bool { return heldRows() == 1 })
	speed("1Gbps")
	s.Emit(ev("100Mbps", "1Gbps", false))
	wait("the held speed released", func() bool { return heldRows() == 0 })
	time.Sleep(100 * time.Millisecond)
	if n := len(told()); n != 0 {
		t.Fatalf("back within the hold: %q", told())
	}

	// 2. down to 100M and still so when the hold is over: told, with the hold time
	speed("100Mbps")
	s.Emit(ev("1Gbps", "100Mbps", true))
	wait("the held speed", func() bool { return heldRows() == 1 })
	due()
	wait("the lower speed told", func() bool { return len(told()) == 1 })
	if b := told()[0]; !strings.Contains(b, "uplink ether1 (ISP) runs at 100Mbps now (was 1Gbps)") || !strings.Contains(b, "(for 1m0s)") {
		t.Fatalf("told %q", b)
	}

	// 3. up again with nothing held: told at once
	speed("1Gbps")
	s.Emit(ev("100Mbps", "1Gbps", false))
	wait("the higher speed told", func() bool { return len(told()) == 2 })

	// 4. down to 100M, then 10M by the time it is due: not told as "100M"
	speed("100Mbps")
	s.Emit(ev("1Gbps", "100Mbps", true))
	wait("the held speed", func() bool { return heldRows() == 1 })
	speed("10Mbps")
	due()
	wait("the held row dropped", func() bool { return heldRows() == 0 })
	time.Sleep(100 * time.Millisecond)
	if n := len(told()); n != 2 {
		t.Fatalf("a speed no longer true told: %q", told())
	}

	// 5. the probe: silent and still silent when the hold is over: told
	if err := st.RecordLinkProbe(ctx, id, "ether1", fleet.LinkProbe{State: "silent"}, time.Now()); err != nil {
		t.Fatal(err)
	}
	s.Emit(Event{Type: "uplink.silent", DeviceID: id, Data: map[string]any{"interface": "ether1", "comment": "ISP", "target": "9.9.9.9"}})
	wait("the held probe", func() bool { return heldRows() == 1 })
	due()
	wait("the silent link told", func() bool { return len(told()) == 3 })
	if b := told()[2]; !strings.Contains(b, "nothing answers") {
		t.Fatalf("told %q", b)
	}
	// silent, answering again by the time it is due: not told
	s.Emit(Event{Type: "uplink.silent", DeviceID: id, Data: map[string]any{"interface": "ether1", "comment": "ISP", "target": "9.9.9.9"}})
	wait("the held probe", func() bool { return heldRows() == 1 })
	st.RecordLinkProbe(ctx, id, "ether1", fleet.LinkProbe{State: "answers"}, time.Now())
	due()
	wait("the held row dropped", func() bool { return heldRows() == 0 })
	time.Sleep(100 * time.Millisecond)
	if n := len(told()); n != 3 {
		t.Fatalf("an answering link told as silent: %q", told())
	}
}

// Queue 66: a watched tunnel still down when the hold time is over is told;
// one that came back unseen, or is no longer watched, is not.
func TestHeldTunnel(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(filepath.Join(t.TempDir(), "mayak.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	box, _ := secret.New(make([]byte, 32))
	st := &fleet.Store{DB: db, Box: box, DefaultSSHPort: 22, DefaultAPIPort: 443}
	name, host := "r1", "10.9.0.1"
	id, err := st.CreateDevice(ctx, fleet.DeviceInput{Name: &name, Host: &host})
	if err != nil {
		t.Fatal(err)
	}
	poll := func(up bool) {
		t.Helper()
		ts, err := st.PollTargets(ctx)
		if err != nil || len(ts) != 1 {
			t.Fatal(ts, err)
		}
		if _, err := st.RecordPoll(ctx, ts[0], fleet.Snapshot{Status: "online", Tunnels: []fleet.TunnelSnap{{ID: "wg-1", Name: "branch", Up: up}}}); err != nil {
			t.Fatal(err)
		}
	}
	watch := func(ids ...string) {
		t.Helper()
		if _, err := st.WatchTunnels(ctx, &auth.User{Role: "superadmin"}, id, ids); err != nil {
			t.Fatal(err)
		}
	}
	got := make(chan string, 10)
	recv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got <- string(b)
	}))
	t.Cleanup(recv.Close)
	if _, err := st.SaveWebhook(ctx, 0, fleet.WebhookInput{Name: "held", Format: "ntfy", URL: recv.URL + "/topic", Events: []string{"tunnel.down", "tunnel.up"}, HoldOfflineS: 60}, "", "test"); err != nil {
		t.Fatal(err)
	}
	hooks, _ := st.Webhooks(ctx)
	s := &Service{Store: st, Client: http.DefaultClient}
	s.init()
	ev := Event{Type: "tunnel.down", DeviceID: id, Summary: "branch is down", Data: map[string]any{"tunnelId": "wg-1", "tunnel": "branch"}}
	dev, err := st.EventDevice(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	over := func() bool { // held, then the hold time is over
		t.Helper()
		if !s.hold(ctx, &hooks[0], dev, ev) {
			t.Fatal("not held")
		}
		s.fireHeld(ctx, heldKey{hook: hooks[0].ID, device: id, iface: tunnelKey + "wg-1"}, ev)
		select {
		case <-got:
			return true
		case <-time.After(300 * time.Millisecond):
			return false
		}
	}
	poll(false)
	watch("wg-1")
	if !over() {
		t.Error("still down, not told")
	}
	poll(true)
	if over() {
		t.Error("up again, told")
	}
	poll(false)
	watch()
	if over() {
		t.Error("no longer watched, told")
	}
}

// Queue 90: the same for a watched port; one gone from the router is still down.
func TestHeldPort(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(filepath.Join(t.TempDir(), "mayak.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	box, _ := secret.New(make([]byte, 32))
	st := &fleet.Store{DB: db, Box: box, DefaultSSHPort: 22, DefaultAPIPort: 443}
	name, host := "r1", "10.9.0.1"
	id, err := st.CreateDevice(ctx, fleet.DeviceInput{Name: &name, Host: &host})
	if err != nil {
		t.Fatal(err)
	}
	poll := func(list ...fleet.IfaceSnap) {
		t.Helper()
		ts, err := st.PollTargets(ctx)
		if err != nil || len(ts) != 1 {
			t.Fatal(ts, err)
		}
		if _, err := st.RecordPoll(ctx, ts[0], fleet.Snapshot{Status: "online", Interfaces: list}); err != nil {
			t.Fatal(err)
		}
	}
	watch := func(names ...string) {
		t.Helper()
		if _, err := st.WatchPorts(ctx, &auth.User{Role: "superadmin"}, id, names); err != nil {
			t.Fatal(err)
		}
	}
	got := make(chan string, 10)
	recv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got <- string(b)
	}))
	t.Cleanup(recv.Close)
	if _, err := st.SaveWebhook(ctx, 0, fleet.WebhookInput{Name: "held", Format: "ntfy", URL: recv.URL + "/topic", Events: []string{"port.down", "port.up"}, HoldOfflineS: 60}, "", "test"); err != nil {
		t.Fatal(err)
	}
	hooks, _ := st.Webhooks(ctx)
	s := &Service{Store: st, Client: http.DefaultClient}
	s.init()
	ev := Event{Type: "port.down", DeviceID: id, Summary: "ether2 is down", Data: map[string]any{"interface": "ether2"}}
	dev, err := st.EventDevice(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	over := func() bool { // held, then the hold time is over
		t.Helper()
		if !s.hold(ctx, &hooks[0], dev, ev) {
			t.Fatal("not held")
		}
		s.fireHeld(ctx, heldKey{hook: hooks[0].ID, device: id, iface: portKey + "ether2"}, ev)
		select {
		case <-got:
			return true
		case <-time.After(300 * time.Millisecond):
			return false
		}
	}
	other := fleet.IfaceSnap{Name: "ether1", Running: true}
	down, up := fleet.IfaceSnap{Name: "ether2"}, fleet.IfaceSnap{Name: "ether2", Running: true}
	poll(other, down)
	watch("ether2")
	if !over() {
		t.Error("still down, not told")
	}
	poll(other)
	if !over() {
		t.Error("gone from the router, not told")
	}
	poll(other, up)
	if over() {
		t.Error("up again, told")
	}
	poll(other, down)
	watch()
	if over() {
		t.Error("no longer watched, told")
	}
}

// Queue 90: a watched port that is an uplink too is told once by a webhook
// that takes both events, and as a port by one that takes only those, or when
// the uplink was not told.
func TestPortToldAsUplink(t *testing.T) {
	both, ports := &fleet.Webhook{Events: []string{"port.down", "port.up", "uplink.down"}}, &fleet.Webhook{Events: []string{"port.down"}}
	for _, c := range []struct {
		h    *fleet.Webhook
		typ  string
		as   bool
		want bool
	}{{both, "port.down", true, true}, {both, "port.down", false, false}, {both, "port.up", true, false}, {ports, "port.down", true, false}, {both, "uplink.down", true, false}} {
		if got := toldAsUplink(c.h, Event{Type: c.typ, AsUplink: c.as, Data: map[string]any{"uplink": true}}); got != c.want {
			t.Errorf("%v %s as uplink=%v: %v", c.h.Events, c.typ, c.as, got)
		}
	}
}
