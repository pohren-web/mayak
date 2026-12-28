package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"mayak/internal/poller"
)

// dial opens a live connection of the session, or returns the refusal's status.
func dial(t *testing.T, s *Server, base string, session, user int64) (*websocket.Conn, int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, resp, err := websocket.Dial(ctx, strings.Replace(base, "http", "ws", 1)+"/ws?ticket="+s.tickets.issue(session, user), nil)
	if err != nil {
		if resp == nil {
			t.Fatal(err)
		}
		return nil, resp.StatusCode
	}
	t.Cleanup(func() { c.CloseNow() })
	return c, resp.StatusCode
}

func sockets(h *Hub) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.clients)
}

func sessionOf(t *testing.T, s *Server, name string) (session, user int64) {
	t.Helper()
	if err := s.Auth.DB.QueryRow("SELECT id FROM users WHERE username=?", name).Scan(&user); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Auth.NewSession(context.Background(), user, "", ""); err != nil {
		t.Fatal(err)
	}
	if err := s.Auth.DB.QueryRow("SELECT MAX(id) FROM sessions").Scan(&session); err != nil {
		t.Fatal(err)
	}
	return session, user
}

func within(t *testing.T, d time.Duration, what string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); f() }()
	select {
	case <-done:
	case <-time.After(d):
		t.Fatalf("%s took longer than %s", what, d)
	}
}

// Audit D2: ending a session whose browsers are silent (a laptop asleep:
// nobody answers the close) held the hub's lock for ten seconds a socket, and
// with it every poll result and log batch of everybody.
func TestSilentSocketsHoldNobody(t *testing.T) {
	s, h := testServer(t)
	srv := httptest.NewServer(h)
	defer srv.Close()
	asleep, user := sessionOf(t, s, "root")
	awake, _ := sessionOf(t, s, "root")
	for range 5 {
		dial(t, s, srv.URL, asleep, user) // never read: a close is never answered
	}
	live, _ := dial(t, s, srv.URL, awake, user)
	for i := 0; sockets(s.Hub) < 6; i++ {
		if i > 200 {
			t.Fatalf("%d sockets", sockets(s.Hub))
		}
		time.Sleep(10 * time.Millisecond)
	}
	within(t, time.Second, "ending the session", func() { s.Hub.Drop(asleep, 0) })
	if n := sockets(s.Hub); n != 1 {
		t.Fatalf("%d sockets left on the hub, want the live one", n)
	}
	within(t, time.Second, "publishing meanwhile", func() {
		s.Hub.Publish(poller.Event{Everyone: true, Payload: map[string]any{"type": "tasks"}})
	})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	for {
		_, data, err := live.Read(ctx)
		if err != nil {
			t.Fatalf("the live browser got nothing: %v", err)
		}
		if strings.Contains(string(data), `"tasks"`) {
			break
		}
	}
	// a browser that reads is told why, and nothing after it
	within(t, 4*time.Second, "the stop of the server", s.Hub.CloseAll)
}

// The one who is signed out gets the reason, and no event published after.
func TestDropTellsTheBrowser(t *testing.T) {
	s, h := testServer(t)
	srv := httptest.NewServer(h)
	defer srv.Close()
	session, user := sessionOf(t, s, "root")
	c, _ := dial(t, s, srv.URL, session, user)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, data, err := c.Read(ctx); err != nil || !strings.Contains(string(data), "hello") {
		t.Fatalf("%s %v", data, err)
	}
	s.Hub.Drop(session, 0)
	s.Hub.Publish(poller.Event{Everyone: true, Payload: map[string]any{"type": "tasks"}})
	_, data, err := c.Read(ctx)
	if websocket.CloseStatus(err) != 4001 {
		t.Fatalf("after the sign-out: %q %v, want the close 4001", data, err)
	}
}

// Audit D2: a session keeps a bounded number of sockets; the one too many is
// refused before it opens, the others stay.
func TestSocketsPerSession(t *testing.T) {
	s, h := testServer(t)
	srv := httptest.NewServer(h)
	defer srv.Close()
	session, user := sessionOf(t, s, "root")
	for i := range socketsPerSession {
		if _, code := dial(t, s, srv.URL, session, user); code != http.StatusSwitchingProtocols {
			t.Fatalf("socket %d: %d", i+1, code)
		}
		for j := 0; sockets(s.Hub) < i+1 && j < 200; j++ {
			time.Sleep(5 * time.Millisecond)
		}
	}
	if _, code := dial(t, s, srv.URL, session, user); code != http.StatusServiceUnavailable {
		t.Fatalf("one too many: %d, want 503", code)
	}
	if n := sockets(s.Hub); n != socketsPerSession {
		t.Fatalf("%d sockets, want %d", n, socketsPerSession)
	}
	other, _ := sessionOf(t, s, "root")
	if _, code := dial(t, s, srv.URL, other, user); code != http.StatusSwitchingProtocols {
		t.Fatalf("another session of the user: %d", code)
	}
}

// Audit D6: an error of the program in a request ends that request - cut, not
// answered as if whole.
func TestPanicInARequest(t *testing.T) {
	srv := httptest.NewServer(seenPanics(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/bad" {
			fmt.Fprint(w, `{"devices":[`)
			var m map[string]int
			m["x"] = 1
		}
		fmt.Fprint(w, "fine")
	})))
	defer srv.Close()
	if resp, err := http.Get(srv.URL + "/bad"); err == nil {
		resp.Body.Close()
		t.Fatalf("answered %d", resp.StatusCode)
	}
	resp, err := http.Get(srv.URL + "/")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("the next request: %v %v", resp, err)
	}
	resp.Body.Close()
}

// PERF-3: a thousand routers polled in the same second overran the queue of a
// page, and the news behind them (a device down, a run over) went lost. The
// states are gathered now: the newest of each device, in one message.
func TestStatesAreGatheredAndNewsIsNotLost(t *testing.T) {
	s, h := testServer(t)
	srv := httptest.NewServer(h)
	defer srv.Close()
	session, user := sessionOf(t, s, "root")
	c, _ := dial(t, s, srv.URL, session, user)
	c.SetReadLimit(1 << 20)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, _, err := c.Read(ctx); err != nil {
		t.Fatal(err)
	}
	for round := range 2 {
		for id := int64(1); id <= 1000; id++ {
			s.Hub.Publish(poller.Event{Latest: id, Payload: map[string]any{"type": "device-status", "deviceId": id, "cpu": round}})
		}
	}
	s.Hub.Publish(poller.Event{Payload: map[string]any{"type": "device-transition", "deviceId": 7}})
	seen, messages, news := map[int64]int{}, 0, false
	for len(seen) < 1000 || !news {
		_, data, err := c.Read(ctx)
		if err != nil {
			t.Fatalf("%d devices, news %v: %v", len(seen), news, err)
		}
		var ev struct {
			Type    string
			Devices []struct {
				DeviceID int64
				CPU      int
			}
		}
		if err := json.Unmarshal(data, &ev); err != nil {
			t.Fatal(err)
		}
		messages++
		news = news || ev.Type == "device-transition"
		for _, d := range ev.Devices {
			seen[d.DeviceID] = d.CPU
		}
	}
	if messages > 4 {
		t.Errorf("%d messages for a thousand devices", messages)
	}
	for id, cpu := range seen {
		if cpu != 1 {
			t.Fatalf("device %d: the state before the newest (%d)", id, cpu)
		}
	}
	if s.Hub.gathered(&wsClient{}) != nil {
		t.Error("a message about nothing")
	}
}
