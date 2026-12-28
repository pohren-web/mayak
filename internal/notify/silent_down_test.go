package notify

// Findings of the independent check of 2026-12-23
// (the review of 2026-12-23): each test failed before.

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"mayak/internal/fleet"
	"mayak/internal/secret"
	"mayak/internal/store"
)

// the provider goes silent, two minutes later the link itself goes down;
// both are held. What is told when the hold time is over?
func TestSilentThenDownIsDown(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(filepath.Join(t.TempDir(), "mayak.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	box, _ := secret.New(make([]byte, 32))
	st := &fleet.Store{DB: db, Box: box, DefaultSSHPort: 22, DefaultAPIPort: 443}
	name, host := "r1", "10.9.0.1"
	id, _ := st.CreateDevice(ctx, fleet.DeviceInput{Name: &name, Host: &host})
	link := func(up bool) {
		ts, _ := st.PollTargets(ctx)
		if _, err := st.RecordPoll(ctx, ts[0], fleet.Snapshot{Status: "online", Interfaces: []fleet.IfaceSnap{{Name: "ether1", Uplink: true, Running: up, Comment: "ISP"}}}); err != nil {
			t.Fatal(err)
		}
	}
	link(true)
	var mu sync.Mutex
	var got []string
	recv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		got = append(got, string(b))
		mu.Unlock()
	}))
	t.Cleanup(recv.Close)
	if _, err := st.SaveWebhook(ctx, 0, fleet.WebhookInput{Name: "held", Format: "ntfy", URL: recv.URL + "/topic",
		Events: []string{"uplink.down", "uplink.up", "uplink.silent", "uplink.answers"}, HoldOfflineS: 60}, "", "test"); err != nil {
		t.Fatal(err)
	}
	c, stop := context.WithCancel(ctx)
	s := &Service{Store: st, Client: http.DefaultClient, RestoreGrace: time.Hour}
	done := make(chan struct{})
	go func() { s.Run(c); close(done) }()
	t.Cleanup(func() { stop(); <-done })
	data := map[string]any{"interface": "ether1", "comment": "ISP", "target": "9.9.9.9"}
	st.RecordLinkProbe(ctx, id, "ether1", fleet.LinkProbe{State: "silent"}, time.Now())
	s.Emit(Event{Type: "uplink.silent", DeviceID: id, Data: data})
	link(false)
	s.Emit(Event{Type: "uplink.down", DeviceID: id, Data: data})
	time.Sleep(500 * time.Millisecond)
	s.mu.Lock()
	for _, tm := range s.held {
		tm.Reset(0)
	}
	s.mu.Unlock()
	time.Sleep(700 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 1 || !strings.Contains(got[0], "is down") {
		t.Errorf("told %q, want the link that is down only", got)
	}
}
