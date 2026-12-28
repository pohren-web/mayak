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

	"mayak/internal/fleet"
	"mayak/internal/secret"
	"mayak/internal/store"
)

// A router that stays down is told again every RemindOfflineH hours after
// it was last seen (device.still-offline), once a slot, also across a
// restart; not while the hold time still holds it back, and not for a
// router left out by tag, nor to a webhook without the event.
func TestStillOfflineReminders(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(filepath.Join(t.TempDir(), "mayak.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	box, _ := secret.New(make([]byte, 32))
	st := &fleet.Store{DB: db, Box: box, DefaultSSHPort: 22, DefaultAPIPort: 443}
	add := func(name, host string, tags ...string) int64 {
		t.Helper()
		id, err := st.CreateDevice(ctx, fleet.DeviceInput{Name: &name, Host: &host, Tags: &tags})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	down := func(id int64, hoursAgo int, status string) {
		t.Helper()
		if _, err := db.Exec(`UPDATE devices SET status = ?, last_seen = CAST(unixepoch('now', ?) AS INTEGER) * 1000 WHERE id = ?`, status, "-"+strconv.Itoa(hoursAgo)+" hours", id); err != nil {
			t.Fatal(err)
		}
	}
	r1 := add("r1", "10.9.0.1")
	night := add("night", "10.9.0.2", "night-off")
	fresh := add("fresh", "10.9.0.3")
	down(r1, 25, "offline")
	down(night, 25, "offline")
	down(fresh, 2, "offline")

	var mu sync.Mutex
	got := map[string][]string{}
	recv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		got[r.URL.Path] = append(got[r.URL.Path], string(b))
		mu.Unlock()
	}))
	t.Cleanup(recv.Close)
	// deliveries run in the background: wait for them, a little after a look
	told := func(path string) []string {
		for end := time.Now().Add(300 * time.Millisecond); ; time.Sleep(10 * time.Millisecond) {
			mu.Lock()
			out := append([]string(nil), got[path]...)
			mu.Unlock()
			if time.Now().After(end) {
				return out
			}
		}
	}
	hook := func(name, path string, in fleet.WebhookInput) int64 {
		t.Helper()
		in.Name, in.Format, in.URL = name, "ntfy", recv.URL+path
		id, err := st.SaveWebhook(ctx, 0, in, "", "test")
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	a := hook("a", "/a", fleet.WebhookInput{Events: []string{"device.offline", "device.still-offline"}, ExcludeTags: []string{"Night-Off"}})
	hook("b", "/b", fleet.WebhookInput{Events: []string{"device.offline"}})
	look := func() {
		s := &Service{Store: st, Client: http.DefaultClient}
		s.init()
		s.remind(ctx)
	}

	look()
	if m := told("/a"); len(m) != 1 || !strings.Contains(m[0], "r1") || !strings.Contains(m[0], "still offline — for 25 h") {
		t.Fatalf("first look: %q", m)
	}
	look() // the same slot: nothing again, also from a new service (a restart)
	if n := len(told("/a")); n != 1 {
		t.Fatalf("%d told after a second look", n)
	}
	if n := len(told("/b")); n != 0 {
		t.Fatalf("a webhook without the event told %d", n)
	}

	// a day passes: last seen and the slot told move back a day
	day := func() { db.Exec(`UPDATE webhook_reminded SET last_at = last_at - 86400000`) }
	down(r1, 49, "offline")
	day()
	look()
	look()
	if m := told("/a"); len(m) != 2 || !strings.Contains(m[1], "for 2 d 1 h") {
		t.Fatalf("second slot: %q", m)
	}

	// still held back by the hold time: no reminder yet
	down(r1, 73, "auth-failed")
	day()
	db.Exec(`INSERT INTO webhook_held (webhook_id, device_id, iface, event, due_at) VALUES (?, ?, '', '{}', 0)`, a, r1)
	look()
	if n := len(told("/a")); n != 2 {
		t.Fatalf("reminded while held: %d", n)
	}
	db.Exec(`DELETE FROM webhook_held`)
	look()
	if m := told("/a"); len(m) != 3 || !strings.Contains(m[2], "still auth-failed") {
		t.Fatalf("after the hold: %q", m)
	}

	// back online: no reminder; down again later counts from the new last seen
	down(r1, 0, "online")
	look()
	down(r1, 23, "offline")
	look()
	if n := len(told("/a")); n != 3 {
		t.Fatalf("told %d, want 3", n)
	}
}

// A webhook leaves out a router with one of its excluded tags, whatever its
// other tags; the case of a tag does not matter.
func TestMatchesExcludedTags(t *testing.T) {
	h := &fleet.Webhook{Tags: []string{"core"}, ExcludeTags: []string{"night-off"}}
	for _, c := range []struct {
		tags []string
		want bool
	}{{[]string{"core"}, true}, {[]string{"core", "Night-Off"}, false}, {[]string{"night-off"}, false}, {nil, false}} {
		if got := Matches(h, &fleet.EventDevice{Tags: c.tags}); got != c.want {
			t.Errorf("tags %v: %v, want %v", c.tags, got, c.want)
		}
	}
	if !Matches(&fleet.Webhook{ExcludeTags: []string{"x"}}, &fleet.EventDevice{Tags: []string{"y"}}) {
		t.Error("no tag wanted, y not excluded: matches")
	}
}
