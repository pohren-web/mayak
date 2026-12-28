package api

// The findings of the independent audit of the router writes
// (the review of 2026-12-22): each test failed on 0.7.50.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"mayak/internal/auth"
	"mayak/internal/fleet"
	"mayak/internal/ids"
	"mayak/internal/ops"
	"mayak/internal/poller"
)

// indepExec answers like a router whose api service is switched off by us.
type indepExec struct {
	mu   sync.Mutex
	sent []string
	hold chan struct{}
}

func (e *indepExec) Exec(_ context.Context, _ fleet.Target, _ poller.Cred, cmd string) (string, error) {
	e.mu.Lock()
	e.sent = append(e.sent, cmd)
	e.mu.Unlock()
	if e.hold != nil {
		<-e.hold
	}
	switch {
	case strings.Contains(cmd, "ip service print"):
		return ".id=*1;disabled=true;dynamic=false;name=api;port=8728\r\n", nil
	case strings.Contains(cmd, "update get channel"):
		return "long-term\r\n", nil
	}
	return "", nil
}

func (e *indepExec) all() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]string{}, e.sent...)
}

func indepServer(t *testing.T) (*Server, http.Handler, *indepExec, int64, string) {
	t.Helper()
	s, h := testServer(t)
	s.Store.DefaultSSHPort, s.Store.DefaultAPIPort = 22, 443
	ex := &indepExec{}
	s.Exec = ex
	s.Runner = &ops.Runner{Store: s.Store, Exec: ex, User: s.Auth.UserByID}
	name, host, user, pw := "gw", "198.18.0.1", "ops", "x"
	id, err := s.Store.CreateDevice(context.Background(), fleet.DeviceInput{Name: &name, Host: &host, Username: &user, Password: &pw})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Store.SetServices(context.Background(), id, []fleet.ServiceSnap{{Name: "api", Port: 8728}, {Name: "ssh", Port: 22}}); err != nil {
		t.Fatal(err)
	}
	s.Store.DB.Exec("UPDATE devices SET status='online', update_channel='stable', write_allowed=1 WHERE id=?", id)
	_, in := postJSON(h, "/api/auth/login", map[string]string{"username": "root", "password": "Root-Pass-123"})
	return s, h, ex, id, in["accessToken"].(string)
}

func indepAsk(h http.Handler, ctx context.Context, token, method, path string, body any) (int, string) {
	b, _ := json.Marshal(body)
	r := httptest.NewRequest(method, "http://localhost"+path, strings.NewReader(string(b))).WithContext(ctx)
	r.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Code, strings.TrimSpace(w.Body.String())
}

func activityCount(s *Server, action string) (n int) {
	s.Store.DB.QueryRow("SELECT COUNT(*) FROM activity WHERE action=?", action).Scan(&n)
	return n
}

// The router did what was asked; then the database refuses the read-back.
// The change must still be in the activity log.
func TestAuditWriteIsLoggedWhenTheDatabaseFails(t *testing.T) {
	bg := context.Background()
	for _, c := range []struct {
		name, path, action, trigger string
		body                        map[string]any
	}{
		{"service", "/services/api", "service-disable", "CREATE TRIGGER broken BEFORE INSERT ON device_services BEGIN SELECT RAISE(ABORT, 'disk is full'); END",
			map[string]any{"disabled": true, "confirm": true}},
		{"channel", "/channel", "channel-change", "CREATE TRIGGER broken BEFORE UPDATE OF update_channel ON devices BEGIN SELECT RAISE(ABORT, 'disk is full'); END",
			map[string]any{"channel": "long-term", "confirm": true}},
	} {
		t.Run(c.name, func(t *testing.T) {
			s, h, ex, id, token := indepServer(t)
			if _, err := s.Store.DB.Exec(c.trigger); err != nil {
				t.Fatal(err)
			}
			code, out := indepAsk(h, bg, token, "PUT", "/api/devices/"+itoa(id)+c.path, c.body)
			t.Logf("answer %d %s; sent %q", code, out, ex.all())
			if len(ex.all()) > 0 && activityCount(s, c.action) == 0 {
				t.Errorf("the router was changed, the answer is %d, and the activity log has no %s", code, c.action)
			}
		})
	}
}

// ADR-0005 §4: API keys do not write. Accepting another host key decides
// which machine gets the write password next.
func TestAuditAPIKeyAcceptsAnIdentity(t *testing.T) {
	bg := context.Background()
	s, h, _, id, _ := indepServer(t)
	name, role := "monitoring", "admin"
	key, _, err := s.Auth.CreateAPIKey(bg, auth.KeyInput{Name: &name, Role: &role}, "root")
	if err != nil {
		t.Fatal(err)
	}
	s.Store.DB.Exec("UPDATE devices SET ssh_host_key='SHA256:real', status='identity', pending_identity=? WHERE id=?", `{"sshHostKey":"SHA256:impostor"}`, id)
	var raw string
	s.Store.DB.QueryRow("SELECT pending_identity FROM devices WHERE id=?", id).Scan(&raw)
	code, out := indepAsk(h, bg, key, "POST", "/api/devices/"+itoa(id)+"/accept-identity", map[string]any{"sshHostKey": "SHA256:impostor"})
	var pin string
	s.Store.DB.QueryRow("SELECT ssh_host_key FROM devices WHERE id=?", id).Scan(&pin)
	t.Logf("answer %d, pin now %s", code, pin)
	if pin == "SHA256:impostor" {
		t.Error("an API key replaced the pinned host key of a router")
	} else if code != 403 {
		t.Errorf("answer %d %s, want 403", code, out)
	}
	// … and the account the writes go out with
	code, out = indepAsk(h, bg, key, "PUT", "/api/devices/"+itoa(id), map[string]any{"name": "gw", "host": "198.18.0.1", "username": "ops", "writeUsername": "other", "writePassword": "p"})
	if code != 403 {
		t.Errorf("write account by an API key: %d %.160s", code, out)
	}
	code, out = indepAsk(h, bg, key, "POST", "/api/devices/bulk-edit", map[string]any{"ids": []int64{id}, "set": map[string]any{"writeUsername": "other", "writePassword": "p"}})
	if code != 403 {
		t.Errorf("write account by an API key, bulk edit: %d %.160s", code, out)
	}
	code, out = indepAsk(h, bg, key, "PUT", "/api/devices/"+itoa(id), map[string]any{"name": "gw2", "host": "198.18.0.1", "username": "ops"})
	if code != 200 {
		t.Errorf("a key may still rename a device: %d %.160s", code, out)
	}
}

// A person releases an address by hand and closes the tab: the routers are
// written to; who asked for it must be in the log.
func TestAuditReleaseByHandIsLogged(t *testing.T) {
	s, h, ex, id, token := indepServer(t)
	ex.hold = make(chan struct{})
	watch := &ids.Service{Store: s.Store, Config: func() ids.Config {
		return ids.Config{Mode: "audit", Threshold: 3, Window: time.Minute, Timeout: time.Hour}
	}, Blocker: &ids.Blocker{Store: s.Store, Exec: ex, Claim: s.Runner.Claim}}
	s.IDS = watch
	if err := s.Store.SetIDSBlock(context.Background(), []int64{id}, true); err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	go watch.Run(ctx)
	rctx, closeTab := context.WithCancel(context.Background())
	go func() {
		for len(ex.all()) == 0 {
			time.Sleep(10 * time.Millisecond)
		}
		closeTab()
	}()
	code, out := indepAsk(h, rctx, token, "POST", "/api/ids/release", map[string]any{"ip": "203.0.113.9", "confirm": true})
	close(ex.hold)
	time.Sleep(300 * time.Millisecond)
	t.Logf("answer %d %s; sent %q; ids-release entries %d", code, out, ex.all(), activityCount(s, "ids-release"))
	if len(ex.all()) > 0 && activityCount(s, "ids-release-request") == 0 {
		t.Error("the release was written, and the log does not say who asked for it")
	}
}

// Without an entry in the activity log nothing is sent (queue 168, I10).
func TestAuditReleaseNeedsTheLog(t *testing.T) {
	bg := context.Background()
	s, h, ex, id, token := indepServer(t)
	s.IDS = &ids.Service{Store: s.Store, Config: func() ids.Config {
		return ids.Config{Mode: "audit", Threshold: 3, Window: time.Minute, Timeout: time.Hour}
	}, Blocker: &ids.Blocker{Store: s.Store, Exec: ex, Claim: s.Runner.Claim}}
	if err := s.Store.SetIDSBlock(bg, []int64{id}, true); err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(bg)
	defer stop()
	go s.IDS.Run(ctx)
	if _, err := s.Store.DB.Exec("ALTER TABLE activity RENAME TO activity_gone"); err != nil {
		t.Fatal(err)
	}
	code, out := indepAsk(h, bg, token, "POST", "/api/ids/release", map[string]any{"ip": "203.0.113.9", "confirm": true})
	if code != 500 || !strings.Contains(out, "nothing was sent") || len(ex.all()) != 0 {
		t.Errorf("answer %d %.160s; sent %q", code, out, ex.all())
	}
}

// A whitelist entry made with an API key takes blocks off the routers: a
// write, by a key (ADR-0005 par. 4: keys do not write).
func TestAuditAPIKeyCausesAWrite(t *testing.T) {
	bg := context.Background()
	s, h, ex, id, _ := indepServer(t)
	if err := s.Store.SetIDSBlock(bg, []int64{id}, true); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UnixMilli()
	if err := s.Store.SaveOffender(bg, fleet.Offender{IP: "203.0.113.9", FirstSeen: now, LastSeen: now, Failures: 9, Devices: []int64{id},
		Users: []string{"admin"}, Vias: []string{"ssh"}, State: "blocked", Until: now + 3600_000}); err != nil {
		t.Fatal(err)
	}
	s.IDS = &ids.Service{Store: s.Store, Config: func() ids.Config {
		return ids.Config{Mode: "auto", Threshold: 3, Window: time.Minute, Timeout: time.Hour}
	}, Blocker: &ids.Blocker{Store: s.Store, Exec: ex, Claim: s.Runner.Claim}}
	ctx, stop := context.WithCancel(bg)
	defer stop()
	go s.IDS.Run(ctx)
	name, role := "monitoring", "admin"
	key, _, err := s.Auth.CreateAPIKey(bg, auth.KeyInput{Name: &name, Role: &role}, "root")
	if err != nil {
		t.Fatal(err)
	}
	code, out := indepAsk(h, bg, key, "POST", "/api/ids/whitelist", map[string]any{"cidr": "203.0.113.9/32", "note": "mine"})
	time.Sleep(400 * time.Millisecond)
	t.Logf("answer %d %.120s; sent %q", code, out, ex.all())
	if len(ex.all()) > 0 {
		t.Error("a call with an API key wrote to a router")
	}
}

func itoa(n int64) string { b, _ := json.Marshal(n); return string(b) }

// The activity log cannot be written: nothing is sent.
func TestAuditNoLogNoWrite(t *testing.T) {
	s, h, ex, id, token := indepServer(t)
	if _, err := s.Store.DB.Exec("CREATE TRIGGER broken BEFORE INSERT ON activity BEGIN SELECT RAISE(ABORT, 'disk is full'); END"); err != nil {
		t.Fatal(err)
	}
	code, out := indepAsk(h, context.Background(), token, "POST", "/api/devices/"+itoa(id)+"/reboot", map[string]any{"confirm": true})
	if code != 500 || len(ex.all()) != 0 {
		t.Errorf("answer %d %s; sent %q", code, out, ex.all())
	}
}
