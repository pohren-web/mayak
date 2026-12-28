package api

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// Audit D29: from another computer, without a sign-in, the version stays out.
func TestHealthTellsStrangersNothing(t *testing.T) {
	_, h := testServer(t)
	ask := func(from string, head ...string) map[string]any {
		r := httptest.NewRequest("GET", "http://localhost/api/health", nil)
		r.RemoteAddr = from
		for i := 0; i+1 < len(head); i += 2 {
			r.Header.Set(head[i], head[i+1])
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		out := map[string]any{}
		json.Unmarshal(w.Body.Bytes(), &out)
		if out["ok"] != true {
			t.Fatalf("health: %v", out)
		}
		return out
	}
	for _, out := range []map[string]any{ask("192.0.2.9:1000"), ask("127.0.0.1:1000", "X-Forwarded-For", "192.0.2.9"), ask("192.0.2.9:1000", "Authorization", "Bearer mka_nonsense-nonsense")} {
		for _, k := range []string{"version", "runtime", "platform", "packaged"} {
			if _, ok := out[k]; ok {
				t.Errorf("a stranger reads %s: %v", k, out)
			}
		}
	}
	if out := ask("127.0.0.1:1000"); out["version"] == nil {
		t.Error("this computer does not read the version (the installer does)")
	}
	_, in := postJSON(h, "/api/auth/login", map[string]string{"username": "root", "password": "Root-Pass-123"})
	if out := ask("192.0.2.9:1000", "Authorization", "Bearer "+in["accessToken"].(string)); out["version"] == nil {
		t.Error("signed in, the version is missing")
	}
}

// Audit D25: the database fails during a refresh: 500, and the cookie stays.
func TestRefreshKeepsTheCookieWhenTheDatabaseFails(t *testing.T) {
	s, h := testServer(t)
	_, in := postJSON(h, "/api/auth/login", map[string]string{"username": "root", "password": "Root-Pass-123"})
	refresh := func() *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "http://localhost/api/auth/refresh", nil)
		r.AddCookie(&http.Cookie{Name: refreshCookie, Value: in["refreshToken"].(string)})
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	s.Auth.DB.Exec("ALTER TABLE users RENAME TO users_away")
	if w := refresh(); w.Code != 500 || w.Header().Get("Set-Cookie") != "" {
		t.Errorf("%d %q", w.Code, w.Header().Get("Set-Cookie"))
	}
	s.Auth.DB.Exec("ALTER TABLE users_away RENAME TO users")
	if w := refresh(); w.Code != 200 {
		t.Errorf("afterwards: %d", w.Code)
	}
}

// Audit D26: many passwords at the same time are not many tries.
func TestManyPasswordsAtOnce(t *testing.T) {
	_, h := testServer(t)
	var mu sync.Mutex
	codes := map[int]int{}
	var wg sync.WaitGroup
	for i := 0; i < 60; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, _ := postJSON(h, "/api/auth/login", map[string]string{"username": "root", "password": "Wrong-Pass-123"})
			mu.Lock()
			codes[c]++
			mu.Unlock()
		}()
	}
	wg.Wait()
	if codes[401] > 5 || codes[401]+codes[429] != 60 {
		t.Errorf("answers: %v", codes)
	}
}

// Audit D30: a body that never comes to its end gives the connection back; a
// handler that takes longer than that, once the body is read, does not mind.
func TestUnfinishedBodyIsCutOff(t *testing.T) {
	old := bodyTime
	bodyTime = 300 * time.Millisecond
	defer func() { bodyTime = old }()
	srv := httptest.NewServer(timedBody(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "cut", 400)
			return
		}
		time.Sleep(600 * time.Millisecond)
		if r.Context().Err() != nil {
			t.Error("the request was cancelled after its body was read")
		}
		w.Write(b)
	})))
	defer srv.Close()
	resp, err := http.Post(srv.URL, "text/plain", strings.NewReader("whole"))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(b) != "whole" {
		t.Errorf("a whole request: %q", b)
	}
	c, err := net.Dial("tcp", strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	io.WriteString(c, "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 1000\r\n\r\nhalf")
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	start := time.Now()
	if _, err := io.ReadAll(c); err != nil {
		t.Errorf("the connection is still open after %v: %v", time.Since(start), err)
	}
}
