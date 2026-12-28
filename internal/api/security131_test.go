package api

// Security check of 2026-12-24: S6 (passkey prompts) and S7 (live updates).

import (
	"context"
	"fmt"
	"testing"
	"time"
)

func TestNobodyUsesUpThePasskeyPromptsOfOthers(t *testing.T) {
	var c ceremonies
	login := func(from string) (string, error) {
		return c.issue(&ceremony{kind: "login", owner: "from " + from})
	}
	first, err := login("192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	mine, _ := login("192.0.2.2")
	key, _ := c.issue(&ceremony{kind: "register", owner: "user 1", userID: 1})
	for i := range 3 * perOwner {
		if _, err := login("192.0.2.1"); err != nil {
			t.Fatalf("prompt %d of one address: %v", i, err)
		}
	}
	if len(c.m) != perOwner+2 {
		t.Fatalf("%d prompts kept, want %d of the one address and 2 of others", len(c.m), perOwner)
	}
	if c.take(first, "login") != nil {
		t.Fatal("the oldest prompt of the address gave no place")
	}
	if c.take(mine, "login") == nil || c.take(key, "register") == nil {
		t.Fatal("the prompts of others went")
	}

	// every address of the world at once: sign-ins stop, who is signed in goes on
	c = ceremonies{}
	for i := range maxLogins / perOwner {
		for range perOwner {
			if _, err := login(fmt.Sprint("net ", i)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := login("one more"); err != errBusy {
		t.Fatalf("over the limit: %v", err)
	}
	if _, err := c.issue(&ceremony{kind: "confirm", owner: "user 1", userID: 1}); err != nil {
		t.Fatalf("a signed-in user: %v", err)
	}
}

func TestLiveUpdatesDoNotStartWithRightsTakenMeanwhile(t *testing.T) {
	s, _ := testServer(t)
	ctx := context.Background()
	res, err := s.Auth.DB.Exec("INSERT INTO users (username, password_hash, role, scope_mode) VALUES ('ops', 'x', 'operator', 'all')")
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()
	_, sess, err := s.Auth.NewSession(ctx, id, "192.0.2.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	tk := ticket{sessionID: sess.ID, userID: id, expires: time.Now().Add(time.Minute)}
	client := func() *wsClient {
		u, ok := s.mayWatch(ctx, tk)
		if !ok {
			t.Fatal("the user may not watch")
		}
		return &wsClient{user: u, sessionID: tk.sessionID, send: make(chan []byte, 1), end: make(chan struct{}), done: make(chan struct{})}
	}
	if !s.join(ctx, client(), tk) {
		t.Fatal("nothing changed, yet refused")
	}
	for name, change := range map[string]string{"scope": "scope_mode='sites'", "role": "role='viewer'"} {
		c := client() // read before the change, on the hub after it
		if _, err := s.Auth.DB.Exec("UPDATE users SET "+change+" WHERE id=?", id); err != nil {
			t.Fatal(err)
		}
		if s.join(ctx, c, tk) {
			t.Errorf("%s changed in between: the old rights stay", name)
		}
	}
	c := client()
	if err := s.Auth.SignOutUser(ctx, id); err != nil {
		t.Fatal(err)
	}
	if s.join(ctx, c, tk) {
		t.Error("signed out in between: the live updates go on")
	}
}
