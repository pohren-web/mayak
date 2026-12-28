package api

// Findings of the independent check of 2026-12-23
// (the review of 2026-12-23): each test failed before.

import (
	"testing"

	"mayak/internal/auth"
	"mayak/internal/poller"
)

// a hundred routers go down in one round while the browser takes nothing.
func TestNewsOfAWholeSite(t *testing.T) {
	h := NewHub()
	c := &wsClient{user: &auth.User{ID: 1, Role: "superadmin"}, send: make(chan []byte, 64), end: make(chan struct{}), done: make(chan struct{})}
	h.add(c)
	for i := int64(1); i <= 100; i++ {
		h.Publish(poller.Event{Payload: map[string]any{"type": "transition", "deviceId": i, "to": "offline"}})
		h.Publish(poller.Event{Latest: i, Payload: map[string]any{"type": "device-status", "id": i, "status": "offline"}})
	}
	n := 0
	for len(c.send) > 0 {
		<-c.send
		n++
	}
	if n += len(h.rest(c)); n != 100 || len(c.latest) != 100 || h.rest(c) != nil {
		t.Errorf("of 100 news %d kept, %d states", n, len(c.latest))
	}
}
