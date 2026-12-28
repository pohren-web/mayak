package api

import (
	"context"
	"encoding/json"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/coder/websocket"

	"mayak/internal/auth"
	"mayak/internal/guard"
	"mayak/internal/poller"
)

// Hub fans poller events out to WebSocket clients — each event only to users
// who may see the device's site (REVIEW SEC-1). Its lock is held for work in
// memory only, never over the network: whoever publishes - the poller, the
// syslog receiver - waits for it (audit D2).
type Hub struct {
	mu      sync.Mutex
	clients map[*wsClient]struct{}
}

type wsClient struct {
	user      *auth.User
	sessionID int64
	send      chan []byte
	// latest: the newest state of each device not sent yet, under the hub's
	// lock. A thousand routers polled in the same second would overrun send,
	// and with the numbers the news went lost too: a device down, a run over
	// (PERF-3)
	latest map[int64]json.RawMessage
	more   [][]byte // the news after send was full, in order (Hub.rest)
	// end: closed by whoever took the client off the hub to end it (once,
	// under the hub's lock); code and reason are set before
	end    chan struct{}
	code   websocket.StatusCode
	reason string
	// done: closed when the socket is closed and its handler over
	done chan struct{}
}

// Sockets open at once: a tab of the browser is one (audit D2: without a
// limit one session could open them until the server ran out of memory).
const (
	socketsPerSession = 32
	socketsPerUser    = 256
)

// closeWait: how long the stop of the server waits for the browsers to take
// the news; one that does not answer is cut off with the process.
const closeWait = 3 * time.Second

func NewHub() *Hub { return &Hub{clients: map[*wsClient]struct{}{}} }

func (h *Hub) Publish(ev poller.Event) {
	data, err := json.Marshal(ev.Payload)
	if err != nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for c := range h.clients {
		switch {
		case ev.Everyone: // a nudge without data
		case ev.UserID != 0: // addressed to one person only
			if c.user.ID != ev.UserID {
				continue
			}
		case !c.user.CanAccessSite(ev.SiteID) || (ev.Unrecognised && !(c.user.Unrestricted() && c.user.SeesSiteless())):
			continue
		}
		if ev.Latest != 0 {
			if c.latest == nil {
				c.latest = map[int64]json.RawMessage{}
			}
			c.latest[ev.Latest] = data
			continue
		}
		if len(c.more) == 0 {
			select {
			case c.send <- data:
				continue
			default: // slow client, or a site went down at once: never block the poller
			}
		}
		if len(c.more) < maxMore {
			c.more = append(c.more, data)
		}
	}
}

// maxMore: news kept for a client that does not take them; a thousand
// routers down at once fit.
const maxMore = 5000

// rest: the news that found the queue full, once what was before them is out.
func (h *Hub) rest(c *wsClient) [][]byte {
	h.mu.Lock()
	defer h.mu.Unlock()
	more := c.more
	c.more = nil
	return more
}

// gathered: the states kept for a client since the last time, as one
// message; nil: none.
func (h *Hub) gathered(c *wsClient) []byte {
	h.mu.Lock()
	latest := c.latest
	c.latest = nil
	h.mu.Unlock()
	if len(latest) == 0 {
		return nil
	}
	list := make([]json.RawMessage, 0, len(latest))
	for _, id := range slices.Sorted(maps.Keys(latest)) {
		list = append(list, latest[id])
	}
	data, _ := json.Marshal(map[string]any{"type": "device-statuses", "devices": list})
	return data
}

// CloseAll ends every connection (server shutdown): all at once, and waits
// for them closeWait at most.
func (h *Hub) CloseAll() {
	late := time.After(closeWait)
	for _, c := range h.take(websocket.StatusGoingAway, "server shutdown", func(*wsClient) bool { return true }) {
		select {
		case <-c.done:
		case <-late:
			return
		}
	}
}

// Drop closes the sockets of one session (sessionID > 0) or of every session
// of a user (userID > 0): logout and password change end live views at once.
// It does not wait for the browsers: closing a socket takes ten seconds when
// the other side is silent (a laptop that went to sleep), and with the lock
// held for as long nothing was published to anybody (audit D2).
func (h *Hub) Drop(sessionID, userID int64) {
	h.take(4001, "session ended", func(c *wsClient) bool {
		return (sessionID > 0 && c.sessionID == sessionID) || (userID > 0 && c.user.ID == userID)
	})
}

// take removes the clients picked from the hub - nothing more is sent to
// them - and tells their handlers to close them.
func (h *Hub) take(code websocket.StatusCode, reason string, pick func(*wsClient) bool) []*wsClient {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []*wsClient
	for c := range h.clients {
		if pick(c) {
			delete(h.clients, c)
			c.code, c.reason = code, reason
			close(c.end)
			out = append(out, c)
		}
	}
	return out
}

// full: the session or the user has as many sockets open as it may.
func (h *Hub) full(sessionID, userID int64) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	session, user := 0, 0
	for c := range h.clients {
		if c.user.ID == userID {
			user++
			if c.sessionID == sessionID {
				session++
			}
		}
	}
	return session >= socketsPerSession || user >= socketsPerUser
}

func (h *Hub) add(c *wsClient) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.clients[c] = struct{}{}
}

func (h *Hub) remove(c *wsClient) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.clients, c)
}

// mayWatch: the user of a ticket as the database has them now; false: no live
// updates for them.
func (s *Server) mayWatch(ctx context.Context, tk ticket) (*auth.User, bool) {
	u, err := s.Auth.UserByID(ctx, tk.userID)
	if err != nil {
		return nil, false
	}
	due, err := s.secondDue(ctx, u)
	return u, err == nil && !due && !u.MustChangePassword && s.Auth.SessionAlive(ctx, tk.sessionID)
}

// join puts the client on the hub and reads its user once more: a role, a
// scope or a session changed between the first reading and here had no socket
// to drop, and this one would go on with the old rights (security check
// 2026-12-24, S7). false: changed.
func (s *Server) join(ctx context.Context, c *wsClient, tk ticket) bool {
	s.Hub.add(c)
	now, ok := s.mayWatch(ctx, tk)
	return ok && now.Role == c.user.Role && now.AllSites == c.user.AllSites && slices.Equal(now.SiteScope, c.user.SiteScope)
}

// ws: /ws?ticket=<one-time ticket from POST /api/auth/ws-ticket>. No token
// travels in the URL (REVIEW SEC-2); browsers from another origin are refused
// by websocket.Accept's same-origin check; the socket closes with 4001 when
// its session is revoked or expires.
func (s *Server) ws(w http.ResponseWriter, r *http.Request) {
	tk, ok := s.tickets.take(r.URL.Query().Get("ticket"))
	if ok && s.Hub.full(tk.sessionID, tk.userID) {
		// before it is accepted: a browser that never saw it open tries
		// again after ever longer pauses, not every second
		writeError(w, http.StatusServiceUnavailable, "too many live connections of this session: close some tabs")
		return
	}
	conn, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	var u *auth.User
	if ok {
		u, ok = s.mayWatch(r.Context(), tk)
	}
	if !ok {
		conn.Close(4001, "unauthorized")
		return
	}
	c := &wsClient{user: u, sessionID: tk.sessionID, send: make(chan []byte, 64), end: make(chan struct{}), done: make(chan struct{})}
	defer close(c.done)
	defer s.Hub.remove(c)
	if !s.join(r.Context(), c, tk) {
		conn.Close(4001, "session ended")
		return
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	hello, _ := json.Marshal(map[string]any{"type": "hello", "ts": time.Now().UnixMilli()})
	c.send <- hello

	guard.Go("live updates: reading", func() { // pings from the browser, and noticing a closed socket
		defer cancel()
		for {
			_, data, err := conn.Read(ctx)
			if err != nil {
				return
			}
			var msg struct {
				Type string `json:"type"`
			}
			if json.Unmarshal(data, &msg) == nil && msg.Type == "ping" {
				pong, _ := json.Marshal(map[string]any{"type": "pong", "ts": time.Now().UnixMilli()})
				select {
				case c.send <- pong:
				default:
				}
			}
		}
	})
	recheck := time.NewTicker(30 * time.Second)
	defer recheck.Stop()
	gather := time.NewTicker(time.Second)
	defer gather.Stop()
	write := func(msg []byte) bool {
		wctx, wcancel := context.WithTimeout(ctx, 10*time.Second)
		defer wcancel()
		if err := conn.Write(wctx, websocket.MessageText, msg); err != nil {
			slog.Debug("ws write", "err", err)
			return false
		}
		return true
	}
	for {
		select {
		case <-c.end: // before anything still queued for it
			conn.Close(c.code, c.reason)
			return
		default:
		}
		select {
		case <-c.end:
			conn.Close(c.code, c.reason)
			return
		case <-ctx.Done():
			conn.Close(websocket.StatusNormalClosure, "")
			return
		case <-recheck.C:
			if !s.Auth.SessionAlive(ctx, tk.sessionID) {
				conn.Close(4001, "session ended")
				return
			}
			if due, err := s.secondDue(ctx, u); due || err != nil { // required since
				conn.Close(4001, "second factor required")
				return
			}
		case <-gather.C:
			for older := true; older; {
				select {
				case msg := <-c.send:
					if !write(msg) {
						return
					}
				default:
					older = false
				}
			}
			for _, msg := range s.Hub.rest(c) {
				if !write(msg) {
					return
				}
			}
			if msg := s.Hub.gathered(c); msg != nil && !write(msg) {
				return
			}
		case msg := <-c.send:
			if !write(msg) {
				return
			}
		}
	}
}
