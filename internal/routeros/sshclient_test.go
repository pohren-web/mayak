package routeros

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// fakeRouter is an in-process SSH server that answers exec requests from a
// table. It counts TCP connections, password attempts and concurrent commands.
// RouterOS-specific behaviour is verified on CHR, not here (ADR-0002).
type fakeRouter struct {
	ln                net.Listener
	signer            ssh.Signer
	tcpConns, auths   atomic.Int32
	dieExecs          atomic.Int32
	active, maxActive atomic.Int32
	authNow, authMax  atomic.Int32 // password checks running at the same time
	globalReqs        atomic.Int32 // SSH global requests (keep-alives) received
	refuseNext        atomic.Int32 // refuse this many correct passwords (RouterOS refusing an overlapping login)
	flooded           atomic.Int64 // bytes sent by the command "flood"
	stall             atomic.Bool  // new channels are never answered (a connection that went silent)
	authDelay         time.Duration
	publicKey         func(ssh.PublicKey) error // set before the first login; nil: no keys
	mu                sync.Mutex
	conns             []net.Conn
}

func newSigner(t testing.TB) ssh.Signer {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func startFakeRouter(t testing.TB, signer ssh.Signer) *fakeRouter {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &fakeRouter{ln: ln, signer: signer}
	cfg := &ssh.ServerConfig{PasswordCallback: func(_ ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
		r.auths.Add(1)
		n := r.authNow.Add(1)
		defer r.authNow.Add(-1)
		for m := r.authMax.Load(); n > m && !r.authMax.CompareAndSwap(m, n); m = r.authMax.Load() {
		}
		time.Sleep(r.authDelay)
		if r.refuseNext.Load() > 0 {
			r.refuseNext.Add(-1)
			return nil, errors.New("denied")
		}
		if string(pw) == "secret" {
			return nil, nil
		}
		return nil, errors.New("denied")
	}, PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		if r.publicKey == nil {
			return nil, errors.New("no keys")
		}
		return nil, r.publicKey(k)
	}}
	cfg.AddHostKey(signer)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			r.tcpConns.Add(1)
			r.mu.Lock()
			r.conns = append(r.conns, c)
			r.mu.Unlock()
			go r.handle(c, cfg)
		}
	}()
	t.Cleanup(func() { ln.Close(); r.reboot() })
	return r
}

func (r *fakeRouter) addr() string { return r.ln.Addr().String() }

// reboot drops every open connection, like a router restart.
func (r *fakeRouter) reboot() {
	r.mu.Lock()
	for _, c := range r.conns {
		c.Close()
	}
	r.conns = nil
	r.mu.Unlock()
}

func (r *fakeRouter) handle(c net.Conn, cfg *ssh.ServerConfig) {
	_, chans, reqs, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		return
	}
	go func() { // global requests: counted, refused
		for req := range reqs {
			r.globalReqs.Add(1)
			if req.WantReply {
				req.Reply(false, nil)
			}
		}
	}()
	for nc := range chans {
		if r.stall.Load() {
			continue // neither accepted nor rejected: the client waits for an answer
		}
		if nc.ChannelType() != "session" {
			nc.Reject(ssh.UnknownChannelType, "session only")
			continue
		}
		ch, creqs, err := nc.Accept()
		if err != nil {
			continue
		}
		go r.session(ch, creqs)
	}
}

func (r *fakeRouter) session(ch ssh.Channel, reqs <-chan *ssh.Request) {
	defer ch.Close()
	for req := range reqs {
		if req.Type != "exec" {
			req.Reply(false, nil)
			continue
		}
		n := binary.BigEndian.Uint32(req.Payload[:4])
		cmd := string(req.Payload[4 : 4+n])
		req.Reply(true, nil)
		if a := r.active.Add(1); a > r.maxActive.Load() {
			r.maxActive.Store(a)
		}
		if cmd == "die" { // the router drops the connection mid-command
			r.dieExecs.Add(1)
			r.active.Add(-1)
			r.reboot()
			return
		}
		if cmd == "flood" { // sends until nobody takes it
			block := make([]byte, 64<<10)
			for {
				n, err := ch.Write(block)
				r.flooded.Add(int64(n))
				if err != nil {
					break
				}
			}
		} else if cmd == "hang" {
			for range reqs { // until the client gives up and closes the channel
			}
		} else {
			time.Sleep(2 * time.Millisecond)
			io.WriteString(ch, "out:"+cmd)
			ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
		}
		r.active.Add(-1)
		return
	}
}

func client(r *fakeRouter, pin string) *Client {
	return New(Config{Addr: r.addr(), User: "mayak", Password: "secret", PinnedKey: pin, DialTimeout: 3 * time.Second})
}

func ctxT(t testing.TB, d time.Duration) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	t.Cleanup(cancel)
	return ctx
}

func TestOneConnectionOneLoginForManyCommands(t *testing.T) {
	r := startFakeRouter(t, newSigner(t))
	c := client(r, "")
	defer c.Close()
	for i := 0; i < 20; i++ {
		out, err := c.Run(ctxT(t, 5*time.Second), "/system/resource/print")
		if err != nil || out != "out:/system/resource/print" {
			t.Fatalf("run %d: %q %v", i, out, err)
		}
	}
	if n, a := r.tcpConns.Load(), r.auths.Load(); n != 1 || a != 1 {
		t.Fatalf("20 commands took %d connections and %d logins, want 1 and 1", n, a)
	}
}

func TestCommandsAreSerialisedPerDevice(t *testing.T) {
	r := startFakeRouter(t, newSigner(t))
	c := client(r, "")
	defer c.Close()
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := c.Run(ctxT(t, 10*time.Second), "x"); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if m := r.maxActive.Load(); m != 1 {
		t.Fatalf("%d commands ran at once on one device, want 1", m)
	}
	if n := r.tcpConns.Load(); n != 1 {
		t.Fatalf("%d connections, want 1", n)
	}
}

func TestHostKeyPinnedOnFirstUseAndChangeStopsBeforePassword(t *testing.T) {
	key1 := newSigner(t)
	r1 := startFakeRouter(t, key1)
	var pinned string
	c := New(Config{Addr: r1.addr(), User: "mayak", Password: "secret", OnFirstUse: func(fp string) { pinned = fp }})
	if _, err := c.Run(ctxT(t, 5*time.Second), "x"); err != nil {
		t.Fatal(err)
	}
	c.Close()
	if pinned != Fingerprint(key1.PublicKey()) {
		t.Fatalf("pinned %q, want %q", pinned, Fingerprint(key1.PublicKey()))
	}

	// Another machine answers at the same address with a different key.
	r2 := startFakeRouter(t, newSigner(t))
	impostor := client(r2, pinned)
	defer impostor.Close()
	_, err := impostor.Run(ctxT(t, 5*time.Second), "x")
	if !errors.Is(err, ErrHostKeyChanged) {
		t.Fatalf("want ErrHostKeyChanged, got %v", err)
	}
	if a := r2.auths.Load(); a != 0 {
		t.Fatalf("the password was offered %d times to a host with a changed key", a)
	}
}

func TestCommandDeadlineKeepsTheConnection(t *testing.T) {
	r := startFakeRouter(t, newSigner(t))
	c := client(r, "")
	defer c.Close()
	start := time.Now()
	_, err := c.Run(ctxT(t, 300*time.Millisecond), "hang")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("want deadline exceeded, got %v", err)
	}
	if el := time.Since(start); el > 2*time.Second {
		t.Fatalf("deadline honoured after %v", el)
	}
	if out, err := c.Run(ctxT(t, 5*time.Second), "after"); err != nil || out != "out:after" {
		t.Fatalf("next command: %q %v", out, err)
	}
	if n := r.tcpConns.Load(); n != 1 {
		t.Fatalf("%d connections, want 1 (a hung command must not cost a reconnect)", n)
	}
}

// A connection that went silent: the router never answers the request to
// open a channel. The command gives up at its deadline instead of when the
// operating system drops the socket (minutes; a real router, 2026-12-17), the
// device's command slot is free again, and the next command logs in anew.
func TestSilentConnectionGivesUpAtTheDeadline(t *testing.T) {
	r := startFakeRouter(t, newSigner(t))
	c := client(r, "")
	defer c.Close()
	if _, err := c.Run(ctxT(t, 5*time.Second), "a"); err != nil {
		t.Fatal(err)
	}
	r.stall.Store(true)
	start := time.Now()
	_, err := c.Run(ctxT(t, 300*time.Millisecond), "b")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("want deadline exceeded, got %v", err)
	}
	if el := time.Since(start); el > 2*time.Second {
		t.Fatalf("deadline honoured after %v", el)
	}
	r.stall.Store(false)
	if out, err := c.Run(ctxT(t, 5*time.Second), "c"); err != nil || out != "out:c" {
		t.Fatalf("next command: %q %v", out, err)
	}
	if n := r.tcpConns.Load(); n != 2 {
		t.Fatalf("%d connections, want 2 (the silent one dropped, one new login)", n)
	}
}

func TestReconnectsAfterRouterReboot(t *testing.T) {
	r := startFakeRouter(t, newSigner(t))
	c := client(r, "")
	defer c.Close()
	if _, err := c.Run(ctxT(t, 5*time.Second), "a"); err != nil {
		t.Fatal(err)
	}
	r.reboot()
	time.Sleep(50 * time.Millisecond)
	if out, err := c.Run(ctxT(t, 5*time.Second), "b"); err != nil || out != "out:b" {
		t.Fatalf("after reboot: %q %v", out, err)
	}
	if n := r.tcpConns.Load(); n != 2 {
		t.Fatalf("%d connections, want 2", n)
	}
}

// Scale smoke test: 1000 "devices" (one persistent connection each) polled
// twice. Loopback only — says nothing about internet latency, a lot about
// goroutine/memory cost per session.
func TestThousandDevices(t *testing.T) {
	if testing.Short() {
		t.Skip("scale test")
	}
	const devices = 1000
	r := startFakeRouter(t, newSigner(t))
	clients := make([]*Client, devices)
	for i := range clients {
		clients[i] = client(r, "")
	}
	defer func() {
		for _, c := range clients {
			c.Close()
		}
	}()
	var before runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)

	poll := func() time.Duration {
		start := time.Now()
		sem := make(chan struct{}, 100) // bounded worker pool, like the poller
		var wg sync.WaitGroup
		var failed atomic.Int32
		for _, c := range clients {
			wg.Add(1)
			sem <- struct{}{}
			go func(c *Client) {
				defer wg.Done()
				defer func() { <-sem }()
				if _, err := c.Run(ctxT(t, 30*time.Second), "/system/resource/print"); err != nil {
					failed.Add(1)
				}
			}(c)
		}
		wg.Wait()
		if f := failed.Load(); f > 0 {
			t.Fatalf("%d of %d polls failed", f, devices)
		}
		return time.Since(start)
	}
	first := poll()  // includes 1000 SSH handshakes
	second := poll() // reuses the sessions

	var after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&after)
	if n := r.tcpConns.Load(); n != devices {
		t.Fatalf("%d connections for %d devices after two polls", n, devices)
	}
	t.Logf("%d devices: first poll (with handshakes) %v, second poll (persistent) %v; heap +%.1f MB (client+server in one process), goroutines %d",
		devices, first.Round(time.Millisecond), second.Round(time.Millisecond),
		float64(after.HeapAlloc-before.HeapAlloc)/1e6, runtime.NumGoroutine())
}

func TestSentCommandIsNeverRepeatedAfterADrop(t *testing.T) {
	r := startFakeRouter(t, newSigner(t))
	c := client(r, "")
	defer c.Close()
	if _, err := c.Run(ctxT(t, 5*time.Second), "die"); err == nil {
		t.Fatal("a command cut off mid-way reported success")
	}
	if n := r.dieExecs.Load(); n != 1 {
		t.Fatalf("the command reached the router %d times, want exactly 1", n)
	}
	if out, err := c.Run(ctxT(t, 5*time.Second), "next"); err != nil || out != "out:next" {
		t.Fatalf("next command after the drop: %q %v", out, err)
	}
}

// RouterOS refuses overlapping SSH logins of different users (all fail;
// 7.24.4 on the CHR): logins to one router go one at a time — here five
// clients of different users log in to the same address at once, and no two
// password checks overlap. Another router is not held up by it.
func TestLoginsToOneRouterDoNotOverlap(t *testing.T) {
	r := startFakeRouter(t, newSigner(t))
	r.authDelay = 50 * time.Millisecond
	other := startFakeRouter(t, newSigner(t))
	other.authDelay = 300 * time.Millisecond
	var wg sync.WaitGroup
	errs := make(chan error, 6)
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			c := New(Config{Addr: r.addr(), User: fmt.Sprintf("user%d", i), Password: "secret"})
			defer c.Close()
			_, err := c.Run(ctxT(t, 10*time.Second), "ok")
			errs <- err
		}(i)
	}
	start := time.Now()
	wg.Add(1)
	go func() { // a slow login elsewhere must not delay the five
		defer wg.Done()
		// another host: its own slot (localhost, not 127.0.0.1 — the same machine here)
		_, port, _ := net.SplitHostPort(other.addr())
		c := New(Config{Addr: net.JoinHostPort("localhost", port), User: "x", Password: "secret"})
		defer c.Close()
		_, err := c.Run(ctxT(t, 10*time.Second), "ok")
		errs <- err
	}()
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if m := r.authMax.Load(); m != 1 {
		t.Fatalf("%d password checks overlapped on one router", m)
	}
	if time.Since(start) > 2*time.Second {
		t.Errorf("took %s", time.Since(start))
	}
}

// A write tries a refused login up to three times more, waiting longer each
// time (RouterOS refuses a login that overlaps another user's, and a loaded
// router turns logins away for a while); a wrong password is not tried a
// fifth time.
func TestRefusedLoginIsTriedAgain(t *testing.T) {
	r := startFakeRouter(t, newSigner(t))
	cfg := Config{Addr: r.addr(), User: "u", Password: "secret", RetryRefused: true, RetryAfter: 10 * time.Millisecond}
	attempts := func(c Config, ok bool) int32 {
		t.Helper()
		x := New(c)
		defer x.Close()
		before := r.auths.Load()
		_, err := x.Run(ctxT(t, 5*time.Second), "ok")
		if ok && err != nil {
			t.Fatalf("not logged in: %v", err)
		}
		if !ok && err == nil {
			t.Fatal("logged in")
		}
		return r.auths.Load() - before
	}
	// an account that never logged in on this router: a refusal may be a
	// wrong password — exactly one attempt (REVIEW R8)
	r.refuseNext.Store(1)
	if n := attempts(cfg, false); n != 1 {
		t.Fatalf("%d password attempts for an account not seen logging in, want 1", n)
	}
	// once it logged in, a refusal of the same account and password is a
	// refusal of an overlapping login: tried again
	attempts(cfg, true)
	r.refuseNext.Store(3)
	if n := attempts(cfg, true); n != 4 {
		t.Fatalf("%d attempts, want 4 (three retries)", n)
	}
	// a wrong password for the same user: one attempt, never four
	wrong := cfg
	wrong.Password = "wrong"
	if n := attempts(wrong, false); n != 1 {
		t.Fatalf("%d password attempts for a wrong password, want 1", n)
	}
	// the password changed on the router: four attempts once, then it is
	// no longer known good — one attempt
	r.refuseNext.Store(100)
	if n := attempts(cfg, false); n != 4 {
		t.Fatalf("%d attempts, want 4", n)
	}
	if n := attempts(cfg, false); n != 1 {
		t.Fatalf("%d attempts after the retries failed, want 1", n)
	}
	r.refuseNext.Store(0)
	attempts(cfg, true)
	r.refuseNext.Store(1)
	polling := cfg
	polling.RetryRefused = false // the poller: no retry, the next poll is the retry
	if n := attempts(polling, false); n != 1 {
		t.Fatalf("retried without RetryRefused: %d attempts", n)
	}
}

// A REST request may log in too: on one router it never runs beside an SSH
// login (RouterOS refuses overlapping logins of different users).
func TestRESTAndSSHLoginsToOneRouterDoNotOverlap(t *testing.T) {
	r := startFakeRouter(t, newSigner(t))
	r.authDelay = 150 * time.Millisecond
	var overlaps, served atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		served.Add(1)
		for i := 0; i < 4; i++ { // a login of the SSH side must not start meanwhile
			if r.authNow.Load() > 0 {
				overlaps.Add(1)
			}
			time.Sleep(10 * time.Millisecond)
		}
		w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(2)
		go func(i int) {
			defer wg.Done()
			c := New(Config{Addr: r.addr(), User: fmt.Sprintf("user%d", i), Password: "secret"})
			defer c.Close()
			if _, err := c.Run(ctxT(t, 20*time.Second), "ok"); err != nil {
				t.Error(err)
			}
		}(i)
		go func() {
			defer wg.Done()
			rest := NewREST(RESTConfig{BaseURL: srv.URL + "/rest", User: "ro", Password: "x"})
			for j := 0; j < 5; j++ {
				var v map[string]any
				if err := rest.Get(ctxT(t, 20*time.Second), "/system/resource", &v); err != nil {
					t.Error(err)
				}
			}
		}()
	}
	wg.Wait()
	if served.Load() != 20 {
		t.Fatalf("%d REST requests served", served.Load())
	}
	if n := overlaps.Load(); n != 0 {
		t.Fatalf("a REST request ran beside an SSH login %d times", n)
	}
}

// RouterOS 7.24.4 closes an SSH connection on a keep-alive request: the
// persistent session never sends one (TCP keep-alive instead) and stays one
// login.
func TestNoSSHKeepAliveRequests(t *testing.T) {
	r := startFakeRouter(t, newSigner(t))
	c := New(Config{Addr: r.addr(), User: "u", Password: "secret", KeepAlive: 20 * time.Millisecond})
	defer c.Close()
	for i := 0; i < 3; i++ {
		if _, err := c.Run(ctxT(t, 5*time.Second), "ok"); err != nil {
			t.Fatal(err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if n := r.globalReqs.Load(); n != 0 {
		t.Fatalf("%d SSH global requests sent", n)
	}
	if c.Dials() != 1 {
		t.Fatalf("%d logins for one persistent session", c.Dials())
	}
}

// the tests log in to fake routers on one address without the gaps of a real
// RouterOS; TestLoginsToOneRouterAreSpaced sets its own
func init() { loginGapOther, loginGapSame, loginGapRefused, loginGapBusy = 0, 0, 0, 0 }

// RouterOS turns away SSH logins that follow each other quickly, two
// accounts in turn above all (measured on a CHR, see loginGapOther): a login
// waits for the gap after the last one to the same router — longer after
// another account's — and not at all for another router's.
func TestLoginsToOneRouterAreSpaced(t *testing.T) {
	loginGapOther, loginGapSame = 400*time.Millisecond, 100*time.Millisecond
	t.Cleanup(func() { loginGapOther, loginGapSame = 0, 0 })
	r := startFakeRouter(t, newSigner(t))
	other := startFakeRouter(t, newSigner(t))
	login := func(addr, user string) time.Duration {
		t.Helper()
		start := time.Now()
		c := New(Config{Addr: addr, User: user, Password: "secret"})
		defer c.Close()
		if _, err := c.Run(ctxT(t, 5*time.Second), "ok"); err != nil {
			t.Fatal(err)
		}
		return time.Since(start)
	}
	login(r.addr(), "poll")
	if d := login(r.addr(), "write"); d < 350*time.Millisecond {
		t.Errorf("another account logged in %s after the last login", d)
	}
	if d := login(r.addr(), "write"); d < 80*time.Millisecond || d > 350*time.Millisecond {
		t.Errorf("the same account logged in %s after its last login, want about 100 ms", d)
	}
	_, port, _ := net.SplitHostPort(other.addr())
	if d := login(net.JoinHostPort("localhost", port), "poll"); d > 300*time.Millisecond { // another account's: 400 ms, had it waited
		t.Errorf("a login to another router waited %s", d)
	}
	// a login that gives up while waiting leaves the turn to the next one
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	c := New(Config{Addr: r.addr(), User: "poll", Password: "secret"})
	defer c.Close()
	if _, err := c.Run(ctx, "ok"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("a login past its deadline: %v", err)
	}
	if d := login(r.addr(), "poll"); d > time.Second {
		t.Errorf("the next login waited %s", d)
	}
}

// RouterOS 7.25.3 goes on refusing while somebody keeps knocking: after a
// refusal every account waits, and many logins within a minute are spread out.
func TestNobodyKnocksSoonAfterARefusal(t *testing.T) {
	loginGapRefused, loginGapBusy = 400*time.Millisecond, 200*time.Millisecond
	t.Cleanup(func() { loginGapRefused, loginGapBusy = 0, 0 })
	r := startFakeRouter(t, newSigner(t))
	login := func(user string) (time.Duration, error) {
		start := time.Now()
		c := New(Config{Addr: r.addr(), User: user, Password: "secret"})
		defer c.Close()
		_, err := c.Run(ctxT(t, 5*time.Second), "ok")
		return time.Since(start), err
	}
	r.refuseNext.Store(1)
	if _, err := login("poll"); !isRefused(err) {
		t.Fatalf("not refused: %v", err)
	}
	if d, err := login("write"); err != nil || d < 350*time.Millisecond {
		t.Errorf("after a refusal another account logged in after %s (%v)", d, err)
	}
	for n := 2; n < loginBurst; n++ {
		if d, err := login("write"); err != nil || d > 180*time.Millisecond {
			t.Errorf("login %d of a minute waited %s (%v)", n+1, d, err)
		}
	}
	if d, err := login("write"); err != nil || d < 180*time.Millisecond {
		t.Errorf("after %d logins within a minute the next one waited only %s (%v)", loginBurst, d, err)
	}
}

// Audit D9: a router (or whatever answers at its address) that sends without
// end does not fill the server's memory; the next command logs in again.
func TestEndlessAnswerIsGivenUp(t *testing.T) {
	r := startFakeRouter(t, newSigner(t))
	c := client(r, "")
	defer c.Close()
	out, err := c.Run(ctxT(t, 30*time.Second), "flood")
	if !errors.Is(err, ErrAnswerTooLong) || out != "" {
		t.Fatalf("endless answer: %d bytes, %v", len(out), err)
	}
	if sent := r.flooded.Load(); sent > 2*maxAnswer {
		t.Errorf("the router could send %d MB", sent>>20)
	}
	if out, err := c.Run(ctxT(t, 15*time.Second), "after"); err != nil || out != "out:after" {
		t.Fatalf("next command: %q %v", out, err)
	}
}
