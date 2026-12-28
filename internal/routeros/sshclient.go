// Package routeros: the per-device SSH driver of ADR-0002 (spike).
//
// One persistent SSH connection per device; every command runs in its own
// exec channel on that connection (no login/logout per poll, REVIEW BUG-5);
// commands are serialised per device and each has a deadline; the host key
// is pinned on first use and a changed key stops the connection *before* the
// password is sent (REVIEW SEC-5).
package routeros

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"mayak/internal/guard"
)

// ErrHostKeyChanged: the device presents a different host key than the pinned one.
var ErrHostKeyChanged = errors.New("host key changed")

// IsCommandError: the command ran and RouterOS reported a failure (non-zero
// exit), as opposed to a connection or timeout problem.
func IsCommandError(err error) bool {
	var e *ssh.ExitError
	return errors.As(err, &e)
}

// Fingerprint in OpenSSH format (SHA256:base64, no padding).
func Fingerprint(k ssh.PublicKey) string {
	sum := sha256.Sum256(k.Marshal())
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

type Config struct {
	Addr        string
	User        string
	Password    string
	Key         ssh.Signer               // signs in instead of the password, which is never sent then (queue 118)
	PinnedKey   string                   // "" = trust on first use
	OnFirstUse  func(fingerprint string) // persist the pin
	DialTimeout time.Duration            // default 8 s
	// KeepAlive: the TCP keep-alive period of the connection (0 = Go's
	// default, 15 s). Never an SSH keep-alive request: RouterOS 7.24.4 closes
	// the connection on "keepalive@openssh.com" — a persistent session sending
	// one every 30 s logged in again every 30 s (seen on a CHR, REVIEW TEST-1).
	KeepAlive time.Duration
	// RetryRefused: a refused login is tried up to three times more, after
	// RetryAfter (default 2 s), twice that, and four times that - or after
	// loginGapRefused, when that is longer. RouterOS
	// refuses a login that overlaps another user's — a person in Winbox,
	// say — and a loaded router (seen on an emulated CHR) turns logins away
	// for several seconds without logging a failure; a write does not fail
	// on that. RouterOS answers a wrong password the same way, so only an
	// account that logged in on this router with this very password within
	// knownGoodFor is tried again; any other refusal is one attempt (REVIEW
	// R8: four quick failures put Mayak on the router's own SSH
	// blacklist and count against our IDS).
	RetryRefused bool
	RetryAfter   time.Duration
}

type Client struct {
	cfg  Config
	cmd  chan struct{} // 1-slot semaphore: one command at a time per device
	mu   sync.Mutex
	conn *ssh.Client
	pin  string

	dials atomic.Int32 // successful logins, for tests and diagnostics
}

// Dials reports how many times the client has logged in (1 = one persistent session).
func (c *Client) Dials() int { return int(c.dials.Load()) }

func New(cfg Config) *Client {
	if cfg.DialTimeout == 0 {
		cfg.DialTimeout = 8 * time.Second
	}
	return &Client{cfg: cfg, cmd: make(chan struct{}, 1), pin: cfg.PinnedKey}
}

// Pin is the fingerprint of the host key this client accepts; "" = the first
// one it meets.
func (c *Client) Pin() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.pin
}

func (c *Client) hostKeyCallback(_ string, _ net.Addr, key ssh.PublicKey) error {
	fp := Fingerprint(key)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.pin == "" {
		c.pin = fp
		if c.cfg.OnFirstUse != nil {
			c.cfg.OnFirstUse(fp)
		}
		return nil
	}
	if fp != c.pin {
		return &IdentityChangedError{Kind: ErrHostKeyChanged, Pinned: c.pin, Presented: fp}
	}
	return nil
}

// RouterOS refuses SSH logins of different users that overlap in time: every
// one of them fails with "login failure" (RouterOS 7.24.4, seen on the CHR:
// the polling session reconnecting while a write logged in with its run-as
// account). A REST request authenticates too, now and then, and collides
// the same way (seen on the CHR: an SSH login refused in the second a REST
// request of another user logged in). One login at a time per router —
// its host, whatever the port: the polling session, a write, a backup, and
// every REST request; routers differ, so they do not wait for each other.
var logins sync.Map // host -> 1-slot semaphore

func loginSlot(addr string) chan struct{} {
	host := addr
	if h, _, err := net.SplitHostPort(addr); err == nil {
		host = h
	}
	v, _ := logins.LoadOrStore(strings.ToLower(host), make(chan struct{}, 1))
	return v.(chan struct{})
}

// holdLogin waits for the router's login slot; release frees it.
func holdLogin(ctx context.Context, addr string) (release func(), err error) {
	slot := loginSlot(addr)
	select {
	case slot <- struct{}{}:
		return func() { <-slot }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// RouterOS also turns SSH logins away when they follow each other quickly,
// two accounts in turn above all — never two at once, and still "login
// failure" for both in the router's log, then every login refused for some
// seconds. Measured on a CHR 7.24.4 (lab_login_probe_test.go, 2026-10-13),
// 20 logins one after another, each running a command and logging out: two
// accounts in turn with 0 to 2 s between them — 11 to 18 refused, the first
// by the 8th; with 4 s — none; one account without a pause — 3, from the
// 16th. A single pair of logins never failed. So the SSH logins to one router
// are spaced: loginGapOther after a login of another account, loginGapSame
// after one of the same. The polling session logs in once and is not held up;
// a write right after another write waits a second.
//
// RouterOS 7.25.3 (lab_refusals_test.go, 2026-12-22) counts one account's
// logins, too: 1 s apart the 13th was refused, 2 s apart the 19th, 3 s apart
// none of 25. And a try within 5 s of a refusal is refused again, without
// end; after 10 s the first one went through. A server that polls and retries
// kept itself out for minutes. So nobody knocks for loginGapRefused after a
// refusal, whatever the account, and after loginBurst logins within a minute
// they come loginGapBusy apart.
var (
	loginGapOther   = 4 * time.Second
	loginGapSame    = time.Second
	loginGapRefused = 10 * time.Second
	loginGapBusy    = 4 * time.Second
	loginBurst      = 8
)

type loginPace struct {
	turn chan struct{} // 1-slot: one SSH login of this router waits or logs in
	user string        // the account of the last login
	at   time.Time     // when it ended, refused or not
	no   bool          // it was refused
	last []time.Time   // the logins of the last minute
}

var paces sync.Map // host:port -> *loginPace

// paceLogin waits for this router's turn and for the gap after its last SSH
// login; done marks the end of this one.
func paceLogin(ctx context.Context, addr, user string) (done func(refused bool), err error) {
	// by address and port: behind one public address each forwarded port is a
	// router of its own, and none waits for the logins of another
	v, _ := paces.LoadOrStore(strings.ToLower(addr), &loginPace{turn: make(chan struct{}, 1)})
	p := v.(*loginPace)
	select {
	case p.turn <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	gap := loginGapOther
	if p.user == user {
		gap = loginGapSame
	}
	p.last = slices.DeleteFunc(p.last, func(at time.Time) bool { return time.Since(at) > time.Minute })
	if len(p.last) >= loginBurst {
		gap = max(gap, loginGapBusy)
	}
	if p.no {
		gap = max(gap, loginGapRefused)
	}
	if wait := gap - time.Since(p.at); !p.at.IsZero() && wait > 0 {
		select {
		case <-time.After(wait):
		case <-ctx.Done():
			<-p.turn
			return nil, ctx.Err()
		}
	}
	return func(refused bool) {
		p.user, p.at, p.no = user, time.Now(), refused
		p.last = append(p.last, p.at)
		<-p.turn
	}, nil
}

// isRefused: the router turned the account away (a wrong password reads the
// same).
func isRefused(err error) bool {
	return err != nil && strings.Contains(err.Error(), "unable to authenticate")
}

// connect returns the live connection, dialling once if there is none.
func (c *Client) connect(ctx context.Context) (*ssh.Client, error) {
	c.mu.Lock()
	conn := c.conn
	c.mu.Unlock()
	if conn != nil {
		return conn, nil
	}
	conn, err := c.login(ctx)
	wait := c.cfg.RetryAfter
	if wait == 0 {
		wait = 2 * time.Second
	}
	refused := func() bool { return isRefused(err) }
	if refused() && c.cfg.RetryRefused && knownGood(c.cfg) {
		for retry := 0; retry < 3 && refused(); retry++ {
			select {
			case <-time.After(wait):
			case <-ctx.Done():
				return nil, err
			}
			wait *= 2
			conn, err = c.login(ctx)
		}
		if refused() {
			forgetGood(c.cfg) // the password changed on the router: one attempt from now on
		}
	}
	return conn, err
}

// knownGoodFor: how long a login that went through makes a refusal of the
// same account and password worth retrying (REVIEW R8).
const knownGoodFor = 24 * time.Hour

// goodLogins: address + user + password (hashed with a key of this process
// only; never stored, never logged) -> when it last logged in.
var (
	goodLogins sync.Map
	goodKey    = func() []byte {
		k := make([]byte, 32)
		rand.Read(k) // never fails (Go 1.24+)
		return k
	}()
)

func goodLoginKey(cfg Config) string {
	m := hmac.New(sha256.New, goodKey)
	secret := cfg.Password
	if cfg.Key != nil {
		secret = "key " + ssh.FingerprintSHA256(cfg.Key.PublicKey())
	}
	m.Write([]byte(strings.ToLower(cfg.Addr) + "\x00" + cfg.User + "\x00" + secret))
	return string(m.Sum(nil))
}

func knownGood(cfg Config) bool {
	v, ok := goodLogins.Load(goodLoginKey(cfg))
	return ok && time.Since(v.(time.Time)) < knownGoodFor
}

func rememberGood(cfg Config) { goodLogins.Store(goodLoginKey(cfg), time.Now()) }
func forgetGood(cfg Config)   { goodLogins.Delete(goodLoginKey(cfg)) }

// login dials and authenticates, one login at a time per router address.
func (c *Client) login(ctx context.Context) (conn *ssh.Client, err error) {
	done, err := paceLogin(ctx, c.cfg.Addr, c.cfg.User)
	if err != nil {
		return nil, err
	}
	defer func() { done(isRefused(err)) }()
	release, err := holdLogin(ctx, c.cfg.Addr)
	if err != nil {
		return nil, err
	}
	defer release()
	d := net.Dialer{Timeout: c.cfg.DialTimeout, KeepAlive: c.cfg.KeepAlive}
	raw, err := d.DialContext(ctx, "tcp", c.cfg.Addr)
	if err != nil {
		return nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		raw.SetDeadline(dl)
	} else {
		raw.SetDeadline(time.Now().Add(c.cfg.DialTimeout))
	}
	how := ssh.Password(c.cfg.Password)
	if c.cfg.Key != nil {
		how = ssh.PublicKeys(c.cfg.Key)
	}
	sc, chans, reqs, err := ssh.NewClientConn(raw, c.cfg.Addr, &ssh.ClientConfig{
		User:            c.cfg.User,
		Auth:            []ssh.AuthMethod{how},
		HostKeyCallback: c.hostKeyCallback,
		Timeout:         c.cfg.DialTimeout,
	})
	if err != nil {
		raw.Close()
		return nil, err
	}
	raw.SetDeadline(time.Time{})
	rememberGood(c.cfg)
	NoteLogin(c.cfg.Addr, c.cfg.User)
	c.dials.Add(1)
	conn = ssh.NewClient(sc, chans, reqs)
	c.mu.Lock()
	c.conn = conn
	c.mu.Unlock()
	return conn, nil
}

// drop forgets a broken connection so the next command redials.
func (c *Client) drop(conn *ssh.Client) {
	c.mu.Lock()
	if c.conn == conn {
		c.conn = nil
	}
	c.mu.Unlock()
	conn.Close()
}

// Run executes one command in a new exec channel and returns stdout.
//
// Retry rule: a command is re-sent only when its channel could not even be
// opened (the connection was already dead, so the router never saw it). Once
// a command has been sent it is never repeated automatically — for writes a
// silent second run could apply a change twice. A command past its deadline
// is abandoned (channel closed) without killing the connection.
func (c *Client) Run(ctx context.Context, command string) (string, error) {
	select {
	case c.cmd <- struct{}{}:
		defer func() { <-c.cmd }()
	case <-ctx.Done():
		return "", ctx.Err()
	}
	for attempt := 0; ; attempt++ {
		conn, err := c.connect(ctx)
		if err != nil {
			return "", err
		}
		sess, err := openSession(ctx, conn)
		if err != nil {
			c.drop(conn) // not sent: safe to redial and try once more
			if attempt == 0 && ctx.Err() == nil {
				continue
			}
			return "", err
		}
		return c.exec(ctx, conn, sess, command)
	}
}

// openSession opens an exec channel, giving up at the deadline. Opening a
// channel waits for the router to confirm it, and on a connection that went
// silent (a router behind a dynamic address, a link that stalled) that wait
// lasted until the operating system gave up on the socket — minutes, with
// this device's one command slot held, so every read and poll of it failed
// with "did not answer". Past the deadline the caller drops the connection:
// the command was never sent, and the next one logs in again.
func openSession(ctx context.Context, conn *ssh.Client) (*ssh.Session, error) {
	type opened struct {
		sess *ssh.Session
		err  error
	}
	done := make(chan opened, 1)
	guard.Go("SSH channel", func() {
		o := opened{err: errors.New("the channel was not opened")}
		defer func() { done <- o }()
		o.sess, o.err = conn.NewSession()
	})
	select {
	case o := <-done:
		return o.sess, o.err
	case <-ctx.Done():
		guard.Go("SSH channel", func() { // the late answer, if any: close what it opened
			if o := <-done; o.sess != nil {
				o.sess.Close()
			}
		})
		return nil, fmt.Errorf("the router did not open a channel: %w", ctx.Err())
	}
}

// maxAnswer: the longest answer of one command. An export with a hundred
// thousand address list entries is about 10 MB; more than this is no answer
// of a router, and kept whole it would take the server's memory (audit D9).
const maxAnswer = 32 << 20

// ErrAnswerTooLong: the router sent more than maxAnswer. What the command did
// there is not known.
var ErrAnswerTooLong = fmt.Errorf("the router's answer is longer than %d MB: given up", maxAnswer>>20)

// answer keeps what the router prints, up to max bytes; full is closed when
// more comes, and the rest is refused.
type answer struct {
	buf  bytes.Buffer
	max  int
	full chan struct{}
	once *sync.Once
}

func (a *answer) Write(p []byte) (int, error) {
	if a.buf.Len()+len(p) > a.max {
		a.once.Do(func() { close(a.full) })
		return 0, ErrAnswerTooLong
	}
	return a.buf.Write(p)
}

func (c *Client) exec(ctx context.Context, conn *ssh.Client, sess *ssh.Session, command string) (string, error) {
	defer sess.Close()
	full, once := make(chan struct{}), &sync.Once{}
	stdout, stderr := answer{max: maxAnswer, full: full, once: once}, answer{max: 1 << 20, full: full, once: once}
	sess.Stdout, sess.Stderr = &stdout, &stderr
	done := make(chan error, 1)
	guard.Go("SSH command", func() {
		err := errors.New("the command broke off")
		defer func() { done <- err }()
		err = sess.Run(command)
	})
	select {
	case err := <-done:
		var exitErr *ssh.ExitError
		switch {
		case err == nil:
			return stdout.buf.String(), nil
		case errors.As(err, &exitErr):
			return stdout.buf.String(), fmt.Errorf("%s: %w: %s", command, err, stderr.buf.String())
		}
		if errors.Is(err, ErrAnswerTooLong) {
			c.drop(conn)
			return "", ErrAnswerTooLong
		}
		// Something else went wrong mid-command: the connection is not
		// trusted any more (asking it with a keep-alive request would close
		// it on RouterOS anyway); the next command logs in again.
		c.drop(conn)
		return stdout.buf.String(), fmt.Errorf("%s: %w", command, err)
	case <-full:
		c.drop(conn) // it may go on sending: nothing more is taken from it
		return "", ErrAnswerTooLong
	case <-ctx.Done():
		sess.Close()
		return "", ctx.Err()
	}
}

func (c *Client) Close() error {
	c.mu.Lock()
	conn := c.conn
	c.mu.Unlock()
	if conn != nil {
		c.drop(conn)
	}
	return nil
}
