package routeros

// REST API client (/rest, RouterOS 7) with the server certificate pinned on
// first use (REVIEW SEC-5). RouterOS ships self-signed certificates, so the
// chain is not verified; the pin is what makes the connection trustworthy.
// A different certificate aborts the TLS handshake — before the request, and
// so before the credentials, is sent.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// ErrCertChanged: the device presents a different TLS certificate than the pinned one.
var ErrCertChanged = errors.New("TLS certificate changed")

// ErrAuthFailed: the device refused the credentials.
var ErrAuthFailed = errors.New("unable to authenticate")

// IdentityChangedError says what was pinned and what the device presented;
// errors.Is(err, ErrHostKeyChanged or ErrCertChanged) holds for it.
type IdentityChangedError struct {
	Kind              error // ErrHostKeyChanged or ErrCertChanged
	Pinned, Presented string
}

func (e *IdentityChangedError) Error() string {
	return fmt.Sprintf("%v: pinned %s, device presents %s", e.Kind, e.Pinned, e.Presented)
}
func (e *IdentityChangedError) Unwrap() error { return e.Kind }

// CertFingerprint: SHA-256 of the DER certificate, lowercase hex — the form
// RouterOS shows as `fingerprint` in /certificate print.
func CertFingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

type RESTConfig struct {
	BaseURL    string // https://host:port/rest
	User       string
	Password   string
	PinnedCert string                   // "" = trust on first use
	OnFirstUse func(fingerprint string) // persist the pin
	Timeout    time.Duration            // per request, default 10 s
}

// REST keeps one HTTP client (and its connections) per device.
type REST struct {
	cfg  RESTConfig
	http *http.Client
	mu   sync.Mutex
	pin  string
	host string // the router, for its login slot (shared with SSH)
}

func NewREST(cfg RESTConfig) *REST {
	if cfg.Timeout == 0 {
		cfg.Timeout = 10 * time.Second
	}
	r := &REST{cfg: cfg, pin: cfg.PinnedCert}
	if u, err := url.Parse(cfg.BaseURL); err == nil {
		r.host = u.Hostname()
	}
	// Never follow a redirect: RouterOS sends none, and the next address would
	// get the router's password without its pinned certificate (audit D10)
	r.http = &http.Client{Timeout: cfg.Timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true, //nolint:gosec // self-signed by design; the pin below replaces chain checks
			VerifyConnection:   r.verify,
		},
		IdleConnTimeout:     90 * time.Second,
		MaxIdleConnsPerHost: 1,
	}}
	return r
}

func (r *REST) verify(cs tls.ConnectionState) error {
	if len(cs.PeerCertificates) == 0 {
		return errors.New("the device sent no TLS certificate")
	}
	fp := CertFingerprint(cs.PeerCertificates[0].Raw)
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.pin == "" {
		r.pin = fp
		if r.cfg.OnFirstUse != nil {
			r.cfg.OnFirstUse(fp)
		}
		return nil
	}
	if fp != r.pin {
		return &IdentityChangedError{Kind: ErrCertChanged, Pinned: r.pin, Presented: fp}
	}
	return nil
}

// Get decodes the JSON answer of GET BaseURL+path into dst.
func (r *REST) Get(ctx context.Context, path string, dst any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.cfg.BaseURL+path, nil)
	if err != nil {
		return err
	}
	return r.do(ctx, req, dst)
}

// ErrNotMonitor: Monitor was asked for a path that is not a monitor command.
var ErrNotMonitor = errors.New("REST Monitor: only a .../monitor path")

// Monitor runs a RouterOS monitor command once (POST BaseURL+path with
// "numbers" and "once") and decodes its answer into dst. It is the only
// POST of this client and takes nothing but a path ending in "/monitor":
// a monitor reads; every write to a router goes its own way (ADR-0005).
func (r *REST) Monitor(ctx context.Context, path, numbers string, dst any) error {
	if !strings.HasSuffix(path, "/monitor") || strings.ContainsAny(path, "?#") {
		return ErrNotMonitor
	}
	body, err := json.Marshal(map[string]string{"numbers": numbers, "once": ""})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.cfg.BaseURL+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	return r.do(ctx, req, dst)
}

func (r *REST) do(ctx context.Context, req *http.Request, dst any) error {
	req.SetBasicAuth(r.cfg.User, r.cfg.Password)
	req.Header.Set("Accept", "application/json")
	release, err := holdLogin(ctx, r.host) // a request may log in: never beside another user's login
	if err != nil {
		return err
	}
	defer release()
	resp, err := r.http.Do(req)
	if err != nil {
		var changed *IdentityChangedError
		if errors.As(err, &changed) {
			return changed // not wrapped in the URL error: the caller reports it as is
		}
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized {
		io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		return ErrAuthFailed
	}
	if redirected(resp) {
		return ErrRedirected
	}
	NoteLogin(r.host, r.cfg.User) // authenticated: anything but 401
	if resp.StatusCode >= 400 {
		io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		return StatusError(resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	return json.NewDecoder(strings.NewReader(Text(string(body)))).Decode(dst)
}

// ErrRedirected: the answer sends to another address. It is not RouterOS that
// answers there, or something stands in between.
// StatusError: the router answered a request with this HTTP status.
type StatusError int

func (e StatusError) Error() string { return fmt.Sprintf("HTTP %d", int(e)) }

var ErrRedirected = errors.New("the router's REST address answers with a redirect: not followed (is it www-ssl of RouterOS?)")

func redirected(resp *http.Response) bool {
	return resp.StatusCode >= 300 && resp.StatusCode < 400
}

// Close drops the idle connections.
func (r *REST) Close() { r.http.CloseIdleConnections() }
