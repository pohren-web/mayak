package routeros

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// selfSigned: a certificate like the one RouterOS generates for www-ssl.
func selfSigned(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "router"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"localhost"}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// restRouter answers /rest/system/resource for lab/lab-pass and counts the
// requests that reached it (and so carried the credentials).
type restRouter struct {
	*httptest.Server
	requests atomic.Int32
}

func startRESTRouter(t *testing.T, cert tls.Certificate) *restRouter {
	t.Helper()
	r := &restRouter{}
	r.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.requests.Add(1)
		if u, p, _ := req.BasicAuth(); u != "lab" || p != "lab-pass" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"version":"7.24.4 (stable)","cpu-load":"3"}`))
	}))
	r.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	r.StartTLS()
	t.Cleanup(r.Close)
	return r
}

func TestRESTCertificatePinnedOnFirstUseAndChangeStopsBeforeCredentials(t *testing.T) {
	cert1 := selfSigned(t)
	r1 := startRESTRouter(t, cert1)
	var pinned string
	c := NewREST(RESTConfig{BaseURL: r1.URL + "/rest", User: "lab", Password: "lab-pass", OnFirstUse: func(fp string) { pinned = fp }})
	var res map[string]string
	if err := c.Get(ctxT(t, 5*time.Second), "/system/resource", &res); err != nil {
		t.Fatal(err)
	}
	c.Close()
	if want := CertFingerprint(cert1.Certificate[0]); pinned != want {
		t.Fatalf("pinned %q, want %q", pinned, want)
	}
	if res["version"] != "7.24.4 (stable)" {
		t.Fatalf("answer %v", res)
	}

	// The pinned certificate is accepted again without a new first use.
	again := NewREST(RESTConfig{BaseURL: r1.URL + "/rest", User: "lab", Password: "lab-pass", PinnedCert: pinned,
		OnFirstUse: func(string) { t.Fatal("first use with a pin") }})
	if err := again.Get(ctxT(t, 5*time.Second), "/system/resource", &res); err != nil {
		t.Fatal(err)
	}
	again.Close()

	// Another machine answers with a different certificate.
	cert2 := selfSigned(t)
	r2 := startRESTRouter(t, cert2)
	impostor := NewREST(RESTConfig{BaseURL: r2.URL + "/rest", User: "lab", Password: "lab-pass", PinnedCert: pinned})
	defer impostor.Close()
	err := impostor.Get(ctxT(t, 5*time.Second), "/system/resource", &res)
	var changed *IdentityChangedError
	if !errors.Is(err, ErrCertChanged) || !errors.As(err, &changed) {
		t.Fatalf("want ErrCertChanged, got %v", err)
	}
	if want := CertFingerprint(cert2.Certificate[0]); changed.Presented != want || changed.Pinned != pinned {
		t.Fatalf("error names pinned %q / presented %q, want %q / %q", changed.Pinned, changed.Presented, pinned, want)
	}
	if n := r2.requests.Load(); n != 0 {
		t.Fatalf("%d requests (with the credentials) reached a server with a changed certificate", n)
	}
}

func TestRESTWrongPasswordIsAuthFailed(t *testing.T) {
	r := startRESTRouter(t, selfSigned(t))
	c := NewREST(RESTConfig{BaseURL: r.URL + "/rest", User: "lab", Password: "wrong"})
	defer c.Close()
	var res map[string]string
	if err := c.Get(ctxT(t, 5*time.Second), "/system/resource", &res); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("want ErrAuthFailed, got %v", err)
	}
}

func TestRESTMonitorPostsOnlyToMonitorPaths(t *testing.T) {
	var method, path, body string
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		b, _ := io.ReadAll(req.Body)
		method, path, body = req.Method, req.URL.Path, string(b)
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`[{"name":"sfp1","sfp-module-present":"true","sfp-rx-power":"-3.5"}]`))
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{selfSigned(t)}}
	srv.StartTLS()
	defer srv.Close()
	c := NewREST(RESTConfig{BaseURL: srv.URL + "/rest", User: "lab", Password: "lab-pass"})
	defer c.Close()
	var out []Record
	if err := c.Monitor(ctxT(t, 5*time.Second), "/interface/ethernet/monitor", "*2,*3", &out); err != nil {
		t.Fatal(err)
	}
	if method != http.MethodPost || path != "/rest/interface/ethernet/monitor" || body != `{"numbers":"*2,*3","once":""}` {
		t.Fatalf("%s %s %s", method, path, body)
	}
	if len(out) != 1 || out[0]["sfp-rx-power"] != "-3.5" {
		t.Fatalf("%v", out)
	}
	for _, p := range []string{"/system/reboot", "/interface/ethernet/set", "/interface/ethernet/monitor?x=1", "/ip/address/add"} {
		method = ""
		if err := c.Monitor(ctxT(t, 5*time.Second), p, "*1", &out); !errors.Is(err, ErrNotMonitor) || method != "" {
			t.Fatalf("%s: %v (reached the router: %q)", p, err, method)
		}
	}
}

// Audit D10: a redirect is not followed, so the password never goes to
// another address; it is an error, not an empty answer.
func TestRESTDoesNotFollowRedirects(t *testing.T) {
	other := startRESTRouter(t, selfSigned(t))
	var asked atomic.Int32
	r := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		asked.Add(1)
		http.Redirect(w, req, other.URL+req.URL.Path, http.StatusTemporaryRedirect)
	}))
	r.TLS = &tls.Config{Certificates: []tls.Certificate{selfSigned(t)}}
	r.StartTLS()
	defer r.Close()
	c := NewREST(RESTConfig{BaseURL: r.URL + "/rest", User: "lab", Password: "lab-pass", Timeout: 5 * time.Second})
	defer c.Close()
	var dst map[string]any
	if err := c.Get(t.Context(), "/system/resource", &dst); !errors.Is(err, ErrRedirected) {
		t.Errorf("read: %v (%v)", err, dst)
	}
	if out, err := c.Execute(t.Context(), ":put ok"); !errors.Is(err, ErrRedirected) || out != "" {
		t.Errorf("command: %q %v", out, err)
	}
	if n := other.requests.Load(); n != 0 || asked.Load() != 2 {
		t.Errorf("the other address got %d requests, the first %d", n, asked.Load())
	}
}

// Writes audit W7: RouterOS gives a REST request up after 60 seconds while
// the command goes on. That is no refusal.
func TestExecuteUnfinishedIsNoRefusal(t *testing.T) {
	for body, want := range map[string]error{
		`500 {"detail":"action timed out - try again, if error continues contact MikroTik support and send a supout file (13)","error":500,"message":"Internal Server Error"}`: ErrUnfinished,
		`500 {"detail":"too many concurrent logins (6)","error":500,"message":"Internal Server Error"}`:                                                                        ErrRejected, // 7.25.3: not let in, nothing ran
		`400 {"detail":"Session closed","error":400,"message":"Bad Request"}`:                                                                                                  ErrUnfinished,
		`400 {"detail":"missing =script=","error":400,"message":"Bad Request"}`:                                                                                                ErrRejected,
	} {
		r := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			code, text, _ := strings.Cut(body, " ")
			w.WriteHeader(map[string]int{"500": 500, "400": 400}[code])
			w.Write([]byte(text))
		}))
		r.TLS = &tls.Config{Certificates: []tls.Certificate{selfSigned(t)}}
		r.StartTLS()
		c := NewREST(RESTConfig{BaseURL: r.URL + "/rest", User: "lab", Password: "lab-pass", Timeout: 5 * time.Second})
		_, err := c.Execute(t.Context(), ":delay 80s")
		if !errors.Is(err, want) || errors.Is(err, ErrUnfinished) == errors.Is(err, ErrRejected) {
			t.Errorf("%s: %v", body, err)
		}
		c.Close()
		r.Close()
	}
}
