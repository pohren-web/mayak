package api

// Which Host the web server answers to, and the Content-Security-Policy
// (attack review A9). A page that rebinds its own DNS name to 127.0.0.1 (or
// to the server's LAN address) talks to Mayak as its own origin: the
// browser's same-origin rules do not stop it, only the Host header tells.
// Answered: any IP address (a rebinding page has a name, never an address),
// localhost and *.localhost, this computer's name, the names of the HTTPS
// certificate, and ALLOWED_HOSTS. Anything else gets 421 before any handler.

import (
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
)

// hostName: of a Host header, without port, brackets and a final dot, lower
// case.
func hostName(hostport string) string {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	return strings.ToLower(strings.TrimSuffix(strings.Trim(host, "[]"), "."))
}

func (s *Server) hostAllowed(hostport string) bool {
	if hostport == "" { // HTTP/1.0 without Host: not a browser
		return true
	}
	host := hostName(hostport)
	if _, err := netip.ParseAddr(host); err == nil {
		return true
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	if me, err := os.Hostname(); err == nil && host == strings.ToLower(me) {
		return true
	}
	for _, a := range s.Cfg.AllowedHosts {
		if a == "*" || a == host || strings.HasPrefix(a, ".") && strings.HasSuffix(host, a) {
			return true
		}
	}
	if s.TLS != nil {
		for _, n := range s.TLS.Names() {
			if n == host || strings.HasPrefix(n, "*.") && strings.HasSuffix(host, n[1:]) && !strings.Contains(strings.TrimSuffix(host, n[1:]), ".") {
				return true
			}
		}
	}
	return false
}

// refuseHost answers a request for a host the server does not serve.
func refuseHost(w http.ResponseWriter, r *http.Request) {
	msg := "this server does not answer to the host name " + hostName(r.Host) +
		": open it by its IP address, or add the name to ALLOWED_HOSTS (--allowed-hosts)"
	if r.URL.Path == "/api" || strings.HasPrefix(r.URL.Path, "/api/") {
		writeError(w, http.StatusMisdirectedRequest, msg)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusMisdirectedRequest)
	w.Write([]byte(msg + "\n"))
}

// contentPolicy: scripts, styles and requests from this server only; no
// inline script or style attribute (the UI builds the DOM with el(), styles
// through the CSSOM); images also as data: (the 2FA QR code). 'self' covers
// the WebSocket of the same host (CSP 3; every current browser).
const contentPolicy = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; " +
	"object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
