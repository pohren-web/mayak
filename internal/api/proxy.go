package api

// Behind a reverse proxy (SPEC M15, queue 28): only a peer listed in
// TRUSTED_PROXIES may say, in X-Forwarded-For / -Proto / -Host, who the
// client is, whether the browser used HTTPS and which host name it used.
// From anybody else those headers are ignored: believing them would let any
// client pick the address the login throttle and the activity log see.

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"strings"

	"mayak/internal/fleet"
)

type httpsKey struct{}

// isHTTPS: the browser's connection is HTTPS — to Mayak itself, or to a
// trusted proxy that said so.
func isHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	v, _ := r.Context().Value(httpsKey{}).(bool)
	return v
}

func (s *Server) trusted(a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range s.Cfg.TrustedProxies {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// lastValue: the last of a header's comma-separated values (the one the
// nearest proxy wrote).
func lastValue(h http.Header, name string) string {
	vals := h.Values(name)
	if len(vals) == 0 {
		return ""
	}
	parts := strings.Split(vals[len(vals)-1], ",")
	return strings.TrimSpace(parts[len(parts)-1])
}

// forwarded returns the request as the client made it when it came through
// a trusted proxy, and the request with the client's address and browser in
// its context for the activity log (queue 29) either way.
func (s *Server) forwarded(r *http.Request) *http.Request {
	ctx := r.Context()
	if len(s.Cfg.TrustedProxies) > 0 {
		if peer, err := netip.ParseAddr(clientIP(r)); err == nil && s.trusted(peer) {
			r = r.Clone(ctx)
			// the client: the first address from the right that is not a proxy of ours
			var hops []string
			for _, v := range r.Header.Values("X-Forwarded-For") {
				hops = append(hops, strings.Split(v, ",")...)
			}
			for i := len(hops) - 1; i >= 0; i-- {
				a, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
				if err != nil {
					break // a garbled hop: stop at the last good one
				}
				r.RemoteAddr = net.JoinHostPort(a.Unmap().String(), "0")
				if !s.trusted(a) {
					break
				}
			}
			if strings.EqualFold(lastValue(r.Header, "X-Forwarded-Proto"), "https") {
				ctx = context.WithValue(ctx, httpsKey{}, true)
			}
			if h := lastValue(r.Header, "X-Forwarded-Host"); h != "" {
				r.Host = h // the host check (A9) still applies to it
			}
		}
	}
	ctx = fleet.WithClient(ctx, clientIP(r), r.UserAgent())
	return r.WithContext(ctx)
}
