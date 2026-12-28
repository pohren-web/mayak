package scan

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"hash/fnv"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode"
)

// Service: what answered at one port.
type Service struct {
	Kind     string `json:"kind"` // ssh, https, http
	Port     int    `json:"port"`
	RouterOS bool   `json:"routeros"`
	Detail   string `json:"detail,omitempty"` // the SSH greeting, the page title or the Server header
}

// Prober knocks at one address; it returns the services that answered.
type Prober interface {
	Probe(ctx context.Context, a netip.Addr, p Ports) []Service
}

// Live knocks over the network.
type Live struct {
	Timeout time.Duration // per connection; default 1.5 s
}

func (l Live) timeout() time.Duration {
	if l.Timeout > 0 {
		return l.Timeout
	}
	return 1500 * time.Millisecond
}

func (l Live) Probe(ctx context.Context, a netip.Addr, p Ports) []Service {
	var out []Service
	if p.SSH > 0 {
		if s, ok := l.ssh(ctx, netip.AddrPortFrom(a, uint16(p.SSH))); ok {
			out = append(out, s)
		}
	}
	if p.HTTPS > 0 {
		if s, ok := l.web(ctx, "https", netip.AddrPortFrom(a, uint16(p.HTTPS))); ok {
			out = append(out, s)
		}
	}
	if p.HTTP > 0 {
		if s, ok := l.web(ctx, "http", netip.AddrPortFrom(a, uint16(p.HTTP))); ok {
			out = append(out, s)
		}
	}
	return out
}

// ssh reads the server's greeting and hangs up: RouterOS says "SSH-2.0-ROSSSH".
// Nothing is sent, not even a greeting of ours.
func (l Live) ssh(ctx context.Context, ap netip.AddrPort) (Service, bool) {
	d := net.Dialer{Timeout: l.timeout()}
	c, err := d.DialContext(ctx, "tcp", ap.String())
	if err != nil {
		return Service{}, false
	}
	defer c.Close()
	s := Service{Kind: "ssh", Port: int(ap.Port())}
	_ = c.SetReadDeadline(time.Now().Add(2 * l.timeout()))
	line, err := bufio.NewReaderSize(io.LimitReader(c, 255), 255).ReadString('\n')
	if err != nil && line == "" {
		s.Detail = "no greeting"
		return s, true
	}
	line = printable(strings.TrimSpace(line))
	s.Detail = line
	s.RouterOS = strings.HasPrefix(line, "SSH-2.0-ROSSSH")
	return s, true
}

var titleRe = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

// web asks for "/" and reads at most 64 KiB: RouterOS (WebFig) names itself
// in the page. The certificate is not checked: nothing is sent but the GET.
func (l Live) web(ctx context.Context, scheme string, ap netip.AddrPort) (Service, bool) {
	var dialed atomic.Bool
	tr := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			c, err := (&net.Dialer{Timeout: l.timeout()}).DialContext(ctx, network, addr)
			if err == nil {
				dialed.Store(true)
			}
			return c, err
		},
		TLSClientConfig:        &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // recognition only, nothing secret is sent
		TLSHandshakeTimeout:    2 * l.timeout(),
		ResponseHeaderTimeout:  2 * l.timeout(),
		DisableKeepAlives:      true,
		MaxResponseHeaderBytes: 16 << 10,
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 4 * l.timeout(),
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, scheme+"://"+ap.String()+"/", nil)
	if err != nil {
		return Service{}, false
	}
	req.Header.Set("User-Agent", "Mayak-scan")
	s := Service{Kind: scheme, Port: int(ap.Port())}
	resp, err := client.Do(req)
	if err != nil {
		if !dialed.Load() {
			return Service{}, false
		}
		s.Detail = "no " + strings.ToUpper(scheme) + " answer"
		return s, true
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	server := resp.Header.Get("Server")
	title := ""
	if m := titleRe.FindSubmatch(body); m != nil {
		title = printable(strings.TrimSpace(string(m[1])))
	}
	low := strings.ToLower(string(body))
	s.RouterOS = strings.Contains(low, "routeros") || strings.Contains(strings.ToLower(server), "mikrotik")
	switch {
	case title != "":
		s.Detail = title
	case server != "":
		s.Detail = printable(server)
	default:
		s.Detail = strconv.Itoa(resp.StatusCode) + " " + http.StatusText(resp.StatusCode)
	}
	return s, true
}

func printable(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return -1
	}, s)
	if r := []rune(s); len(r) > 120 {
		s = string(r[:120])
	}
	return s
}

// Mock answers without contacting anything: a fixed choice per address, so
// a test knows what it gets. Addresses ending in 1-4, 10, 20, 30, 248, 249
// (those of the demo fleet) and one in five of the others are RouterOS;
// one in seven of the rest is some other web server; the others are silent.
type Mock struct {
	Delay time.Duration // per address, to show progress
}

func (m Mock) Probe(ctx context.Context, a netip.Addr, p Ports) []Service {
	if m.Delay > 0 {
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(m.Delay):
		}
	}
	h := fnv.New32a()
	_, _ = h.Write([]byte(a.String()))
	v := h.Sum32()
	last := a.AsSlice()[len(a.AsSlice())-1]
	var out []Service
	switch {
	case MockRouterOS(a):
		if p.SSH > 0 {
			out = append(out, Service{Kind: "ssh", Port: p.SSH, RouterOS: true, Detail: "SSH-2.0-ROSSSH"})
		}
		if p.HTTP > 0 && v%2 == 0 {
			out = append(out, Service{Kind: "http", Port: p.HTTP, RouterOS: true, Detail: "RouterOS router configuration page"})
		}
		if p.HTTPS > 0 && last%2 == 0 {
			out = append(out, Service{Kind: "https", Port: p.HTTPS, RouterOS: true, Detail: "RouterOS router configuration page"})
		}
	case v%7 == 0:
		if p.HTTP > 0 {
			out = append(out, Service{Kind: "http", Port: p.HTTP, Detail: "nginx"})
		}
		if p.SSH > 0 && v%3 == 0 {
			out = append(out, Service{Kind: "ssh", Port: p.SSH, Detail: "SSH-2.0-OpenSSH_9.6"})
		}
	}
	return out
}

// MockRouterOS: the addresses the mock calls RouterOS.
func MockRouterOS(a netip.Addr) bool {
	b := a.AsSlice()
	switch b[len(b)-1] {
	case 1, 2, 3, 4, 10, 20, 30, 248, 249:
		return true
	}
	h := fnv.New32a()
	_, _ = h.Write([]byte(a.String()))
	return h.Sum32()%5 == 0
}

var errBusy = errors.New("a scan is already running")
