package notify

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"mayak/internal/fleet"
)

// Formats a webhook can have.
var Formats = []string{"json", "ntfy", "discord", "custom"}

// Methods a custom webhook can use.
var Methods = []string{"POST", "PUT", "PATCH", "GET"}

// Placeholders of a custom body and address.
var Placeholders = []string{"event", "summary", "time", "device.id", "device.name", "device.host", "device.siteName", "device.tags", "device.status"}

var placeholderRe = regexp.MustCompile(`\{\{\s*([A-Za-z.]+)\s*\}\}`)

// CheckTemplate: every placeholder is one of Placeholders (a typo is
// refused when saved, not found at 3 am).
func CheckTemplate(s string) error {
	for _, m := range placeholderRe.FindAllStringSubmatch(s, -1) {
		known := false
		for _, p := range Placeholders {
			known = known || p == m[1]
		}
		if !known {
			return fmt.Errorf("unknown placeholder {{%s}} (known: %s)", m[1], strings.Join(Placeholders, ", "))
		}
	}
	return nil
}

// CheckURL: http or https to a host; not a link-local address (a cloud's
// metadata service lives there). Returns the hint the list shows.
func CheckURL(raw string) (string, error) {
	u, err := url.Parse(raw)
	switch {
	case err != nil:
		return "", errors.New("not an address")
	case u.Scheme != "http" && u.Scheme != "https":
		return "", errors.New("http:// or https:// only")
	case u.Hostname() == "":
		return "", errors.New("no host")
	}
	if addr, err := netip.ParseAddr(u.Hostname()); err == nil && forbidden(addr) {
		return "", errors.New("a link-local, multicast or unspecified address is refused")
	}
	hint := u.Scheme + "://" + u.Host
	if strings.Trim(u.EscapedPath(), "/") != "" || u.RawQuery != "" {
		hint += "/…"
	}
	return hint, nil
}

func forbidden(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsInterfaceLocalMulticast() || a.IsMulticast() || a.IsUnspecified()
}

// Guarded: the HTTP client of the deliveries — no proxy from the
// environment, no redirects followed, and no connection to a forbidden
// address whatever a name resolves to at the time.
func Guarded() *http.Client {
	d := &net.Dialer{Timeout: 10 * time.Second, Control: func(_, address string, _ syscall.RawConn) error {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return err
		}
		if a, err := netip.ParseAddr(host); err != nil || forbidden(a) {
			return fmt.Errorf("webhook address %s refused: link-local, multicast or unspecified", host)
		}
		return nil
	}}
	return &http.Client{
		Transport:     &http.Transport{DialContext: d.DialContext, TLSHandshakeTimeout: 10 * time.Second, MaxIdleConns: 10, IdleConnTimeout: time.Minute},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// payload: the JSON format, and what the others are made of.
type payload struct {
	Event   string             `json:"event"`
	Time    string             `json:"time"`
	Summary string             `json:"summary"`
	Device  *fleet.EventDevice `json:"device,omitempty"`
	Data    map[string]any     `json:"data,omitempty"`
}

// Request builds the request of one event for one webhook.
func Request(w *fleet.WebhookSend, ev Event, dev *fleet.EventDevice, version string) (*http.Request, error) {
	p := payload{Event: ev.Type, Time: ev.At.UTC().Format(time.RFC3339), Summary: ev.Summary, Device: dev, Data: ev.Data}
	if w.NoAddresses {
		p = withoutAddresses(p)
		dev = p.Device
	}
	method, target, contentType := "POST", w.URL, "application/json"
	var body []byte
	headers := map[string]string{}
	switch w.Format {
	case "json":
		body, _ = json.Marshal(p)
	case "ntfy":
		contentType = "text/plain; charset=utf-8"
		body = []byte(p.Summary)
		headers["X-Title"] = headerText(say(w.Lang, "Mayak", "Маяк", "Маяк") + ": " + title(w.Lang, ev.Type))
		headers["X-Tags"] = ev.Type
		if ev.Type == "device.offline" || ev.Type == "device.not-accessible" || ev.Type == "device.still-offline" || ev.Type == "backup.failed" || ev.Type == "mayak.copy-failed" || ev.Type == "metric.exceeded" || ev.Type == "bgp.down" || ev.Type == "device.flagged" || ev.Type == "uplink.down" || ev.Type == "address.second" || ev.Type == "address.second-down" || ev.Type == "lte.limit" || ev.Type == "auth.failed" || slowerSpeed(ev) {
			headers["X-Priority"] = "4"
		}
	case "discord":
		embed := map[string]any{"title": title(w.Lang, ev.Type), "description": p.Summary, "timestamp": p.Time, "color": color(ev.Type)}
		if dev != nil {
			fields := []map[string]any{{"name": say(w.Lang, "Router", "Роутер", "Роутер"), "value": dev.Name, "inline": true}}
			if dev.Host != "" {
				fields = append(fields, map[string]any{"name": say(w.Lang, "Host", "Адрес", "Адреса"), "value": dev.Host, "inline": true})
			}
			if dev.SiteName != "" {
				fields = append(fields, map[string]any{"name": say(w.Lang, "Site", "Сайт", "Сайт"), "value": dev.SiteName, "inline": true})
			}
			embed["fields"] = fields
		}
		body, _ = json.Marshal(map[string]any{"username": "Mayak", "embeds": []any{embed}})
	case "custom":
		method = w.Method
		contentType = ""
		for k, v := range w.Headers {
			if strings.EqualFold(k, "Content-Type") {
				contentType = v
			}
		}
		target = fill(w.URL, p, func(s string) string { return strings.ReplaceAll(url.QueryEscape(s), "+", "%20") })
		if method != "GET" {
			body = []byte(fill(w.BodyTemplate, p, escaper(contentType)))
		}
		for k, v := range w.Headers {
			headers[k] = v
		}
	default:
		return nil, fmt.Errorf("unknown format %q", w.Format)
	}
	req, err := http.NewRequest(method, target, bytes.NewReader(body))
	if err != nil {
		return nil, errors.New("the address does not make a request")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if contentType != "" && len(body) > 0 {
		req.Header.Set("Content-Type", contentType)
	}
	req.Header.Set("User-Agent", "Mayak/"+version)
	req.Header.Set("X-Mayak-Event", ev.Type)
	if w.Secret != "" {
		req.Header.Set("X-Mayak-Signature", Sign(w.Secret, body))
	}
	return req, nil
}

// Sign: "sha256=" and the hex HMAC-SHA256 of the body with the secret.
func Sign(secret string, body []byte) string {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write(body)
	return "sha256=" + hex.EncodeToString(m.Sum(nil))
}

// fill replaces the placeholders, each value escaped for where it goes.
func fill(tpl string, p payload, esc func(string) string) string {
	values := map[string]string{"event": p.Event, "summary": p.Summary, "time": p.Time}
	if d := p.Device; d != nil {
		values["device.id"] = strconv.FormatInt(d.ID, 10)
		values["device.name"], values["device.host"], values["device.siteName"] = d.Name, d.Host, d.SiteName
		values["device.tags"], values["device.status"] = strings.Join(d.Tags, ","), d.Status
	}
	return placeholderRe.ReplaceAllStringFunc(tpl, func(m string) string {
		return esc(values[placeholderRe.FindStringSubmatch(m)[1]])
	})
}

// escaper: a value inside a JSON string, a form field, or as it is.
func escaper(contentType string) func(string) string {
	ct := strings.ToLower(contentType)
	switch {
	case strings.Contains(ct, "json"):
		return func(s string) string {
			b, _ := json.Marshal(s)
			return string(b[1 : len(b)-1])
		}
	case strings.Contains(ct, "x-www-form-urlencoded"):
		return url.QueryEscape
	}
	return func(s string) string { return s }
}

// headerText: a header carries ASCII only; other letters go as RFC 2047
// words, which ntfy decodes.
func headerText(s string) string { return mime.BEncoding.Encode("utf-8", s) }

func color(event string) int {
	switch event {
	case "device.offline", "device.not-accessible", "device.still-offline":
		return 0xf85149
	case "device.online":
		return 0x3fb950
	case "device.rebooted", "device.upgraded", "routeros.new-version":
		return 0xd29922
	case "backup.failed", "mayak.copy-failed", "metric.exceeded", "bgp.down", "device.flagged", "security.patch", "cve.new", "ids.detected", "auth.failed", "vpn.failed", "ids.paused", "uplink.down", "address.second-down", "config.notable":
		return 0xf85149
	case "metric.recovered", "bgp.up", "ids.resumed", "uplink.up", "device.resumed", "log.heard":
		return 0x3fb950
	case "address.first", "address.second-up":
		return 0x3fb950
	case "bgp.reset", "uplink.address", "certificate.expiring", "address.second", "lte.limit", "port.speed", "backup.changed", "scan.found", "log.silent":
		return 0xd29922
	case "backup.complete":
		return 0x3fb950
	}
	return 0x2f81f7
}

// slowerSpeed: a port.speed event about a lower speed (queue 42).
func slowerSpeed(ev Event) bool {
	slower, _ := ev.Data["slower"].(bool)
	return ev.Type == "port.speed" && slower
}
