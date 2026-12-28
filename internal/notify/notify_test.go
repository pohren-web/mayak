package notify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
	"testing"
	"time"

	"mayak/internal/fleet"
)

var at = time.Date(2026, 9, 30, 12, 0, 0, 0, time.UTC)

func dev() *fleet.EventDevice {
	site := int64(7)
	return &fleet.EventDevice{ID: 3, Name: `ap "north"` + "\n2", Host: "10.0.0.3", SiteID: &site, SiteName: "North & Co", Tags: []string{"ap", "poe"}, Status: "offline"}
}

func send(t *testing.T, w *fleet.WebhookSend, ev Event, d *fleet.EventDevice) (method, url, body string, header map[string]string) {
	t.Helper()
	req, err := Request(w, ev, d, "0.6.0")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(req.Body)
	header = map[string]string{}
	for k := range req.Header {
		header[k] = req.Header.Get(k)
	}
	return req.Method, req.URL.String(), string(b), header
}

func TestFormats(t *testing.T) {
	ev := Event{Type: "device.offline", At: at, Summary: "ap is offline", Data: map[string]any{"from": "online", "to": "offline"}}

	_, _, body, h := send(t, &fleet.WebhookSend{Webhook: fleet.Webhook{Format: "json"}, URL: "https://hooks.example/x"}, ev, dev())
	var p map[string]any
	if err := json.Unmarshal([]byte(body), &p); err != nil || p["event"] != "device.offline" || p["time"] != "2026-09-30T12:00:00Z" ||
		p["device"].(map[string]any)["site"] != "North & Co" || h["Content-Type"] != "application/json" || h["X-Mayak-Event"] != "device.offline" {
		t.Fatalf("json: %s %v", body, h)
	}
	if _, ok := h["X-Mayak-Signature"]; ok {
		t.Fatal("signed without a secret")
	}

	_, _, body, h = send(t, &fleet.WebhookSend{Webhook: fleet.Webhook{Format: "ntfy"}, URL: "https://ntfy.example/topic"}, ev, dev())
	if body != "ap is offline" || h["X-Title"] != "Mayak: A router stops answering" || h["X-Priority"] != "4" {
		t.Fatalf("ntfy: %q %v", body, h)
	}

	_, _, body, _ = send(t, &fleet.WebhookSend{Webhook: fleet.Webhook{Format: "discord"}, URL: "https://discord.example/api/webhooks/1/tok"}, ev, dev())
	var dc struct {
		Embeds []struct {
			Title, Description string
			Fields             []struct{ Name, Value string }
		}
	}
	if err := json.Unmarshal([]byte(body), &dc); err != nil || len(dc.Embeds) != 1 || dc.Embeds[0].Description != "ap is offline" || len(dc.Embeds[0].Fields) != 3 {
		t.Fatalf("discord: %s", body)
	}
}

func TestCustomEscapesForWhereTheValueGoes(t *testing.T) {
	ev := Event{Type: "device.offline", At: at, Summary: `ap "north" is offline`}
	w := &fleet.WebhookSend{Webhook: fleet.Webhook{Format: "custom", Method: "PUT",
		BodyTemplate: `{"text":"{{summary}}","who":"{{device.name}}","site":"{{ device.siteName }}"}`},
		URL: "https://x.example/hook/{{device.name}}?site={{device.siteName}}", Headers: map[string]string{"Content-Type": "application/json", "Authorization": "Bearer t"}}
	method, u, body, h := send(t, w, ev, dev())
	var p map[string]string
	if err := json.Unmarshal([]byte(body), &p); err != nil {
		t.Fatalf("the body is no JSON any more: %s", body)
	}
	if method != "PUT" || p["text"] != ev.Summary || p["who"] != dev().Name || p["site"] != "North & Co" || h["Authorization"] != "Bearer t" {
		t.Fatalf("custom: %s %s %v", method, body, p)
	}
	if !strings.Contains(u, "/hook/ap%20%22north%22%0A2?site=North%20%26%20Co") {
		t.Fatalf("the address placeholders are not escaped: %s", u)
	}

	w.BodyTemplate, w.Headers = "msg={{summary}}&site={{device.siteName}}", map[string]string{"Content-Type": "application/x-www-form-urlencoded"}
	w.URL = "https://x.example/form"
	_, _, body, _ = send(t, w, ev, dev())
	if body != "msg=ap+%22north%22+is+offline&site=North+%26+Co" {
		t.Fatalf("form: %s", body)
	}

	w.Method = "GET"
	if _, _, body, _ = send(t, w, ev, nil); body != "" {
		t.Fatalf("a GET with a body: %q", body)
	}
}

func TestSignature(t *testing.T) {
	w := &fleet.WebhookSend{Webhook: fleet.Webhook{Format: "json"}, URL: "https://x.example", Secret: "s3cret"}
	_, _, body, h := send(t, w, Event{Type: "test", At: at, Summary: "t"}, nil)
	if h["X-Mayak-Signature"] != Sign("s3cret", []byte(body)) || !strings.HasPrefix(h["X-Mayak-Signature"], "sha256=") {
		t.Fatalf("signature %q", h["X-Mayak-Signature"])
	}
	// the published example: HMAC-SHA256("key", "The quick brown fox jumps over the lazy dog")
	if got := Sign("key", []byte("The quick brown fox jumps over the lazy dog")); got != "sha256=f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8" {
		t.Fatalf("Sign: %s", got)
	}
}

func TestChecks(t *testing.T) {
	for raw, want := range map[string]string{
		"https://ntfy.sh/my-topic":                        "https://ntfy.sh/…",
		"http://10.0.0.5:8080":                            "http://10.0.0.5:8080",
		"https://discord.com/api/webhooks/1/token?wait=1": "https://discord.com/…",
		"http://127.0.0.1:2586/alerts":                    "http://127.0.0.1:2586/…",
	} {
		if hint, err := CheckURL(raw); err != nil || hint != want {
			t.Errorf("%s: %q %v, want %q", raw, hint, err, want)
		}
	}
	for _, raw := range []string{"ftp://x.example/", "https://", "http://169.254.169.254/latest/meta-data", "http://[fe80::1]/", "http://0.0.0.0/", "http://224.0.0.1/"} {
		if _, err := CheckURL(raw); err == nil {
			t.Errorf("%s: accepted", raw)
		}
	}
	if err := CheckTemplate(`{"a":"{{device.nmae}}"}`); err == nil || !strings.Contains(err.Error(), "device.nmae") {
		t.Fatalf("a typo in a placeholder: %v", err)
	}
	if err := CheckTemplate(`{{event}} {{ device.host }}`); err != nil {
		t.Fatal(err)
	}
}

func TestGuardedClientRefusesLinkLocal(t *testing.T) {
	_, err := Guarded().Get("http://169.254.169.254/latest/meta-data")
	if err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("the metadata address was dialled: %v", err)
	}
}

func TestMatches(t *testing.T) {
	d := dev()
	other := int64(8)
	for _, c := range []struct {
		name string
		h    fleet.Webhook
		d    *fleet.EventDevice
		want bool
	}{
		{"every site, any tag", fleet.Webhook{}, d, true},
		{"its site", fleet.Webhook{SiteIDs: []int64{7}}, d, true},
		{"another site", fleet.Webhook{SiteIDs: []int64{other}}, d, false},
		{"a tag it has, any case", fleet.Webhook{Tags: []string{"PoE"}}, d, true},
		{"a tag it has not", fleet.Webhook{Tags: []string{"core"}}, d, false},
		{"site and tag", fleet.Webhook{SiteIDs: []int64{7}, Tags: []string{"core"}}, d, false},
		{"no device: always", fleet.Webhook{SiteIDs: []int64{other}, Tags: []string{"core"}}, nil, true},
		{"a device without a site", fleet.Webhook{SiteIDs: []int64{7}}, &fleet.EventDevice{Name: "x"}, false},
	} {
		if got := Matches(&c.h, c.d); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

func TestBackoff(t *testing.T) {
	s := &Service{}
	s.init()
	for attempts, want := range map[int]time.Duration{1: 30 * time.Second, 2: 2 * time.Minute, 3: 10 * time.Minute} {
		next := s.after(attempts)
		if next == nil || time.Until(*next) > want || time.Until(*next) < want-time.Second {
			t.Fatalf("after %d attempts: %v, want in %v", attempts, next, want)
		}
	}
	for _, attempts := range []int{0, 4, 9} {
		if next := s.after(attempts); next != nil {
			t.Fatalf("after %d attempts: tried again at %v", attempts, next)
		}
	}
}

// SPEC M16.11: a webhook that leaves addresses out says who and what, never
// where — in every format, in the data and in a custom template.
func TestNoAddresses(t *testing.T) {
	d := &fleet.EventDevice{ID: 3, Name: "north-gw", Host: "gw.north.example.net", SiteName: "North", Status: "offline"}
	hidden := func(format string) *fleet.WebhookSend {
		w := &fleet.WebhookSend{URL: "https://ntfy.example/topic", Webhook: fleet.Webhook{Format: format, NoAddresses: true}}
		if format == "custom" {
			w.Method, w.Headers = "POST", map[string]string{"Content-Type": "application/json"}
			w.BodyTemplate = `{"who":"{{device.name}}","where":"{{device.host}}","what":"{{summary}}"}`
		}
		return w
	}
	events := []Event{
		{Type: "device.offline", At: at, Summary: Text("en", Event{Type: "device.offline"}, d), Data: map[string]any{"from": "online", "to": "offline"}},
		{Type: "bgp.down", At: at, Data: map[string]any{"session": "peer-1", "remoteAddress": "192.0.2.7", "remoteAs": "65001"}},
		{Type: "backup.failed", At: at, Data: map[string]any{"error": "dial tcp 192.0.2.94:22: i/o timeout; then [2001:db8::17]:22 and fe80::1/64, via 00:0C:29:AA:BB:CC"}},
	}
	events[1].Summary = Text("en", events[1], d)
	events[2].Summary = Text("en", events[2], d)
	for _, format := range []string{"json", "ntfy", "discord", "custom"} {
		for _, ev := range events {
			_, _, body, _ := send(t, hidden(format), ev, d)
			for _, leak := range []string{"gw.north.example.net", "192.0.2.7", "192.0.2.94", "2001:db8", "fe80", "00:0C:29"} {
				if strings.Contains(body, leak) {
					t.Errorf("%s %s: %q in %s", format, ev.Type, leak, body)
				}
			}
			if !strings.Contains(body, "north-gw") {
				t.Errorf("%s %s: the router is not named: %s", format, ev.Type, body)
			}
		}
	}
	// what stays readable: the time of day, the version, the AS number
	_, _, body, _ := send(t, hidden("ntfy"), Event{Type: "device.upgraded", At: at, Summary: "north-gw (gw.north.example.net) runs RouterOS 7.24.4 now (was 7.23.6) since 12:30:45"}, d)
	if body != "north-gw runs RouterOS 7.24.4 now (was 7.23.6) since 12:30:45" {
		t.Errorf("scrubbed too much or too little: %q", body)
	}
	_, _, body, _ = send(t, hidden("ntfy"), events[1], d)
	if body != "north-gw: BGP session peer-1 (AS 65001) is down" {
		t.Errorf("BGP: %q", body)
	}
	// without the option nothing changes
	_, _, body, _ = send(t, &fleet.WebhookSend{URL: "https://x.example/h", Webhook: fleet.Webhook{Format: "ntfy"}}, events[0], d)
	if body != "north-gw (gw.north.example.net) is offline" {
		t.Errorf("the default changed: %q", body)
	}
}

// SPEC M16.4: a beat only while the polling works.
func TestHeartbeatOnlyWhilePolling(t *testing.T) {
	for _, c := range []struct {
		devices, polled int
		want            bool
	}{{0, 0, true}, {9, 9, true}, {9, 1, true}, {9, 0, false}} {
		if got := alive(c.devices, c.polled); got != c.want {
			t.Errorf("%d devices, %d polled: %v", c.devices, c.polled, got)
		}
	}
}

// A11: a failed request never tells the address it went to — neither the
// stored one nor the one with values filled in.
func TestDeliveryErrorHidesTheAddress(t *testing.T) {
	stored := "http://127.0.0.1:9/bot1:SECRET/sendMessage?text={{summary}}"
	sent := "http://127.0.0.1:9/bot1:SECRET/sendMessage?text=gw%20is%20offline"
	hint := "http://127.0.0.1:9/…"
	for _, err := range []error{
		&url.Error{Op: "Get", URL: sent, Err: errors.New("dial tcp 127.0.0.1:9: connect: connection refused")},
		&url.Error{Op: "Get", URL: sent, Err: context.DeadlineExceeded},
		&url.Error{Op: "Get", URL: sent, Err: fmt.Errorf("odd transport naming %s", sent)},
		fmt.Errorf("plain %s and %s", stored, sent),
	} {
		got := deliveryError(err, hint, stored, sent).Error()
		if strings.Contains(got, "SECRET") || !strings.HasPrefix(got, "sending to "+hint+": ") {
			t.Errorf("%v → %q", err, got)
		}
	}
	if got := deliveryError(&url.Error{Op: "Get", URL: sent, Err: context.DeadlineExceeded}, hint, sent).Error(); !strings.Contains(got, "no answer within 10 s") {
		t.Errorf("timeout: %q", got)
	}
}
