package notify

// Fuzz test of the webhook requests (overnight fuzzing,
// the review of 2026-12-17): a router's name, a site's name and the
// summaries carry text typed elsewhere - and router identities come from
// the routers. A value must stay a value wherever it goes.

import (
	"encoding/json"
	"io"
	"net/url"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"mayak/internal/fleet"
)

// FuzzWebhook: in a custom JSON body a value stays inside its string (the
// body stays valid JSON and reads back as the value), in a form field it
// stays one field, in the address it never changes the host; the built-in
// formats always send valid JSON; the checks never panic.
func FuzzWebhook(f *testing.F) {
	f.Add(`ap "north"`+"\n2", "ap is offline", "North & Co", "device.offline")
	f.Add(`{{event}}`, `\u0000"},"x":{"`, "a=b&c=d", "test")
	f.Add("\xff\xfe", "%00%zz", "#?/@:", "x")
	f.Fuzz(func(t *testing.T, name, summary, site, event string) {
		CheckTemplate(name)
		CheckURL(name)
		CheckURL("https://" + name + "/x")
		d := &fleet.EventDevice{ID: 3, Name: name, Host: "10.0.0.3", SiteName: site, Tags: []string{site, name}, Status: event}
		ev := Event{Type: event, At: time.Date(2026, 12, 17, 3, 0, 0, 0, time.UTC), Summary: summary, Data: map[string]any{"x": name}}
		body := func(w *fleet.WebhookSend) (*url.URL, string) {
			req, err := Request(w, ev, d, "0.7.20")
			if err != nil {
				t.Fatalf("%s: %v", w.Format, err)
			}
			b, _ := io.ReadAll(req.Body)
			return req.URL, string(b)
		}
		for _, format := range []string{"json", "discord"} {
			if _, b := body(&fleet.WebhookSend{Webhook: fleet.Webhook{Format: format}, URL: "https://hooks.example.test/x"}); !json.Valid([]byte(b)) {
				t.Fatalf("%s body is not JSON: %s", format, b)
			}
		}
		body(&fleet.WebhookSend{Webhook: fleet.Webhook{Format: "ntfy"}, URL: "https://hooks.example.test/x"})

		// custom JSON
		w := &fleet.WebhookSend{Webhook: fleet.Webhook{Format: "custom", Method: "POST",
			BodyTemplate: `{"n":"{{device.name}}","s":"{{ summary }}","site":"{{device.siteName}}","e":"{{event}}"}`},
			URL: "https://hooks.example.test/x/{{device.name}}?n={{device.name}}&s={{summary}}", Headers: map[string]string{"Content-Type": "application/json"}}
		u, b := body(w)
		var got map[string]string
		if err := json.Unmarshal([]byte(b), &got); err != nil {
			t.Fatalf("custom JSON body is not JSON: %v\n%s", err, b)
		}
		if utf8.ValidString(name) && got["n"] != name || utf8.ValidString(summary) && got["s"] != summary {
			t.Fatalf("custom JSON body: %q / %q came back as %q / %q", name, summary, got["n"], got["s"])
		}
		if u.Host != "hooks.example.test" || u.Query().Get("n") != name || u.Query().Get("s") != summary || len(u.Query()) != 2 {
			t.Fatalf("custom address: %q / %q made %s", name, summary, u)
		}
		if !strings.HasPrefix(u.EscapedPath(), "/x/") || strings.Count(u.EscapedPath(), "/") != 2 {
			t.Fatalf("custom address path: %q made %s", name, u.EscapedPath())
		}

		// custom form
		w = &fleet.WebhookSend{Webhook: fleet.Webhook{Format: "custom", Method: "POST", BodyTemplate: "n={{device.name}}&s={{summary}}&k=1"},
			URL: "https://hooks.example.test/x", Headers: map[string]string{"content-type": "application/x-www-form-urlencoded"}}
		_, b = body(w)
		q, err := url.ParseQuery(b)
		if err != nil || q.Get("n") != name || q.Get("s") != summary || q.Get("k") != "1" || len(q) != 3 {
			t.Fatalf("custom form: %q / %q made %q (%v)", name, summary, b, err)
		}
	})
}
