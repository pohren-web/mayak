package notify

import (
	"io"
	"strings"
	"testing"

	"mayak/internal/fleet"
)

// queue 40: every event a webhook can take has an example, built by its own
// producer, and every format renders it.
func TestSampleOfEveryEvent(t *testing.T) {
	for _, e := range Events {
		ev, dev, ok := Sample("en", e.Name)
		if !ok {
			t.Errorf("%s: no example", e.Name)
			continue
		}
		if ev.Type != e.Name || !strings.HasPrefix(ev.Summary, "[example] ") || ev.Summary == "[example] "+e.Name || ev.Data["example"] != true {
			t.Errorf("%s: %+v", e.Name, ev)
		}
		if strings.Contains(ev.Summary, "%!") || strings.Contains(ev.Summary, "<nil>") {
			t.Errorf("%s: summary %q", e.Name, ev.Summary)
		}
		for _, f := range []string{"json", "ntfy", "discord"} {
			w := &fleet.WebhookSend{URL: "https://example.com/hook", Webhook: fleet.Webhook{Format: f}}
			req, err := Request(w, ev, dev, "test")
			if err != nil {
				t.Fatalf("%s %s: %v", e.Name, f, err)
			}
			b, _ := io.ReadAll(req.Body)
			if len(b) == 0 {
				t.Errorf("%s %s: empty body", e.Name, f)
			}
		}
	}
	if _, _, ok := Sample("en", "no.such"); ok {
		t.Error("an unknown event has an example")
	}
	if ev, _, ok := Sample("en", "auth.failed"); !ok || !strings.Contains(ev.Summary, "203.0.113.7 (UA)") {
		t.Errorf("auth.failed: %+v", ev)
	}
}
