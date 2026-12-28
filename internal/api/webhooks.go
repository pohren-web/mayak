package api

// Webhooks (SPEC M10): admins (M1.1); an admin limited to some sites manages
// only webhooks limited to sites of theirs — a webhook for every site would
// tell them about routers they do not see. The address, the headers and the
// secret are write-only.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"mayak/internal/auth"
	"mayak/internal/config"
	"mayak/internal/fleet"
	"mayak/internal/notify"
)

func (s *Server) webhooksAllowed(w http.ResponseWriter, u *auth.User) bool {
	if !u.AtLeast("admin") {
		writeError(w, http.StatusForbidden, "only admins manage webhooks")
		return false
	}
	if s.Notify == nil {
		writeError(w, http.StatusNotImplemented, "no webhook delivery")
		return false
	}
	return true
}

// seesWebhook: every site of the webhook is one of the user's.
func seesWebhook(u *auth.User, h *fleet.Webhook) bool {
	if u.Unrestricted() {
		return true
	}
	if h.SiteIDs == nil {
		return false
	}
	for _, id := range h.SiteIDs {
		if !slices.Contains(u.SiteScope, id) {
			return false
		}
	}
	return true
}

func (s *Server) listWebhooks(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if _, ok := query(w, r); !ok || !s.webhooksAllowed(w, u) {
		return
	}
	all, err := s.Store.Webhooks(r.Context())
	if err != nil {
		s.internal(w, err)
		return
	}
	list := []fleet.Webhook{}
	for i := range all {
		if seesWebhook(u, &all[i]) {
			list = append(list, all[i])
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"webhooks": list, "events": notify.Events, "formats": notify.Formats,
		"methods": notify.Methods, "placeholders": notify.Placeholders, "langs": notify.Langs, "everySite": u.Unrestricted()})
}

var headerNameRe = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)

// checkWebhook: the input as the webhook will be stored; the hint of a new address.
func (s *Server) checkWebhook(r *http.Request, u *auth.User, in *fleet.WebhookInput, create bool) (string, error) {
	in.Name = strings.TrimSpace(in.Name)
	in.URL = strings.TrimSpace(in.URL)
	switch {
	case in.Name == "" || utf8.RuneCountInString(in.Name) > 100:
		return "", invalid("name: 1 to 100 characters")
	case !slices.Contains(notify.Formats, in.Format):
		return "", invalid("format: one of %s", strings.Join(notify.Formats, ", "))
	case create && in.URL == "":
		return "", invalid("url required")
	case len(in.URL) > 2000:
		return "", invalid("url: at most 2000 characters")
	case in.HoldOfflineS < 0 || in.HoldOfflineS > 86400:
		return "", invalid("holdOfflineS: 0 to 86400 seconds")
	case in.RemindOfflineH < 0 || in.RemindOfflineH > 168:
		return "", invalid("remindOfflineH: 1 to 168 hours (0: 24)")
	case in.Secret.Set && !in.Secret.Null && len(in.Secret.V) > 200:
		return "", invalid("secret: at most 200 characters")
	case !slices.Contains(notify.Langs, in.Lang):
		return "", invalid("lang: one of %s", strings.Join(notify.Langs, ", "))
	case len(in.Events) == 0:
		return "", invalid("events: at least one")
	}
	hint := ""
	if in.URL != "" {
		var err error
		if hint, err = notify.CheckURL(in.URL); err != nil {
			return "", invalid("url: %v", err)
		}
		if in.Format == "custom" {
			if err := notify.CheckTemplate(in.URL); err != nil {
				return "", invalid("url: %v", err)
			}
		} else if strings.Contains(in.URL, "{{") {
			return "", invalid("url: placeholders only in a custom webhook")
		}
	}
	seen := map[string]bool{}
	for _, e := range in.Events {
		if !notify.Known(e) || seen[e] {
			return "", invalid("events: %q is not one of the events, or is listed twice", e)
		}
		seen[e] = true
	}
	if in.Format == "custom" {
		if in.Method == "" {
			in.Method = "POST"
		}
		if !slices.Contains(notify.Methods, in.Method) {
			return "", invalid("method: one of %s", strings.Join(notify.Methods, ", "))
		}
		if utf8.RuneCountInString(in.BodyTemplate) > 8000 {
			return "", invalid("bodyTemplate: at most 8000 characters")
		}
		if err := notify.CheckTemplate(in.BodyTemplate); err != nil {
			return "", invalid("bodyTemplate: %v", err)
		}
		if in.Headers != nil {
			if len(*in.Headers) > 10 {
				return "", invalid("headers: at most 10")
			}
			for k, v := range *in.Headers {
				low := strings.ToLower(k)
				switch {
				case !headerNameRe.MatchString(k):
					return "", invalid("headers: %q is not a header name", k)
				case slices.Contains([]string{"host", "content-length", "transfer-encoding", "connection"}, low) || strings.HasPrefix(low, "x-mayak-"):
					return "", invalid("headers: %s is set by Mayak", k)
				case len(v) > 1000 || strings.ContainsAny(v, "\r\n"):
					return "", invalid("headers: the value of %s has a line break or is longer than 1000", k)
				}
			}
		}
	} else {
		if (in.Method != "" && in.Method != "POST") || in.BodyTemplate != "" || (in.Headers != nil && len(*in.Headers) > 0) {
			return "", invalid("method, headers and bodyTemplate belong to a custom webhook")
		}
		in.Method, in.BodyTemplate, in.Headers = "POST", "", nil
	}
	for _, list := range []struct {
		name string
		tags []string
	}{{"tags", in.Tags}, {"excludeTags", in.ExcludeTags}} {
		if len(list.tags) > 20 {
			return "", invalid("%s: at most 20", list.name)
		}
		for i, t := range list.tags {
			list.tags[i] = strings.TrimSpace(t)
			if list.tags[i] == "" || utf8.RuneCountInString(list.tags[i]) > 40 {
				return "", invalid("%s: 1 to 40 characters each", list.name)
			}
		}
	}
	if in.SiteIDs == nil {
		if !u.Unrestricted() {
			return "", &fleet.Error{Kind: fleet.ErrForbidden, Msg: "a webhook for every site needs an admin of every site: name your sites"}
		}
	} else {
		if len(in.SiteIDs) == 0 || len(in.SiteIDs) > 200 {
			return "", invalid("siteIds: 1 to 200 sites, or null for every site")
		}
		for _, id := range in.SiteIDs {
			if !s.Store.SiteExists(r.Context(), id) {
				return "", invalid("siteIds: unknown site %d", id)
			}
			if !u.CanAccessSite(&id) {
				return "", &fleet.Error{Kind: fleet.ErrForbidden, Msg: "forbidden site"}
			}
		}
	}
	return hint, nil
}

func (s *Server) saveWebhook(w http.ResponseWriter, r *http.Request, u *auth.User) {
	var id int64
	create := r.Method == http.MethodPost
	if !create {
		var ok bool
		if id, ok = pathID(w, r, "id"); !ok {
			return
		}
	}
	var in fleet.WebhookInput
	if !readJSON(w, r, &in) || !s.webhooksAllowed(w, u) {
		return
	}
	var cur *fleet.Webhook
	if !create {
		var err error
		if cur, err = s.Store.Webhook(r.Context(), id); err != nil || !seesWebhook(u, cur) {
			writeError(w, http.StatusNotFound, "webhook not found")
			return
		}
	}
	if in.Lang == "" {
		if in.Lang = notify.Langs[0]; cur != nil {
			in.Lang = cur.Lang
		}
	}
	hint, err := s.checkWebhook(r, u, &in, create)
	if err != nil {
		s.fail(w, err)
		return
	}
	moved := ""
	if cur != nil && in.URL != "" && !s.Store.SameAddress(cur, in.URL) {
		if err := secretsFollow(cur, &in); err != nil {
			s.fail(w, err)
			return
		}
		moved = fmt.Sprintf(", address changed: %s -> %s", cur.URLHint, hint)
	}
	id, err = s.Store.SaveWebhook(r.Context(), id, in, hint, u.Username)
	if err != nil {
		s.fail(w, err)
		return
	}
	action, status := "webhook-update", http.StatusOK
	if create {
		action, status = "webhook-create", http.StatusCreated
	}
	s.Store.LogAt(r.Context(), u, in.SiteIDs, action, in.Name, fmt.Sprintf("%s, events: %s%s", in.Format, strings.Join(in.Events, ", "), moved))
	writeJSON(w, status, map[string]any{"id": id})
}

// secretsFollow: a new address gets the stored headers and the secret only
// when they are entered again - else whoever may edit the webhook could have
// them sent to an address of their own (audit D11). The whole address counts:
// on a shared service the path is the receiver.
func secretsFollow(cur *fleet.Webhook, in *fleet.WebhookInput) error {
	if in.Format != "custom" { // sends no headers: the stored ones go
		in.Headers = &map[string]string{}
	}
	var missing []string
	if len(cur.HeaderNames) > 0 && in.Headers == nil {
		missing = append(missing, "headers")
	}
	if cur.HasSecret && !in.Secret.Set {
		missing = append(missing, "secret")
	}
	if len(missing) > 0 {
		return invalid("new address: enter again or remove: %s (stored secrets are never sent to a new address)", strings.Join(missing, ", "))
	}
	return nil
}

// visibleWebhook: the webhook of the path, if the user may manage it.
func (s *Server) visibleWebhook(w http.ResponseWriter, r *http.Request, u *auth.User) (*fleet.Webhook, bool) {
	id, ok := pathID(w, r, "id")
	if !ok || !s.webhooksAllowed(w, u) {
		return nil, false
	}
	h, err := s.Store.Webhook(r.Context(), id)
	if err != nil || !seesWebhook(u, h) {
		writeError(w, http.StatusNotFound, "webhook not found")
		return nil, false
	}
	return h, true
}

func (s *Server) deleteWebhook(w http.ResponseWriter, r *http.Request, u *auth.User) {
	h, ok := s.visibleWebhook(w, r, u)
	if !ok {
		return
	}
	if _, err := s.Store.DeleteWebhook(r.Context(), h.ID); err != nil {
		s.fail(w, err)
		return
	}
	s.Store.LogAt(r.Context(), u, h.SiteIDs, "webhook-delete", h.Name, "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// testWebhook sends a "test" event now and says how it went.
func (s *Server) testWebhook(w http.ResponseWriter, r *http.Request, u *auth.User) {
	h, ok := s.visibleWebhook(w, r, u)
	if !ok {
		return
	}
	// queue 40: {"event": "auth.failed"} sends that event's example instead
	var body struct {
		Event string `json:"event"`
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if len(bytes.TrimSpace(raw)) > 0 {
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if dec.Decode(&body) != nil {
			writeError(w, http.StatusBadRequest, "invalid JSON body")
			return
		}
	}
	ev := notify.Event{Type: "test", At: time.Now(), Data: map[string]any{"by": u.Username}}
	ev.Summary = notify.Text(h.Lang, ev, nil)
	var dev *fleet.EventDevice
	if body.Event != "" {
		var ok bool
		if ev, dev, ok = notify.Sample(h.Lang, body.Event); !ok {
			writeError(w, http.StatusBadRequest, "unknown event")
			return
		}
	}
	errText := ""
	if err := s.Notify.Send(r.Context(), h, ev, dev); err != nil {
		errText = err.Error()
	}
	s.Store.WebhookDelivered(r.Context(), h.ID, errText)
	what := map[bool]string{true: "delivered", false: "failed: " + errText}[errText == ""]
	if body.Event != "" {
		what = "example of " + body.Event + ": " + what
	}
	s.Store.LogAt(r.Context(), u, h.SiteIDs, "webhook-test", h.Name, what)
	writeJSON(w, http.StatusOK, map[string]any{"ok": errText == "", "error": errText})
}

// ---- failed deliveries: retries and dead letters ---------------------------

func (s *Server) webhookFailures(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if _, ok := query(w, r); !ok {
		return
	}
	h, ok := s.visibleWebhook(w, r, u)
	if !ok {
		return
	}
	list, err := s.Store.WebhookFailures(r.Context(), h.ID)
	if err != nil {
		s.internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, list)
}

// resendFailure tries a failed delivery again now.
func (s *Server) resendFailure(w http.ResponseWriter, r *http.Request, u *auth.User) {
	h, ok := s.visibleWebhook(w, r, u)
	if !ok {
		return
	}
	fid, ok := pathID(w, r, "fid")
	if !ok {
		return
	}
	f, err := s.Store.WebhookFailure(r.Context(), h.ID, fid)
	if err != nil {
		s.fail(w, err)
		return
	}
	errText := ""
	if err := s.Notify.Resend(r.Context(), h, f, false); err != nil {
		errText = err.Error()
	}
	s.Store.LogAt(r.Context(), u, h.SiteIDs, "webhook-resend", h.Name, f.EventType+": "+map[bool]string{true: "delivered", false: "failed: " + errText}[errText == ""])
	writeJSON(w, http.StatusOK, map[string]any{"ok": errText == "", "error": errText})
}

func (s *Server) clearFailures(w http.ResponseWriter, r *http.Request, u *auth.User) {
	h, ok := s.visibleWebhook(w, r, u)
	if !ok {
		return
	}
	n, err := s.Store.ClearWebhookFailures(r.Context(), h.ID)
	if err != nil {
		s.internal(w, err)
		return
	}
	s.Store.LogAt(r.Context(), u, h.SiteIDs, "webhook-failures-clear", h.Name, fmt.Sprintf("%d failed deliveries", n))
	writeJSON(w, http.StatusOK, map[string]any{"cleared": n})
}

// webhookExample (queue 40): what this webhook would get for an event — the
// example's body in the webhook's own format, nothing sent. The address and
// the headers stay write-only (ADR-0006): only the body and its type are shown.
func (s *Server) webhookExample(w http.ResponseWriter, r *http.Request, u *auth.User) {
	q, ok := query(w, r, "event")
	if !ok {
		return
	}
	h, ok := s.visibleWebhook(w, r, u)
	if !ok {
		return
	}
	ev, dev, ok := notify.Sample(h.Lang, q["event"])
	if !ok {
		writeError(w, http.StatusBadRequest, "unknown event")
		return
	}
	send, err := s.Store.Unlock(h)
	if err != nil {
		s.internal(w, err)
		return
	}
	req, err := notify.Request(send, ev, dev, config.Version)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var text []byte
	if req.Body != nil {
		text, _ = io.ReadAll(req.Body)
	}
	writeJSON(w, http.StatusOK, map[string]any{"event": ev.Type, "method": req.Method, "contentType": req.Header.Get("Content-Type"),
		"title": headerPlain(req.Header.Get("X-Title")), "summary": ev.Summary, "body": string(text)})
}

// headerPlain: an RFC 2047 header value as people read it.
func headerPlain(s string) string {
	if out, err := new(mime.WordDecoder).DecodeHeader(s); err == nil {
		return out
	}
	return s
}
