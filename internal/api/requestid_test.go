package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// MNT-5: the number on the screen of an error is the one of the log line that
// has the cause; the answer has neither the cause nor the query.
func TestRequestNumberLeadsToTheLogLine(t *testing.T) {
	var log bytes.Buffer
	old := slog.Default()
	defer slog.SetDefault(old)
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))

	s := &Server{}
	h := numbered(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/broken":
			s.internal(w, errors.New("disk is full"))
		case "/api/router":
			writeError(w, http.StatusBadGateway, "the router says no")
		default:
			writeError(w, http.StatusBadRequest, "name: too long")
		}
	}))
	ask := func(path string) (string, map[string]string, string) {
		log.Reset()
		w, r := httptest.NewRecorder(), httptest.NewRequest("GET", path+"?ticket=hush", nil)
		r.Header.Set(requestHeader, "chosen-by-client")
		h.ServeHTTP(w, r)
		var body map[string]string
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		return w.Header().Get(requestHeader), body, log.String()
	}
	id, body, line := ask("/api/broken")
	if len(id) != 8 || body["request"] != id || body["error"] != "internal error" || len(body) != 2 {
		t.Errorf("id %q, body %v", id, body)
	}
	for _, want := range []string{"request=" + id, `asked="GET /api/broken"`, `err="disk is full"`} {
		if !strings.Contains(line, want) {
			t.Errorf("the log lacks %s: %s", want, line)
		}
	}
	if strings.Contains(line, "hush") || strings.Count(line, "\n") != 1 {
		t.Errorf("log: %s", line)
	}
	second, body, line := ask("/api/router")
	if second == id || body["request"] != second || !strings.Contains(line, "request="+second) || !strings.Contains(line, "status=502") {
		t.Errorf("id %q, body %v, log %s", second, body, line)
	}
	// a refusal says itself what is wrong
	if _, body, line := ask("/api/wrong"); len(body) != 1 || line != "" {
		t.Errorf("body %v, log %s", body, line)
	}
	n := 0
	asked.Range(func(any, any) bool { n++; return true })
	if n != 0 {
		t.Errorf("%d answered requests kept", n)
	}
}
