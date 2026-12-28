package api

import (
	"encoding/json"
	"strings"
	"testing"
	"testing/fstest"

	"mayak/internal/config"
)

// SPEC M11: the description is built from the registered routes, so every
// route is in it; every named summary is a real route; public routes say so.
func TestOpenAPIHasEveryRoute(t *testing.T) {
	s := &Server{Cfg: &config.Config{}, Public: fstest.MapFS{"index.html": {Data: []byte("x")}}}
	s.Handler()
	if len(s.routes) < 100 {
		t.Fatalf("only %d routes recorded", len(s.routes))
	}
	b, err := json.Marshal(s.openAPIDoc())
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		OpenAPI string                                `json:"openapi"`
		Paths   map[string]map[string]json.RawMessage `json:"paths"`
	}
	if err := json.Unmarshal(b, &doc); err != nil || doc.OpenAPI != "3.1.0" {
		t.Fatalf("%v %q", err, doc.OpenAPI)
	}
	registered := map[string]bool{}
	for _, rt := range s.routes {
		registered[rt.pattern] = true
		method, path, _ := strings.Cut(rt.pattern, " ")
		path = pathParam.ReplaceAllString(path, "{$1}")
		op, ok := doc.Paths[path][strings.ToLower(method)]
		if !ok {
			t.Errorf("%s not described", rt.pattern)
			continue
		}
		public := strings.Contains(string(op), `"security":[]`)
		if public == rt.auth {
			t.Errorf("%s: auth %v, described public %v", rt.pattern, rt.auth, public)
		}
	}
	for p := range routeSummary {
		if !registered[p] {
			t.Errorf("summary for %q, which is not a route", p)
		}
	}
	if !registered["GET /metrics"] || !registered["GET /api/openapi.json"] {
		t.Error("metrics or openapi not routed")
	}
}

func TestPromLabelEscapes(t *testing.T) {
	if got := promLabel("a\"b\\c\nd"); got != `a\"b\\c\nd` {
		t.Errorf("%s", got)
	}
}
