package api

import (
	"compress/gzip"
	"io"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

// Audit D47: the UI goes out compressed to whoever takes it, whole to the
// others, and not at all when the browser already has it.
func TestStaticFilesCompressed(t *testing.T) {
	text := strings.Repeat("const mayak = 'text';\n", 500)
	h := staticHandler(fstest.MapFS{"js/app.js": {Data: []byte(text)}, "index.html": {Data: []byte("<p>")}})
	get := func(enc, have string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "/js/app.js", nil)
		r.Header.Set("Accept-Encoding", enc)
		r.Header.Set("If-None-Match", have)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	z := get("gzip, deflate, br", "")
	if z.Header().Get("Content-Encoding") != "gzip" || z.Body.Len() > len(text)/5 || z.Header().Get("Vary") != "Accept-Encoding" {
		t.Fatalf("not compressed: %v, %d bytes", z.Header(), z.Body.Len())
	}
	zr, err := gzip.NewReader(z.Body)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := io.ReadAll(zr); string(got) != text {
		t.Error("the compressed file is another one")
	}
	for _, enc := range []string{"", "br", "gzip;q=0", "gzip; q=0.0"} {
		if p := get(enc, ""); p.Header().Get("Content-Encoding") != "" || p.Body.String() != text {
			t.Errorf("Accept-Encoding %q: %v", enc, p.Header())
		}
	}
	if same := get("gzip", z.Header().Get("ETag")); same.Code != 304 || same.Body.Len() != 0 {
		t.Errorf("the same file again: %d, %d bytes", same.Code, same.Body.Len())
	}
	if other := get("gzip", `"something"`); other.Code != 200 {
		t.Errorf("another tag: %d", other.Code)
	}
}
