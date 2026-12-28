package api

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"net/http"
	"path"
	"strings"
	"sync"
)

var contentTypes = map[string]string{
	".html":        "text/html; charset=utf-8",
	".js":          "text/javascript; charset=utf-8",
	".css":         "text/css; charset=utf-8",
	".svg":         "image/svg+xml",
	".json":        "application/json",
	".webmanifest": "application/manifest+json",
	".png":         "image/png",
	".ico":         "image/x-icon",
	".txt":         "text/plain; charset=utf-8",
}

// cleanKey maps a decoded URL path to a key under public/. Any ".." segment
// is rejected outright instead of being normalised away (same rule as the
// Node runtime.js); backslashes count as separators.
func cleanKey(urlPath string) (string, bool) {
	if strings.ContainsRune(urlPath, 0) {
		return "", false
	}
	var parts []string
	for _, seg := range strings.Split(strings.ReplaceAll(urlPath, `\`, "/"), "/") {
		switch seg {
		case "", ".":
			continue
		case "..":
			return "", false
		}
		parts = append(parts, seg)
	}
	return strings.Join(parts, "/"), true
}

// staticHandler serves the embedded UI; SPA routes without an extension fall
// back to index.html. It deliberately does not use http.ServeMux or
// http.FileServer: both redirect unclean paths instead of refusing them.
func staticHandler(public fs.FS) http.Handler {
	files := &staticFiles{public: public, kept: map[string]*staticFile{}}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.NotFound(w, r)
			return
		}
		if r.URL.Path == "/favicon.ico" {
			http.Redirect(w, r, "/favicon.svg", http.StatusMovedPermanently)
			return
		}
		key, ok := cleanKey(r.URL.Path)
		if !ok {
			http.NotFound(w, r)
			return
		}
		if key == "" {
			key = "index.html"
		}
		if files.serve(w, r, key) {
			return
		}
		if path.Ext(key) == "" && files.serve(w, r, "index.html") {
			return
		}
		http.NotFound(w, r)
	})
}

// staticFile: a file of the UI as it is sent - its tag, and its gzip form when
// that is smaller (audit D47: the page is 800 KB of text, a fifth of it
// compressed; the files are the same for everybody and hold no secret).
type staticFile struct {
	data, gz  []byte
	tag, kind string
}

// staticFiles prepares each file at its first request. The files are embedded
// in the program, so there are a few dozen and they never change under it.
type staticFiles struct {
	public fs.FS
	mu     sync.Mutex
	kept   map[string]*staticFile
}

func (s *staticFiles) get(key string) *staticFile {
	s.mu.Lock()
	defer s.mu.Unlock()
	if f := s.kept[key]; f != nil {
		return f
	}
	data, err := fs.ReadFile(s.public, key)
	if err != nil {
		return nil // not kept: a made-up name must not grow the table
	}
	f := &staticFile{data: data, kind: contentTypes[path.Ext(key)]}
	if f.kind == "" {
		f.kind = "application/octet-stream"
	}
	sum := sha256.Sum256(data)
	f.tag = hex.EncodeToString(sum[:12])
	if path.Ext(key) != ".png" {
		var b bytes.Buffer
		zw, _ := gzip.NewWriterLevel(&b, gzip.BestCompression) // the level is valid
		zw.Write(data)
		if zw.Close() == nil && b.Len() < len(data) {
			f.gz = b.Bytes()
		}
	}
	s.kept[key] = f
	return f
}

func (s *staticFiles) serve(w http.ResponseWriter, r *http.Request, key string) bool {
	f := s.get(key)
	if f == nil {
		return false
	}
	h := w.Header()
	h.Set("Content-Type", f.kind)
	h.Set("Cache-Control", "no-cache") // asked again each time, answered 304 when the same
	h.Set("Vary", "Accept-Encoding")
	body, tag := f.data, `"`+f.tag+`"`
	if f.gz != nil && takesGzip(r.Header.Get("Accept-Encoding")) {
		body, tag = f.gz, `"`+f.tag+`-gz"`
		h.Set("Content-Encoding", "gzip")
	}
	h.Set("ETag", tag)
	for _, t := range strings.Split(r.Header.Get("If-None-Match"), ",") {
		if strings.TrimPrefix(strings.TrimSpace(t), "W/") == tag {
			h.Del("Content-Encoding")
			w.WriteHeader(http.StatusNotModified)
			return true
		}
	}
	if r.Method == http.MethodHead {
		return true
	}
	w.Write(body)
	return true
}

// takesGzip: gzip is named in Accept-Encoding and not refused with q=0.
func takesGzip(header string) bool {
	for _, part := range strings.Split(header, ",") {
		name, q, _ := strings.Cut(strings.TrimSpace(part), ";")
		if !strings.EqualFold(strings.TrimSpace(name), "gzip") {
			continue
		}
		q = strings.ReplaceAll(strings.ToLower(q), " ", "")
		return !(strings.HasPrefix(q, "q=0") && strings.Trim(q[3:], ".0") == "")
	}
	return false
}
