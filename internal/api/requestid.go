package api

// The number of a request (MNT-5, queue 121): in the header X-Request-Id of
// every answer, in the body of an answer 500 and above, where the page shows
// it, and in the log line with the cause. A picture of the screen is then
// enough to find the line.

import (
	"crypto/rand"
	"encoding/hex"
	"log/slog"
	"net/http"
	"sync"
)

const requestHeader = "X-Request-Id"

// asked: what each request being answered asked for ("GET /api/x"), by its
// number; never the query, which may hold a ticket or a search.
var asked sync.Map

// numbered gives every request its number, made here: one sent by the client
// is not believed, or it could point to somebody else's line.
func numbered(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b := make([]byte, 4)
		rand.Read(b)
		id := hex.EncodeToString(b)
		w.Header().Set(requestHeader, id)
		asked.Store(id, r.Method+" "+r.URL.Path)
		defer asked.Delete(id)
		slog.Debug("request", "request", id, "method", r.Method, "path", r.URL.Path)
		next.ServeHTTP(w, r)
	})
}

// requestAttrs: which request it is, for a log line.
func requestAttrs(w http.ResponseWriter) []any {
	id := w.Header().Get(requestHeader)
	what, _ := asked.Load(id)
	return []any{"request", id, "asked", what}
}
