package cves

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"mayak/internal/fleet"
	"mayak/internal/store"
)

// Audit D7: a feed that suddenly lists much less than what is kept does not
// empty the page - vulnerable routers would read as clean. The kept CVEs stay
// and the page says why; a list that stays short for a day is believed.
func TestShorterListIsNotBelievedAtOnce(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "mayak.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	var records atomic.Int32
	records.Store(10)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := int(records.Load())
		list := make([]string, n)
		for i := range list {
			list[i] = fmt.Sprintf(`{"cve":{"id":"CVE-2026-10%02d","configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:o:mikrotik:routeros:*:*:*:*:*:*:*:*","versionEndExcluding":"7.20"}]}]}]}}`, i)
		}
		fmt.Fprintf(w, `{"resultsPerPage":%d,"startIndex":0,"totalResults":%d,"vulnerabilities":[%s]}`, n, n, strings.Join(list, ","))
	}))
	defer srv.Close()
	s := &Service{Store: &fleet.Store{DB: db}, Feed: &Feed{URL: srv.URL}, Enabled: func() bool { return true }}
	ctx := context.Background()
	kept := func() int {
		t.Helper()
		list, err := s.List(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return len(list)
	}
	if err := s.Sync(ctx, false); err != nil || kept() != 10 {
		t.Fatalf("the first pull: %v, %d kept", err, kept())
	}
	synced := *s.Status(ctx).LastSync

	records.Store(4)
	time.Sleep(5 * time.Millisecond)
	if err := s.Sync(ctx, false); err == nil || kept() != 10 {
		t.Fatalf("4 of 10: %v, %d kept", err, kept())
	}
	if st := s.Status(ctx); !strings.Contains(st.Error, "4 CVEs") || !st.LastSync.Equal(synced) {
		t.Fatalf("the page says %+v", st)
	}
	// a few less are believed: NVD rejects a record now and then
	records.Store(8)
	if err := s.Sync(ctx, false); err != nil || kept() != 8 || s.Status(ctx).Error != "" {
		t.Fatalf("8 of 10: %v, %d kept", err, kept())
	}
	// short again: a new count of the day, believed at its end
	records.Store(3)
	if err := s.Sync(ctx, false); err == nil || kept() != 8 {
		t.Fatalf("3 of 8: %v, %d kept", err, kept())
	}
	s.fewer = s.fewer.Add(-fewerFor)
	if err := s.Sync(ctx, false); err != nil || kept() != 3 {
		t.Fatalf("3 of 8 for a day: %v, %d kept", err, kept())
	}
}
