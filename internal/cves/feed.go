package cves

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// DefaultURL of the NVD CVE API 2.0.
const DefaultURL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

// match: every CVE whose applicability names RouterOS, whatever the version.
const match = "cpe:2.3:o:mikrotik:routeros"

// Feed reads the NVD API: all RouterOS CVEs in pages of up to 2000 (one page
// today: under a hundred records, ~300 KB). Without an API key NVD allows 5
// requests in 30 s, hence the pause between pages.
type Feed struct {
	URL   string // DefaultURL, or a mirror / a test server
	HTTP  *http.Client
	Pause time.Duration // between pages; 6 s when zero
}

// All fetches every RouterOS CVE. An answer without a record, or that ends
// before the number of records it names itself, is an error: what is kept is
// replaced by the list returned, so half a list would hide the other half
// (audit D7).
func (f *Feed) All(ctx context.Context) ([]CVE, error) {
	pause := f.Pause
	if pause == 0 {
		pause = 6 * time.Second
	}
	var out []CVE
	for start, pages := 0, 0; ; pages++ {
		if pages == 20 {
			return nil, fmt.Errorf("NVD: more than 20 pages")
		}
		body, err := f.get(ctx, start)
		if err != nil {
			return nil, err
		}
		p, err := ParsePage(body)
		if err != nil {
			return nil, err
		}
		out = append(out, p.CVEs...)
		start = p.Start + p.Read
		switch {
		case p.Total == 0:
			return nil, errors.New("NVD lists no CVE of RouterOS at all: not believed")
		case start >= p.Total:
			return out, nil
		case p.Read == 0:
			return nil, fmt.Errorf("NVD: the answer ends after %d of %d records", start, p.Total)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(pause):
		}
	}
}

func (f *Feed) get(ctx context.Context, start int) ([]byte, error) {
	c := f.HTTP
	if c == nil {
		c = &http.Client{Timeout: 60 * time.Second}
	}
	q := url.Values{"virtualMatchString": {match}, "resultsPerPage": {"2000"}, "startIndex": {strconv.Itoa(start)}}
	sep := "?"
	if strings.Contains(f.URL, "?") {
		sep = "&"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.URL+sep+q.Encode(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Mayak")
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	switch {
	case resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests:
		return nil, fmt.Errorf("NVD: HTTP %d (too many requests; the next try is later)", resp.StatusCode)
	case resp.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("NVD: HTTP %d", resp.StatusCode)
	}
	return body, err
}
