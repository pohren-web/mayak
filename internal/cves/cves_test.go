package cves

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strconv"
	"testing"
	"time"
)

// A real NVD API 2.0 answer for MikroTik RouterOS (2026-10-01), ten records
// picked for their kinds: exact pre-release versions, ranges in two branches,
// a reporter's score only, CVSS 2 only, "all versions", a hardware AND node,
// another product (Winbox) in the same configuration.
func fixture(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile("../../test/fixtures/nvd/routeros-2026-10-01.json")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func byID(t *testing.T) map[string]CVE {
	p, err := ParsePage(fixture(t))
	if err != nil {
		t.Fatal(err)
	}
	if p.Total != 10 || p.Read != 10 || len(p.CVEs) != 10 {
		t.Fatalf("total %d read %d kept %d", p.Total, p.Read, len(p.CVEs))
	}
	out := map[string]CVE{}
	for _, c := range p.CVEs {
		out[c.ID] = c
	}
	return out
}

func TestScoreNVDsOwnFirst(t *testing.T) {
	m := byID(t)
	for id, want := range map[string]string{
		"CVE-2026-67278": "CRITICAL 9.1 3.1 nvd@nist.gov", // not the reporter's 4.0 MEDIUM 6.3
		"CVE-2026-67276": "HIGH 8.1 3.1 nvd@nist.gov",     // not the reporter's 4.0 CRITICAL 9.2
		"CVE-2024-54772": "MEDIUM 5.4 3.1 134c704f-9b21-4f2e-91b3-4a467353bcc0",
		"CVE-2025-6443":  "HIGH 7.2 3.0 zdi-disclosures@trendmicro.com",
		"CVE-2008-6976":  "MEDIUM 6.4 2.0 nvd@nist.gov", // 2.0 keeps the severity outside cvssData
		"CVE-2017-6444":  "HIGH 7.5 3.1 nvd@nist.gov",   // 3.1 before 2.0
	} {
		c := m[id]
		if got := fmt.Sprintf("%s %g %s %s", c.Severity, c.Score, c.CVSS, c.ScoreBy); got != want {
			t.Errorf("%s: %s, want %s", id, got, want)
		}
	}
	if c := m["CVE-2026-67278"]; c.Vector != "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N" || c.Published != "2026-09-05T20:17:18.257" || len(c.Description) < 100 || len(c.Refs) != 6 {
		t.Errorf("fields: %+v", c)
	}
}

func TestRangesOfRouterOSOnly(t *testing.T) {
	m := byID(t)
	want := map[string][]Range{
		"CVE-2026-67278": {{StartIncl: "7.0", EndExcl: "7.23.6"}, {StartIncl: "7.24", EndExcl: "7.24.3"}},
		"CVE-2020-11881": {{StartIncl: "6.41.3", EndIncl: "6.46.5"}, {Exact: "7.0beta3"}, {Exact: "7.0beta4"}, {Exact: "7.0beta5"}},
		"CVE-2017-6444":  {{Exact: "6.25"}},   // the hardware of the AND node is not a range
		"CVE-2019-3981":  {{EndExcl: "6.43"}}, // nor is Winbox
		"CVE-2018-5951":  {{}},                // "all versions"
	}
	for id, w := range want {
		if got := m[id].Ranges; !reflect.DeepEqual(got, w) {
			t.Errorf("%s: %+v, want %+v", id, got, w)
		}
	}
}

func TestAffectsRouterOS7ByRange(t *testing.T) {
	m := byID(t)
	cases := []struct {
		id      string
		version string
		want    bool
	}{
		{"CVE-2026-67278", "7.23.5", true}, {"CVE-2026-67278", "7.23.6", false}, {"CVE-2026-67278", "7.24", true},
		{"CVE-2026-67278", "7.24.2", true}, {"CVE-2026-67278", "7.24.3", false}, {"CVE-2026-67278", "7.24.4", false},
		{"CVE-2026-67278", "7.0", true}, {"CVE-2026-67278", "7.25beta2", false},
		{"CVE-2026-67276", "7.23.4", false}, {"CVE-2026-67276", "7.9", true}, {"CVE-2026-67276", "7.8.1", false},
		{"CVE-2022-45313", "7.4.1", true}, {"CVE-2022-45313", "7.5", false},
		{"CVE-2022-45313", "6.49.10", false}, // RouterOS 6 is not matched (SPEC: 7.x only)
		{"CVE-2020-11881", "7.0beta4", true}, {"CVE-2020-11881", "7.0", false},
		{"CVE-2018-5951", "7.24.4", false}, // "all versions": not matched
		{"CVE-2026-67278", "", false},
	}
	for _, c := range cases {
		if got := m[c.id].Affects(c.version); got != c.want {
			t.Errorf("%s on %q: %v, want %v", c.id, c.version, got, c.want)
		}
	}
	var v7 []string
	for _, id := range []string{"CVE-2026-67278", "CVE-2026-67276", "CVE-2024-54772", "CVE-2025-6443", "CVE-2020-11881", "CVE-2022-45313",
		"CVE-2018-5951", "CVE-2008-6976", "CVE-2017-6444", "CVE-2019-3981"} {
		if m[id].RouterOS7() {
			v7 = append(v7, id)
		}
	}
	if want := []string{"CVE-2026-67278", "CVE-2026-67276", "CVE-2024-54772", "CVE-2025-6443", "CVE-2020-11881", "CVE-2022-45313"}; !reflect.DeepEqual(v7, want) {
		t.Errorf("RouterOS 7 CVEs: %v, want %v", v7, want)
	}
}

func TestRangeText(t *testing.T) {
	for r, want := range map[Range]string{
		{StartIncl: "7.0", EndExcl: "7.23.6"}: "7.0 ≤ v < 7.23.6",
		{EndIncl: "6.44.3"}:                   "v ≤ 6.44.3",
		{StartExcl: "7.1", EndIncl: "7.2"}:    "7.1 < v ≤ 7.2",
		{Exact: "7.0beta3"}:                   "= 7.0beta3",
	} {
		if got := r.String(); got != want {
			t.Errorf("%+v: %q, want %q", r, got, want)
		}
	}
}

func TestSortMostSevereThenNewest(t *testing.T) {
	list := []CVE{{ID: "a", Severity: "MEDIUM", Published: "2026"}, {ID: "b", Severity: "CRITICAL", Published: "2020"},
		{ID: "c", Severity: "", Published: "2027"}, {ID: "d", Severity: "MEDIUM", Published: "2027"}, {ID: "e", Severity: "HIGH"}}
	Sort(list)
	var got []string
	for _, c := range list {
		got = append(got, c.ID)
	}
	if !reflect.DeepEqual(got, []string{"b", "e", "d", "a", "c"}) {
		t.Fatal(got)
	}
}

func TestRejectedLeftOut(t *testing.T) {
	p, err := ParsePage([]byte(`{"resultsPerPage":1,"startIndex":0,"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2026-1111","vulnStatus":"Rejected",
		"configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:o:mikrotik:routeros:*:*:*:*:*:*:*:*","versionEndExcluding":"7.20"}]}]}]}}]}`))
	if err != nil || p.Read != 1 || len(p.CVEs) != 0 {
		t.Fatalf("%+v %v", p, err)
	}
	if _, err := ParsePage([]byte("<html>")); err == nil {
		t.Fatal("not JSON accepted")
	}
}

// The feed pages through the answer by startIndex and asks for RouterOS only.
func TestFeedPages(t *testing.T) {
	var asked []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		asked = append(asked, q.Get("startIndex"))
		if q.Get("virtualMatchString") != "cpe:2.3:o:mikrotik:routeros" || r.Header.Get("User-Agent") != "Mayak" {
			http.Error(w, "unexpected", 400)
			return
		}
		start, _ := strconv.Atoi(q.Get("startIndex"))
		var recs string
		for i := start; i < min(start+2, 5); i++ { // the server gives two at a time
			if recs != "" {
				recs += ","
			}
			recs += fmt.Sprintf(`{"cve":{"id":"CVE-2026-100%d","published":"2026-09-0%dT00:00:00.000","configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:o:mikrotik:routeros:*:*:*:*:*:*:*:*","versionEndExcluding":"7.2%d"}]}]}]}}`, i, i+1, i)
		}
		fmt.Fprintf(w, `{"resultsPerPage":2,"startIndex":%d,"totalResults":5,"vulnerabilities":[%s]}`, start, recs)
	}))
	defer srv.Close()
	list, err := (&Feed{URL: srv.URL, Pause: time.Millisecond}).All(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 5 || list[4].ID != "CVE-2026-1004" || !reflect.DeepEqual(asked, []string{"0", "2", "4"}) {
		t.Fatalf("%d CVEs, asked %v", len(list), asked)
	}

	limited := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusForbidden) }))
	defer limited.Close()
	if _, err := (&Feed{URL: limited.URL}).All(context.Background()); err == nil {
		t.Fatal("a refused request is no error")
	}
}

// NVD writes a date for a bound now and then: CVE-2021-3014 ("RouterOS
// through 2021-01-04", versionEndIncluding "2021-01-04"). Compared as a
// version it held every router of a real fleet; it is matched to none.
func TestDateBoundNotMatched(t *testing.T) {
	page := `{"resultsPerPage":1,"startIndex":0,"totalResults":1,"vulnerabilities":[{"cve":{
		"id":"CVE-2021-3014","sourceIdentifier":"cve@mitre.org","published":"2021-01-04T20:15:13.960","lastModified":"2024-11-21T06:20:51.983","vulnStatus":"Modified",
		"descriptions":[{"lang":"en","value":"In MikroTik RouterOS through 2021-01-04, the hotspot login page is vulnerable to reflected XSS via the target parameter."}],
		"metrics":{"cvssMetricV31":[{"source":"nvd@nist.gov","type":"Primary","cvssData":{"version":"3.1","vectorString":"CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N","baseScore":6.1,"baseSeverity":"MEDIUM"}}]},
		"configurations":[{"nodes":[{"operator":"OR","negate":false,"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:o:mikrotik:routeros:*:*:*:*:*:*:*:*","versionEndIncluding":"2021-01-04"}]}]}],
		"references":[{"url":"https://example.org/","source":"cve@mitre.org"}]}}]}`
	p, err := ParsePage([]byte(page))
	if err != nil || len(p.CVEs) != 1 {
		t.Fatalf("%+v %v", p, err)
	}
	c := p.CVEs[0]
	if len(c.Ranges) != 1 || c.Ranges[0].EndIncl != "2021-01-04" {
		t.Fatalf("ranges %+v", c.Ranges)
	}
	for _, v := range []string{"7.24.4", "7.0", "7.21.4", "6.49.10"} {
		if c.Affects(v) {
			t.Errorf("a date bound holds %s", v)
		}
	}
	if c.RouterOS7() {
		t.Error("listed as a RouterOS 7 CVE with no version known")
	}
	// one bad bound spoils its range only: the other range still counts
	c.Ranges = append(c.Ranges, Range{StartIncl: "7.0", EndExcl: "7.23.6"})
	if !c.Affects("7.22.1") || c.Affects("7.24.4") || !c.RouterOS7() {
		t.Error("the range with versions is not matched")
	}
	for _, r := range []Range{{EndExcl: "7.24.3"}, {Exact: "7.0beta3"}, {StartIncl: "7.21rc2"}, {EndIncl: "6.49"}} {
		if !r.usable() {
			t.Errorf("%+v: a version taken for not one", r)
		}
	}
	for _, r := range []Range{{EndIncl: "2021-01-04"}, {StartIncl: "7.0", EndExcl: "next"}, {Exact: "*"}, {EndExcl: "7.24 (stable)"}} {
		if r.usable() {
			t.Errorf("%+v: taken for a version", r)
		}
	}
}

// Audit D7: what comes back is no full list of CVEs - an error in JSON, an
// empty list, a list that ends early. The kept ones would be replaced by it.
func TestFeedNotBelieved(t *testing.T) {
	record := `{"cve":{"id":"CVE-2026-1000","configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:o:mikrotik:routeros:*:*:*:*:*:*:*:*","versionEndExcluding":"7.20"}]}]}]}}`
	for name, answer := range map[string]func(start string) string{
		"an empty object":  func(string) string { return `{}` },
		"an error in JSON": func(string) string { return `{"message":"Service unavailable"}` },
		"no list":          func(string) string { return `{"resultsPerPage":0,"startIndex":0,"totalResults":91}` },
		"no record at all": func(string) string {
			return `{"resultsPerPage":0,"startIndex":0,"totalResults":0,"format":"NVD_CVE","vulnerabilities":[]}`
		},
		"ends early": func(start string) string {
			if start == "0" {
				return `{"resultsPerPage":1,"startIndex":0,"totalResults":91,"vulnerabilities":[` + record + `]}`
			}
			return `{"resultsPerPage":0,"startIndex":1,"totalResults":91,"vulnerabilities":[]}`
		},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, answer(r.URL.Query().Get("startIndex")))
		}))
		list, err := (&Feed{URL: srv.URL, Pause: time.Millisecond}).All(context.Background())
		srv.Close()
		if err == nil {
			t.Errorf("%s: believed, %d CVEs", name, len(list))
		}
	}
}
