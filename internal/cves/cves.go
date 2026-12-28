// Package cves knows the published vulnerabilities of RouterOS (SPEC M9.1):
// the CVEs NVD lists for MikroTik RouterOS, fetched once a day from the NVD
// API (switchable: Settings → Security, NVD_FEED), matched by version range
// to the routers that run RouterOS 7. Informational only: nothing is done to
// a router. Only the product name goes to NVD, nothing about the fleet.
package cves

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"mayak/internal/routeros"
)

// Range: the RouterOS versions one CPE match of a CVE covers — one exact
// version, or bounds (any of them may be missing). A range without any
// bound ("all versions") is not matched: NVD writes it when the versions are
// not known, and it would mark every router.
type Range struct {
	Exact     string `json:"exact,omitempty"`
	StartIncl string `json:"startIncl,omitempty"`
	StartExcl string `json:"startExcl,omitempty"`
	EndIncl   string `json:"endIncl,omitempty"`
	EndExcl   string `json:"endExcl,omitempty"`
}

func (r Range) bounded() bool {
	return r.Exact != "" || r.StartIncl != "" || r.StartExcl != "" || r.EndIncl != "" || r.EndExcl != ""
}

// versionForm: a RouterOS version — 7.23.4, 7.0beta3, 6.49 — and nothing else.
var versionForm = regexp.MustCompile(`^\d+(\.\d+)*((alpha|beta|rc)\d*)?$`)

// usable: bounded, and every bound it has is a version. NVD sometimes
// writes a date instead ("through 2021-01-04", CVE-2021-3014): compared as
// a version it would hold every router; such a range is not matched, like
// one without bounds.
func (r Range) usable() bool {
	if !r.bounded() {
		return false
	}
	for _, b := range []string{r.Exact, r.StartIncl, r.StartExcl, r.EndIncl, r.EndExcl} {
		if b != "" && !versionForm.MatchString(b) {
			return false
		}
	}
	return true
}

// Contains: version v is inside the range.
func (r Range) Contains(v string) bool {
	c := routeros.CompareVersions
	switch {
	case v == "" || !r.usable():
		return false
	case r.Exact != "":
		return c(v, r.Exact) == 0
	case r.StartIncl != "" && c(v, r.StartIncl) < 0, r.StartExcl != "" && c(v, r.StartExcl) <= 0,
		r.EndIncl != "" && c(v, r.EndIncl) > 0, r.EndExcl != "" && c(v, r.EndExcl) >= 0:
		return false
	}
	return true
}

// v7: the range holds a released RouterOS 7 version (7.0 up to 7.x).
func (r Range) v7() bool {
	c := routeros.CompareVersions
	switch {
	case !r.usable():
		return false
	case r.Exact != "":
		return major(r.Exact) == 7
	case r.StartIncl != "" && major(r.StartIncl) > 7, r.StartExcl != "" && major(r.StartExcl) > 7,
		r.EndIncl != "" && c(r.EndIncl, "7.0") < 0, r.EndExcl != "" && c(r.EndExcl, "7.0") <= 0:
		return false
	}
	return true
}

// String: "7.0 ≤ v < 7.23.6", "v < 7.5", "= 7.0beta3".
func (r Range) String() string {
	if r.Exact != "" {
		return "= " + r.Exact
	}
	var lo, hi string
	switch {
	case r.StartIncl != "":
		lo = r.StartIncl + " ≤ "
	case r.StartExcl != "":
		lo = r.StartExcl + " < "
	}
	switch {
	case r.EndIncl != "":
		hi = " ≤ " + r.EndIncl
	case r.EndExcl != "":
		hi = " < " + r.EndExcl
	}
	return lo + "v" + hi
}

func major(v string) int {
	n, err := strconv.Atoi(strings.SplitN(v, ".", 2)[0])
	if err != nil {
		return -1
	}
	return n
}

// CVE: what is kept of one NVD record.
type CVE struct {
	ID          string   `json:"id"`
	Published   string   `json:"published"` // as NVD writes it, UTC: 2026-09-05T20:17:18.257
	Modified    string   `json:"modified"`
	Description string   `json:"description"`
	Severity    string   `json:"severity"` // CRITICAL, HIGH, MEDIUM, LOW, NONE; "" not scored yet
	Score       float64  `json:"score"`
	CVSS        string   `json:"cvss"`    // the version of the score: 3.1, 3.0, 2.0 or 4.0
	Vector      string   `json:"vector"`  // CVSS:3.1/AV:N/…
	ScoreBy     string   `json:"scoreBy"` // nvd@nist.gov (NVD's own, "primary") or the reporter's
	Ranges      []Range  `json:"ranges"`
	Refs        []string `json:"refs"`
}

// RouterOS7: some range of the CVE holds a RouterOS 7 version.
func (c CVE) RouterOS7() bool {
	for _, r := range c.Ranges {
		if r.v7() {
			return true
		}
	}
	return false
}

// Affects: a router running version has the CVE — RouterOS 7 only (SPEC: 6.x
// is not supported).
func (c CVE) Affects(version string) bool {
	if major(version) != 7 {
		return false
	}
	for _, r := range c.Ranges {
		if r.Contains(version) {
			return true
		}
	}
	return false
}

// Rank of a severity: CRITICAL 4 … LOW 1, NONE and unscored 0.
func Rank(severity string) int {
	return map[string]int{"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}[severity]
}

// Sort: the most severe first, then the newest.
func Sort(list []CVE) {
	sort.SliceStable(list, func(i, j int) bool {
		a, b := list[i], list[j]
		if Rank(a.Severity) != Rank(b.Severity) {
			return Rank(a.Severity) > Rank(b.Severity)
		}
		return a.Published > b.Published
	})
}

// ---- the NVD API 2.0 answer -------------------------------------------------------

type nvdPage struct {
	ResultsPerPage  int  `json:"resultsPerPage"`
	StartIndex      int  `json:"startIndex"`
	TotalResults    *int `json:"totalResults"`
	Vulnerabilities []struct {
		CVE nvdCVE `json:"cve"`
	} `json:"vulnerabilities"`
}

type nvdCVE struct {
	ID           string `json:"id"`
	Published    string `json:"published"`
	LastModified string `json:"lastModified"`
	VulnStatus   string `json:"vulnStatus"`
	Descriptions []struct {
		Lang  string `json:"lang"`
		Value string `json:"value"`
	} `json:"descriptions"`
	Metrics struct {
		V31 []nvdMetric `json:"cvssMetricV31"`
		V30 []nvdMetric `json:"cvssMetricV30"`
		V2  []nvdMetric `json:"cvssMetricV2"`
		V40 []nvdMetric `json:"cvssMetricV40"`
	} `json:"metrics"`
	Configurations []struct {
		Nodes []struct {
			CPEMatch []nvdMatch `json:"cpeMatch"`
		} `json:"nodes"`
	} `json:"configurations"`
	References []struct {
		URL string `json:"url"`
	} `json:"references"`
}

type nvdMetric struct {
	Source   string `json:"source"`
	Type     string `json:"type"` // Primary (NVD's) or Secondary (the reporter's)
	CVSSData struct {
		Version      string  `json:"version"`
		VectorString string  `json:"vectorString"`
		BaseScore    float64 `json:"baseScore"`
		BaseSeverity string  `json:"baseSeverity"` // 3.x and 4.0
	} `json:"cvssData"`
	BaseSeverity string `json:"baseSeverity"` // 2.0 keeps it here
}

type nvdMatch struct {
	Vulnerable            bool   `json:"vulnerable"`
	Criteria              string `json:"criteria"`
	VersionStartIncluding string `json:"versionStartIncluding"`
	VersionStartExcluding string `json:"versionStartExcluding"`
	VersionEndIncluding   string `json:"versionEndIncluding"`
	VersionEndExcluding   string `json:"versionEndExcluding"`
}

// Page: one answer of the NVD API.
type Page struct {
	Start, Total int
	Read         int   // records on the page, rejected ones included
	CVEs         []CVE // RouterOS records, rejected ones left out
}

// ParsePage reads one NVD API 2.0 answer (cves/2.0).
func ParsePage(data []byte) (Page, error) {
	var p nvdPage
	if err := json.Unmarshal(data, &p); err != nil {
		return Page{}, fmt.Errorf("NVD answer: %w", err)
	}
	if p.TotalResults == nil || p.Vulnerabilities == nil { // "{}", an error in JSON (audit D7)
		return Page{}, errors.New("NVD answer: not a list of CVEs")
	}
	out := Page{Start: p.StartIndex, Total: *p.TotalResults, Read: len(p.Vulnerabilities), CVEs: []CVE{}}
	for _, v := range p.Vulnerabilities {
		if c, ok := convert(v.CVE); ok {
			out.CVEs = append(out.CVEs, c)
		}
	}
	return out, nil
}

func convert(n nvdCVE) (CVE, bool) {
	if n.ID == "" || n.VulnStatus == "Rejected" {
		return CVE{}, false
	}
	c := CVE{ID: n.ID, Published: n.Published, Modified: n.LastModified, Ranges: []Range{}, Refs: []string{}}
	for _, d := range n.Descriptions {
		if d.Lang == "en" {
			c.Description = d.Value
			break
		}
	}
	if m, ver, ok := score(n); ok {
		c.Score, c.CVSS, c.Vector, c.ScoreBy = m.CVSSData.BaseScore, ver, m.CVSSData.VectorString, m.Source
		c.Severity = strings.ToUpper(m.CVSSData.BaseSeverity)
		if c.Severity == "" {
			c.Severity = strings.ToUpper(m.BaseSeverity)
		}
	}
	seen := map[Range]bool{}
	for _, cfg := range n.Configurations {
		for _, node := range cfg.Nodes {
			for _, m := range node.CPEMatch {
				if r, ok := routerOSRange(m); ok && !seen[r] {
					seen[r] = true
					c.Ranges = append(c.Ranges, r)
				}
			}
		}
	}
	if len(c.Ranges) == 0 {
		return CVE{}, false
	}
	for _, r := range n.References {
		if u, err := url.Parse(r.URL); err == nil && (u.Scheme == "https" || u.Scheme == "http") && len(c.Refs) < 8 {
			c.Refs = append(c.Refs, r.URL)
		}
	}
	return c, true
}

// score: NVD's own (primary) score first, CVSS 3.1 > 3.0 > 2.0 (SPEC M9.1);
// without one, the reporter's in the same order, then its 4.0.
func score(n nvdCVE) (nvdMetric, string, bool) {
	kinds := []struct {
		list []nvdMetric
		ver  string
	}{{n.Metrics.V31, "3.1"}, {n.Metrics.V30, "3.0"}, {n.Metrics.V2, "2.0"}, {n.Metrics.V40, "4.0"}}
	for _, primary := range []bool{true, false} {
		for _, k := range kinds {
			for _, m := range k.list {
				if (m.Type == "Primary") == primary {
					return m, k.ver, true
				}
			}
		}
	}
	return nvdMetric{}, "", false
}

// routerOSRange: the versions a vulnerable "cpe:2.3:o:mikrotik:routeros:…"
// match covers. A hardware or another product's match is not one.
func routerOSRange(m nvdMatch) (Range, bool) {
	p := strings.Split(m.Criteria, ":")
	if !m.Vulnerable || len(p) < 7 || p[0] != "cpe" || p[2] != "o" || p[3] != "mikrotik" || p[4] != "routeros" {
		return Range{}, false
	}
	wild := func(s string) bool { return s == "*" || s == "-" || s == "" }
	if !wild(p[5]) {
		v := p[5]
		if !wild(p[6]) {
			v += p[6] // 7.0 + beta3
		}
		return Range{Exact: v}, true
	}
	return Range{StartIncl: m.VersionStartIncluding, StartExcl: m.VersionStartExcluding,
		EndIncl: m.VersionEndIncluding, EndExcl: m.VersionEndExcluding}, true
}
