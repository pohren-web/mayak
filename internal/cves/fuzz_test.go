package cves

// Fuzz test of the NVD answer (overnight fuzzing,
// the review of 2026-12-17).

import (
	"os"
	"path/filepath"
	"testing"
)

// FuzzParsePage: any answer of the NVD API; matching any version against
// what it gives never panics; a CVE taken has a range; Sort keeps them.
func FuzzParsePage(f *testing.F) {
	if b, err := os.ReadFile(filepath.Join("..", "..", "test", "fixtures", "nvd", "routeros-2026-10-01.json")); err == nil {
		f.Add(string(b), "7.24.4")
	}
	f.Add(`{"vulnerabilities":[{"cve":{"id":"CVE-1","configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:o:mikrotik:routeros:*:*:*:*:*:*:*:*","versionEndExcluding":"7.10"}]}]}]}}]}`, "7.9")
	f.Add(`{"vulnerabilities":[{"cve":{"id":"CVE-2","configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:o:mikrotik:routeros:7.0:beta3:*"}]}]}]}}]}`, "7.0beta3")
	f.Add(`{"vulnerabilities":[{"cve":{"id":"CVE-3","configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:o:mikrotik:routeros:*:*","versionStartIncluding":" "}]}]}]}}]}`, "7.1")
	f.Fuzz(func(t *testing.T, data, version string) {
		p, err := ParsePage([]byte(data))
		if err != nil {
			return
		}
		for _, c := range p.CVEs {
			if len(c.Ranges) == 0 || c.ID == "" {
				t.Fatalf("CVE without a range or id: %+v", c)
			}
			c.Affects(version)
			c.RouterOS7()
			for _, r := range c.Ranges {
				_ = r.String()
				r.Contains(version)
			}
		}
		n := len(p.CVEs)
		Sort(p.CVEs)
		if len(p.CVEs) != n {
			t.Fatal("Sort lost CVEs")
		}
	})
}
