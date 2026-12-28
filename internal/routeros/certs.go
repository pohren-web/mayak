package routeros

import (
	"strings"
	"time"
)

// Cert is a certificate of the router: what /certificate lists, without keys.
type Cert struct {
	Name, CommonName string
	InvalidAfter     time.Time
}

// certTimeLayouts: RouterOS 7 writes "2036-10-11 14:07:15"; older 7.x builds
// wrote "oct/11/2036 14:07:15". The router's clock zone is not said: taken
// as UTC, which moves the end by hours at most.
var certTimeLayouts = []string{"2006-01-02 15:04:05", "Jan/02/2006 15:04:05", "jan/02/2006 15:04:05"}

func parseCertTime(s string) (time.Time, bool) {
	s = strings.TrimSpace(s)
	for _, l := range certTimeLayouts {
		if t, err := time.Parse(l, s); err == nil {
			return t, true
		}
	}
	// "oct/11/2036": Go wants the month capitalised
	if len(s) > 3 {
		if t, err := time.Parse("Jan/02/2006 15:04:05", strings.ToUpper(s[:1])+s[1:]); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

// CertsFromRecords reads the certificates that say when they end; one
// without "invalid-after" (a request not signed yet) is left out.
func CertsFromRecords(recs []Record) []Cert {
	out := []Cert{}
	for _, r := range recs {
		t, ok := parseCertTime(r["invalid-after"])
		if !ok || r["name"] == "" {
			continue
		}
		out = append(out, Cert{Name: r["name"], CommonName: r["common-name"], InvalidAfter: t})
	}
	return out
}
