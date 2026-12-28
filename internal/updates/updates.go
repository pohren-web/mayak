// Package updates knows the RouterOS releases (SPEC M6.6): the latest
// version of each channel and the release notes, from MikroTik's public
// upgrade server — the same place a router asks when it checks for updates.
// Only versions and notes are fetched; nothing about the fleet is sent. The
// feed can be switched off (Settings: updates.feed, ROUTEROS_FEED=off).
package updates

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"mayak/internal/routeros"
)

// Channels in the order they are shown.
var Channels = []string{"stable", "long-term", "testing", "development"}

// DefaultURL of MikroTik's upgrade server.
const DefaultURL = "https://upgrade.mikrotik.com/routeros"

// Release: the latest version of a channel.
type Release struct {
	Channel  string    `json:"channel"`
	Version  string    `json:"version"`
	Released time.Time `json:"released"`
}

// ErrNotFound: the server has no such file (no release notes for a version).
var ErrNotFound = errors.New("not on the upgrade server")

// Feed reads the upgrade server.
type Feed struct {
	URL  string // DefaultURL, or a mirror / a test server
	HTTP *http.Client
}

func (f *Feed) get(ctx context.Context, path string, limit int64) (string, error) {
	c := f.HTTP
	if c == nil {
		c = &http.Client{Timeout: 20 * time.Second}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(f.URL, "/")+"/"+path, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "Mayak")
	resp, err := c.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit))
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return "", ErrNotFound
	case resp.StatusCode != http.StatusOK:
		return "", fmt.Errorf("%s: HTTP %d", path, resp.StatusCode)
	}
	return string(body), err
}

var newestRe = regexp.MustCompile(`^(\d+\.\d+(?:\.\d+)?(?:(?:alpha|beta|rc)\d+)?)\s+(\d+)\s*$`)

// ParseNewest reads NEWESTa7.<channel>: "7.24.4 1789558341" — the version
// and its release time.
func ParseNewest(text string) (string, time.Time, error) {
	m := newestRe.FindStringSubmatch(strings.TrimSpace(text))
	if m == nil {
		return "", time.Time{}, fmt.Errorf("unexpected answer %q", strings.TrimSpace(text))
	}
	sec, _ := strconv.ParseInt(m[2], 10, 64)
	return m[1], time.Unix(sec, 0).UTC(), nil
}

// Latest: the newest release of every channel. A channel that fails is left
// out; the error says which.
func (f *Feed) Latest(ctx context.Context) ([]Release, error) {
	var out []Release
	var errs []error
	for _, ch := range Channels {
		text, err := f.get(ctx, "NEWESTa7."+ch, 256)
		if err == nil {
			var r Release
			r.Channel = ch
			r.Version, r.Released, err = ParseNewest(text)
			if err == nil {
				out = append(out, r)
				continue
			}
		}
		errs = append(errs, fmt.Errorf("%s: %w", ch, err))
	}
	return out, errors.Join(errs...)
}

// Changelog fetches the release notes of one version.
func (f *Feed) Changelog(ctx context.Context, version string) (string, error) {
	if !newestRe.MatchString(version + " 0") {
		return "", fmt.Errorf("not a RouterOS version: %q", version)
	}
	return f.get(ctx, version+"/CHANGELOG", 1<<20)
}

// ---- release notes -----------------------------------------------------------

// Entry is one line of release notes: "*) component - text"; "!)" marks an
// important change.
type Entry struct {
	Important bool     `json:"important"`
	Component string   `json:"component"`
	Text      string   `json:"text"`
	CVEs      []string `json:"cves"`
	// Edited: a security line not in the notes as first seen - added, or
	// changed by the vendor afterwards (SPEC M17.9)
	Edited bool `json:"edited,omitempty"`
}

// Notes: the release notes of one version.
type Notes struct {
	Version string   `json:"version"`
	Date    string   `json:"date"`
	Entries []Entry  `json:"entries"` // important and CVE lines first, then by component
	Other   []string `json:"other"`   // paragraphs that are not entries (instructions, links)
}

var (
	headRe  = regexp.MustCompile(`^What's new in (\S+) \(([^)]*)\):?\s*$`)
	entryRe = regexp.MustCompile(`^([*!])\)\s*(?:([A-Za-z0-9][A-Za-z0-9 ._/+,-]*?)\s+-\s+)?(.+)$`) // "ipsec,ike2 - …"
	cveRe   = regexp.MustCompile(`CVE-\d{4}-\d{4,}`)
)

// ParseNotes reads a CHANGELOG file. Continuation lines join their entry.
func ParseNotes(text string) Notes {
	n := Notes{Entries: []Entry{}, Other: []string{}}
	var cur *Entry
	var para []string
	flush := func() {
		if len(para) > 0 {
			n.Other = append(n.Other, strings.Join(para, " "))
			para = nil
		}
	}
	for _, raw := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(raw)
		switch {
		case line == "":
			cur = nil
			flush()
		case headRe.MatchString(line):
			m := headRe.FindStringSubmatch(line)
			n.Version, n.Date = m[1], m[2]
			cur = nil
		case entryRe.MatchString(line):
			flush()
			m := entryRe.FindStringSubmatch(line)
			n.Entries = append(n.Entries, Entry{Important: m[1] == "!", Component: strings.ToLower(m[2]), Text: m[3]})
			cur = &n.Entries[len(n.Entries)-1]
		case cur != nil && (strings.HasPrefix(raw, " ") || strings.HasPrefix(raw, "\t")):
			cur.Text += " " + line
		default:
			cur = nil
			para = append(para, line)
		}
	}
	flush()
	for i := range n.Entries {
		n.Entries[i].CVEs = cveRe.FindAllString(n.Entries[i].Text, -1)
		if n.Entries[i].CVEs == nil {
			n.Entries[i].CVEs = []string{}
		}
	}
	sort.SliceStable(n.Entries, func(i, j int) bool {
		a, b := n.Entries[i], n.Entries[j]
		ra, rb := rank(a), rank(b)
		if ra != rb {
			return ra < rb
		}
		return a.Component < b.Component
	})
	return n
}

func rank(e Entry) int {
	switch {
	case e.Important || len(e.CVEs) > 0:
		return 0
	default:
		return 1
	}
}

// ---- the versions between two ----------------------------------------------------

// maxMissing: versions asked for that do not exist, before Steps gives up.
const maxMissing = 40

// Steps: the stable/long-term versions after installed up to and including
// target, in order — e.g. 7.23.5 → 7.24.2: 7.23.6, 7.23.7, 7.24, 7.24.1,
// 7.24.2. The last patch of a minor is not known ahead: exists says whether
// a version has release notes (it stops that minor). At most max versions.
// Pre-releases are not walked: only target itself.
func Steps(installed, target string, exists func(string) bool, max int) []string {
	iv, ok1 := plain(installed)
	tv, ok2 := plain(target)
	if !ok1 || !ok2 || iv[0] != tv[0] || routeros.CompareVersions(installed, target) >= 0 {
		if routeros.CompareVersions(installed, target) < 0 {
			return []string{target}
		}
		return nil
	}
	// "7.0" to "7.9223372036854775807" is a version, too: how many are asked
	// for is limited, not only how many are found (each is a query, and with
	// the feed on a request to MikroTik)
	asked := 0
	var out []string
	for minor := iv[1]; minor <= tv[1] && len(out) < max && asked < max+maxMissing; minor++ {
		start := 0
		if minor == iv[1] {
			start = iv[2] + 1
		}
		for patch := start; len(out) < max; patch++ {
			if minor == tv[1] && patch > tv[2] {
				break
			}
			v := fmt.Sprintf("%d.%d", iv[0], minor)
			if patch > 0 {
				v += fmt.Sprintf(".%d", patch)
			}
			if minor == tv[1] && patch == tv[2] {
				out = append(out, v) // the target exists by definition
				break
			}
			asked++
			if !exists(v) {
				break
			}
			out = append(out, v)
		}
	}
	return out
}

// plain: "7.24.4" -> [7 24 4]; false for a pre-release or another major.
func plain(v string) ([3]int, bool) {
	var out [3]int
	words := strings.Fields(v)
	if len(words) == 0 {
		return out, false
	}
	parts := strings.Split(words[0], ".")
	if len(parts) < 2 || len(parts) > 3 {
		return out, false
	}
	for i, p := range parts {
		n, err := strconv.ParseUint(p, 10, 31) // digits only: "-1" is no part of a version
		if err != nil {
			return out, false
		}
		out[i] = int(n)
	}
	return out, true
}
