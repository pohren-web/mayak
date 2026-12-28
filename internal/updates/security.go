package updates

// The vendor patch gap (SPEC M9.2): which security fixes MikroTik released in
// the branch a router runs (7.23.x for 7.23.4) after its version. Only inside
// the branch: a fix in 7.24 says nothing about 7.23, which may have its own.
// Security lines: entries with a CVE id or a security word, and free-text
// notices above the list that use them. MikroTik's "!)" alone does not make
// one: it marks any important change ("sessions reset after the upgrade"). The notes of the newer
// versions of every branch in use are fetched again with each version check,
// so a changelog edited after release (a CVE added later) is noticed.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

var securityWords = regexp.MustCompile(`(?i)\b(security|vulnerab\w*|exploit\w*|CVE-\d|denial[- ]of[- ]service|privilege escalation|unauthori[sz]ed|remote code|code execution|buffer overflow|injection|bypass\w*)`)

// SecurityLines: the lines of one version's notes that concern security —
// entries with a CVE id or a security word, and notices (free text above
// the list) with one.
func SecurityLines(n Notes) []Entry {
	out := []Entry{}
	for _, e := range n.Entries {
		if len(e.CVEs) > 0 || securityWords.MatchString(e.Text) || securityWords.MatchString(e.Component) {
			out = append(out, e)
		}
	}
	for _, p := range n.Other {
		if securityWords.MatchString(p) {
			out = append(out, Entry{Component: "notice", Text: p, CVEs: nonNil(cveRe.FindAllString(p, -1))})
		}
	}
	return out
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// Branch: "7.23" for 7.23.4 (and for 7.23); "" for a pre-release or something else.
func Branch(version string) string {
	v, ok := plain(version)
	if !ok {
		return ""
	}
	return fmt.Sprintf("%d.%d", v[0], v[1])
}

// Fix: a newer version of the branch with security lines.
type Fix struct {
	Version  string  `json:"version"`
	Date     string  `json:"date"`
	Lines    []Entry `json:"lines"`
	EditedAt int64   `json:"editedAt,omitempty"` // its notes changed after first seen (epoch ms)
	// SPEC M17.9: when the notes were first fetched, and - when they were
	// edited since - the security lines of the first text that the current
	// one no longer has word for word (changed or removed)
	FirstSeen int64   `json:"firstSeen,omitempty"`
	Before    []Entry `json:"before,omitempty"`
}

// compareLines marks the current security lines that the first text did not
// have word for word, and returns the lines of the first text that changed
// or went: its security lines the current text lacks, and the lines of an
// edited line's component - a line may become a security line only by the
// edit, a CVE id added weeks later (SPEC M17.9). first: every line of the
// first text (allLines). A line is its component and text.
func compareLines(now, first []Entry) []Entry {
	key := func(e Entry) string { return e.Component + string(rune(0)) + e.Text }
	had := map[string]bool{}
	for _, e := range first {
		had[key(e)] = true
	}
	has, editedComp := map[string]bool{}, map[string]bool{}
	for i := range now {
		has[key(now[i])] = true
		if now[i].Edited = !had[key(now[i])]; now[i].Edited {
			editedComp[now[i].Component] = true
		}
	}
	gone := []Entry{}
	for _, e := range first {
		if !has[key(e)] && (isSecurity(e) || editedComp[e.Component]) {
			gone = append(gone, e)
		}
	}
	return gone
}

// allLines: every entry of the notes, with the notices as lines.
func allLines(n Notes) []Entry {
	out := append([]Entry{}, n.Entries...)
	for _, p := range n.Other {
		out = append(out, Entry{Component: "notice", Text: p, CVEs: nonNil(cveRe.FindAllString(p, -1))})
	}
	return out
}

func isSecurity(e Entry) bool {
	return len(e.CVEs) > 0 || securityWords.MatchString(e.Text) || securityWords.MatchString(e.Component)
}

// newer: the versions after installed in its branch — 7.23.5, 7.23.6, …
// while notes exist (fetched or, with cachedOnly, already stored); at most 30.
func (s *Service) newer(ctx context.Context, installed string, cachedOnly bool) ([]string, error) {
	v, ok := plain(installed)
	if !ok {
		return nil, nil
	}
	var out []string
	for patch := v[2] + 1; len(out) < 30; patch++ {
		ver := fmt.Sprintf("%d.%d.%d", v[0], v[1], patch)
		if cachedOnly {
			if _, ok, err := s.Store.Notes(ctx, ver); err != nil {
				return nil, err
			} else if !ok {
				break
			}
		} else if _, err := s.Notes(ctx, ver); errors.Is(err, ErrNotFound) {
			break
		} else if err != nil {
			return nil, err
		}
		out = append(out, ver)
	}
	return out, nil
}

// Gap: the security fixes of installed's branch released after it, from the
// notes already stored (no request to MikroTik), oldest first.
func (s *Service) Gap(ctx context.Context, installed string) ([]Fix, error) {
	versions, err := s.newer(ctx, installed, true)
	if err != nil {
		return nil, err
	}
	out := []Fix{}
	for _, ver := range versions {
		text, _, err := s.Store.Notes(ctx, ver)
		if err != nil {
			return nil, err
		}
		n := ParseNotes(text)
		lines := SecurityLines(n)
		if len(lines) == 0 {
			continue
		}
		first, firstAt, edited, err := s.Store.NotesHistory(ctx, ver)
		if err != nil {
			return nil, err
		}
		fix := Fix{Version: ver, Date: n.Date, Lines: lines, EditedAt: edited, FirstSeen: firstAt}
		if edited != 0 && first != "" {
			fix.Before = compareLines(fix.Lines, allLines(ParseNotes(first)))
		}
		out = append(out, fix)
	}
	return out, nil
}

// Scan walks the branches in use (SPEC M9.2): the notes of every newer
// version are fetched — new ones stored, known ones fetched again and
// compared. OnPatch hears of a version that has security lines and was not
// known with them before (new, or edited to have them), with how many
// routers of the fleet running an older version of its branch. Not on a
// branch's first walk: what was released before is the gap the Security
// page shows, not news.
func (s *Service) Scan(ctx context.Context) {
	if !s.Enabled() || !scanning.TryLock() {
		return // off, or a scan runs already
	}
	defer scanning.Unlock()
	defer func() {
		if err := s.Store.SetSetting(ctx, scannedKey, strconv.FormatInt(time.Now().UnixMilli(), 10)); err != nil {
			slog.Warn("patch gap: scan time not stored", "err", err)
		}
	}()
	installed, err := s.Store.InstalledVersions(ctx)
	if err != nil {
		slog.Warn("patch gap: versions in use not read", "err", err)
		return
	}
	walked, before := map[string]bool{}, map[string]bool{} // branches walked: now / before this scan
	for _, b := range strings.Split(s.Store.Setting(ctx, walkedKey), ",") {
		walked[b], before[b] = b != "", b != ""
	}
	seen := map[string]bool{}
	for inst := range installed {
		branch := Branch(inst)
		if branch == "" {
			continue
		}
		known, err := s.newer(ctx, inst, true) // before this scan
		if err != nil {
			slog.Warn("patch gap", "version", inst, "err", err)
			continue
		}
		had := map[string]bool{} // versions known with security lines before this scan
		for _, v := range known {
			if !seen[v] {
				text, _, _ := s.Store.Notes(ctx, v)
				had[v] = len(SecurityLines(ParseNotes(text))) > 0
			}
		}
		for _, v := range known { // fetched again: an edited changelog is noticed
			if seen[v] {
				continue
			}
			cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
			text, err := s.Feed.Changelog(cctx, v)
			cancel()
			if err != nil {
				continue // the next scan tries again
			}
			if _, err := s.Store.RefreshNotes(ctx, v, text); err != nil {
				slog.Warn("patch gap: notes not stored", "version", v, "err", err)
			}
		}
		all, err := s.newer(ctx, inst, false) // and the versions released since
		if err != nil {
			slog.Warn("patch gap", "version", inst, "err", err)
			continue
		}
		for _, v := range all {
			if seen[v] {
				continue
			}
			seen[v] = true
			text, _, _ := s.Store.Notes(ctx, v)
			lines := SecurityLines(ParseNotes(text))
			if len(lines) > 0 && !had[v] && before[branch] && s.OnPatch != nil {
				s.OnPatch(v, branch, len(lines), behind(installed, v))
			}
		}
		walked[branch] = true
	}
	list := []string{}
	for b, ok := range walked {
		if ok {
			list = append(list, b)
		}
	}
	sort.Strings(list)
	if err := s.Store.SetSetting(ctx, walkedKey, strings.Join(list, ",")); err != nil {
		slog.Warn("patch gap: walked branches not stored", "err", err)
	}
}

// walkedKey: the branches walked at least once (no events on a first walk);
// scannedKey: when the last scan ended (epoch ms).
const (
	walkedKey  = "updates.patch.branches"
	scannedKey = "updates.patch.scanned"
)

var scanning sync.Mutex

// behind: how many routers run an older version of v's branch.
func behind(installed map[string]int, v string) int {
	n := 0
	for inst, devices := range installed {
		if olderPatch(inst, v) {
			n += devices
		}
	}
	return n
}

func olderPatch(a, b string) bool {
	x, ok1 := plain(a)
	y, ok2 := plain(b)
	return ok1 && ok2 && x[0] == y[0] && x[1] == y[1] && x[2] < y[2]
}
