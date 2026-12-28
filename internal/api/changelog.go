package api

// "What's new" (queue 111): the changes of the last versions, from the
// CHANGELOG.md built into the program - nothing is asked of the internet.

import (
	"net/http"
	"regexp"
	"strings"
	"sync"

	"mayak"
	"mayak/internal/auth"
)

// ReleaseNotes: one version of the changelog. Intro: what stands before its
// list (how it was checked, the migration, the way back); Items: the list,
// each as Markdown (**bold**, `code`).
type ReleaseNotes struct {
	Version string   `json:"version"`
	Date    string   `json:"date"`
	Intro   []string `json:"intro"`
	Items   []string `json:"items"`
}

// notesShown: the versions the page lists.
const notesShown = 30

var releaseHead = regexp.MustCompile(`^## (\d+\.\d+\.\d+) — (\d{4}-\d\d-\d\d)\s*$`)

var releaseNotes = sync.OnceValue(func() []ReleaseNotes { return parseNotes(mayak.Changelog, notesShown) })

func parseNotes(text string, most int) []ReleaseNotes {
	out := []ReleaseNotes{}
	var cur *ReleaseNotes
	var open *string // the paragraph or list item the next line goes on with
	for _, line := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		if strings.HasPrefix(line, "## ") {
			cur, open = nil, nil
			if m := releaseHead.FindStringSubmatch(line); m != nil {
				if len(out) == most {
					return out
				}
				out = append(out, ReleaseNotes{Version: m[1], Date: m[2], Intro: []string{}, Items: []string{}})
				cur = &out[len(out)-1]
			}
			continue
		}
		if cur == nil {
			continue
		}
		item, isItem := strings.CutPrefix(line, "- ")
		text := strings.TrimSpace(line)
		switch {
		case isItem:
			cur.Items = append(cur.Items, strings.TrimSpace(item))
			open = &cur.Items[len(cur.Items)-1]
		case text == "":
			open = nil
		case open != nil:
			*open += " " + text
		case len(cur.Items) > 0 && line != text: // a further paragraph of an item
			open = &cur.Items[len(cur.Items)-1]
			*open += "\n" + text
		default:
			cur.Intro = append(cur.Intro, strings.TrimLeft(text, "# "))
			open = &cur.Intro[len(cur.Intro)-1]
		}
	}
	return out
}

func (s *Server) whatsNew(w http.ResponseWriter, r *http.Request, _ *auth.User) {
	if _, ok := query(w, r); !ok {
		return
	}
	writeJSON(w, http.StatusOK, releaseNotes())
}
