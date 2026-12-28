package netmap

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// Group is a department: whose things a word at the beginning of a name or of
// a part of a port comment tells. Its own name is such a word too.
type Group struct {
	ID    int64
	Name  string
	Words []string
}

// Why a thing is in a department.
const (
	ByHand   = "hand"   // said of this thing
	ByPort   = "port"   // said of its port
	ByLabel  = "label"  // the comment of the port says it
	ByName   = "name"   // its own name says it
	ByDevice = "device" // said of all that is on the switch
)

// Placed: the department of a thing (0: none) and why. Unsure: what the port
// says and what the thing says are not the same department.
type Placed struct {
	Group  int64
	By     string
	Unsure bool
}

// GroupOf finds the department of a thing. hand, port, device: what was said
// of it, of its port and of its switch (0: nothing); label: the comment of
// the port; names: what the thing is called. What somebody said of the thing
// or the port goes first, then the words, then the switch.
func GroupOf(groups []Group, hand, port, device int64, label string, names ...string) Placed {
	switch {
	case hand != 0:
		return Placed{Group: hand, By: ByHand}
	case port != 0:
		return Placed{Group: port, By: ByPort}
	}
	byLabel, sureL := byWords(groups, label)
	byName, sureN := byWords(groups, names...)
	switch {
	case byLabel != 0:
		return Placed{byLabel, ByLabel, !sureL || byName != 0 && byName != byLabel}
	case byName != 0:
		return Placed{byName, ByName, !sureN}
	case device != 0:
		return Placed{Group: device, By: ByDevice}
	}
	return Placed{}
}

// byWords: the group with the longest word any of the texts has at the
// beginning of a word of its own. sure: no other group has one as long.
func byWords(groups []Group, texts ...string) (id int64, sure bool) {
	best := 0
	for _, g := range groups {
		for _, w := range append([]string{g.Name}, g.Words...) {
			w = strings.ToLower(strings.TrimSpace(w))
			n := utf8.RuneCountInString(w)
			if n < 2 || n < best {
				continue
			}
			for _, t := range texts {
				if !begins(strings.ToLower(t), w) {
					continue
				}
				if n > best {
					best, id, sure = n, g.ID, true
				} else if g.ID != id {
					sure = false
				}
			}
		}
	}
	return id, sure
}

// begins: word is in text, not in the middle of another word. Digits end a
// word ("buh2"), so "pc" is found in "1pc".
func begins(text, word string) bool {
	for at := 0; ; {
		i := strings.Index(text[at:], word)
		if i < 0 {
			return false
		}
		before, _ := utf8.DecodeLastRuneInString(text[:at+i])
		if at+i == 0 || !unicode.IsLetter(before) {
			return true
		}
		_, n := utf8.DecodeRuneInString(text[at+i:])
		at += i + n
	}
}
