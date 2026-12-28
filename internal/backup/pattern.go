package backup

import (
	"errors"
	"slices"
	"strings"
)

// Pattern: a rule of the reference configuration (SPEC M7.12): the menu and
// the words a command must have, in any order, e.g.
//
//	/ip service set telnet disabled=yes
//	/ip firewall filter add chain=input action=drop
//
// A word is a whole one (address=10.0.0.1 is not address=10.0.0.10); "*" in
// it stands for any text; upper and lower case are the same.
type Pattern struct{ words []string }

// ParsePattern reads a rule as it is typed.
func ParsePattern(text string) (Pattern, error) {
	text = strings.TrimSpace(text)
	if !strings.HasPrefix(text, "/") {
		return Pattern{}, errors.New("the rule starts with the menu, as in an export: /ip service set telnet disabled=yes")
	}
	w, ok := words(text[1:])
	if !ok {
		return Pattern{}, errors.New("the rule has a quote that is not closed")
	}
	// "/ip/firewall/filter add" is "/ip firewall filter add"
	if len(w) > 0 && !strings.ContainsAny(w[0], "=\"") {
		w = append(strings.Split(strings.TrimSuffix(w[0], "/"), "/"), w[1:]...)
	}
	if len(w) == 0 || slices.Contains(w, "") {
		return Pattern{}, errors.New("the rule starts with the menu, as in an export: /ip service set telnet disabled=yes")
	}
	return Pattern{w}, nil
}

// Match: is st such a command. One that is switched off (disabled=yes) does
// nothing on the router and counts only when the rule itself speaks of it.
func (p Pattern) Match(st Statement) bool {
	section := strings.Fields(strings.ToLower(strings.TrimPrefix(st.Section, "/")))
	if len(p.words) < len(section) || !slices.Equal(p.words[:len(section)], section) {
		return false
	}
	have, _ := words(st.Text)
	want := p.words[len(section):]
	if slices.Contains(have, "disabled=yes") && !slices.ContainsFunc(want, func(w string) bool { return strings.HasPrefix(w, "disabled=") }) {
		return false
	}
	for _, w := range want {
		if !slices.ContainsFunc(have, func(h string) bool { return like(h, w) }) {
			return false
		}
	}
	return true
}

// words: a command's words in lower case, without quotes and escapes, a line
// break or tab in them as a space; false: a quote is not closed.
func words(s string) (out []string, ok bool) {
	list, ok := split(s)
	for _, w := range list {
		out = append(out, strings.ToLower(blank.Replace(unquote(w))))
	}
	return out, ok
}

var blank = strings.NewReplacer("\r", " ", "\n", " ", "\t", " ")

// like: s is pattern, where "*" stands for any text.
func like(s, pattern string) bool {
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return s == pattern
	}
	if !strings.HasPrefix(s, parts[0]) {
		return false
	}
	s = s[len(parts[0]):]
	last := parts[len(parts)-1]
	for _, x := range parts[1 : len(parts)-1] {
		i := strings.Index(s, x)
		if i < 0 {
			return false
		}
		s = s[i+len(x):]
	}
	return strings.HasSuffix(s, last)
}
