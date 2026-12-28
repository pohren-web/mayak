package routeros

import (
	"strings"
	"unicode/utf8"
)

// Text makes the text of a router UTF-8. RouterOS keeps names and comments as
// the bytes it was given: a Windows computer tells the DHCP server its name in
// the DOS code page 866, WinBox writes comments in Windows-1251. The code page
// is judged for each run of such bytes: the one in which all of them are
// letters, 1251 first. What is neither is left as it is.
func Text(s string) string {
	if utf8.ValidString(s) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		end := i
		for end < len(s) && (s[end] >= 0x80) == (s[i] >= 0x80) {
			end++
		}
		if run := s[i:end]; utf8.ValidString(run) {
			b.WriteString(run)
		} else {
			b.WriteString(oldPage(run))
		}
		i = end
	}
	return b.String()
}

func oldPage(run string) string {
	for _, page := range []func(byte) rune{cp1251, cp866} {
		var b strings.Builder
		for i := 0; i < len(run); i++ {
			r := page(run[i])
			if r == 0 {
				break
			}
			b.WriteRune(r)
		}
		if utf8.RuneCountInString(b.String()) == len(run) {
			return b.String()
		}
	}
	return run
}

// the letters of the page; 0: no letter
func cp1251(c byte) rune {
	if c >= 0xC0 {
		return 'А' + rune(c-0xC0)
	}
	return map[byte]rune{0xA8: 'Ё', 0xB8: 'ё', 0xAA: 'Є', 0xBA: 'є', 0xAF: 'Ї', 0xBF: 'ї', 0xB2: 'І', 0xB3: 'і', 0xA5: 'Ґ', 0xB4: 'ґ', 0xB9: '№'}[c]
}

func cp866(c byte) rune {
	switch {
	case c >= 0x80 && c <= 0xAF:
		return 'А' + rune(c-0x80)
	case c >= 0xE0 && c <= 0xEF:
		return 'р' + rune(c-0xE0)
	}
	return map[byte]rune{0xF0: 'Ё', 0xF1: 'ё', 0xF2: 'Є', 0xF3: 'є', 0xF4: 'Ї', 0xF5: 'ї', 0xFC: '№'}[c]
}
