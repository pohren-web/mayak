package backup

import (
	"strconv"
	"strings"

	"mayak/internal/poller"
	"mayak/internal/routeros"
)

// Command: a command of an export taken apart.
type Command struct {
	Verb   string  // add, set, ...
	Target string  // what a "set" is about: telnet, 0, [ find default-name=ether1 ]; "": the menu itself
	Params []Param // in the order written
}

// Param: a parameter of a command. One that is unset ("!keepalive") has no
// value and keeps its "!".
type Param struct {
	Name  string
	Value string // as written, quotes and escapes included
}

// ParseCommand takes a command of an export apart; false: a quote or a
// bracket is not closed, or it does not begin with a verb.
func ParseCommand(text string) (Command, bool) {
	list, ok := split(text)
	if !ok || len(list) == 0 || strings.ContainsAny(list[0], "=[\"") {
		return Command{}, false
	}
	c := Command{Verb: list[0]}
	var target []string
	depth := 0
	for _, w := range list[1:] {
		name, value, isParam := strings.Cut(w, "=")
		switch {
		case w == "[":
			depth++
			target = append(target, w)
		case w == "]":
			depth--
			target = append(target, w)
		case depth > 0:
			target = append(target, w)
		case isParam && !strings.Contains(name, `"`):
			c.Params = append(c.Params, Param{name, value})
		case strings.HasPrefix(w, "!"):
			c.Params = append(c.Params, Param{Name: w})
		default:
			target = append(target, w)
		}
	}
	c.Target = strings.Join(target, " ")
	return c, depth == 0
}

// split cuts a command at the spaces outside quotes; false: a quote is not
// closed.
func split(s string) (out []string, ok bool) {
	start, quoted := -1, false // of the word being read; between quotes
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !quoted && (c == ' ' || c == '\t') {
			if start >= 0 {
				out, start = append(out, s[start:i]), -1
			}
			continue
		}
		if start < 0 {
			start = i
		}
		if c == '"' {
			quoted = !quoted
		} else if quoted && c == '\\' {
			i++
		}
	}
	if start >= 0 {
		out = append(out, s[start:])
	}
	return out, !quoted
}

// unquote: what a word of a command says, without its quotes and escapes.
func unquote(w string) string {
	if !strings.Contains(w, `"`) {
		return w
	}
	var b strings.Builder
	quoted := false
	hex := func(c byte) int { return strings.IndexByte("0123456789ABCDEF", c) }
	for i := 0; i < len(w); i++ {
		c := w[i]
		if c == '"' {
			quoted = !quoted
			continue
		}
		if !quoted || c != '\\' || i+1 == len(w) {
			b.WriteByte(c)
			continue
		}
		i++
		if i+1 < len(w) && hex(w[i]) >= 0 && hex(w[i+1]) >= 0 { // \D0: a byte
			b.WriteByte(byte(hex(w[i])<<4 | hex(w[i+1])))
			i++
		} else if n := strings.IndexByte("rnt_", w[i]); n >= 0 {
			b.WriteByte("\r\n\t "[n])
		} else {
			b.WriteByte(w[i])
		}
	}
	return b.String()
}

// records: the entries an export adds in a menu, as a print of the router
// shows them, each with the line it stands on. What RouterOS adds itself
// (dynamic entries) is not in an export.
func records(commands []Statement, menu string) []routeros.Record {
	out := []routeros.Record{}
	for _, st := range commands {
		if st.Section != menu {
			continue
		}
		c, ok := ParseCommand(st.Text)
		if !ok || c.Verb != "add" {
			continue
		}
		r := routeros.Record{poller.LineKey: strconv.Itoa(st.Line)}
		for _, p := range c.Params {
			r[p.Name] = unquote(p.Value)
		}
		out = append(out, r)
	}
	return out
}

// settings: what an export sets of a menu that is one record (/ip dns);
// what is not there has its default.
func settings(commands []Statement, menu string) routeros.Record {
	r := routeros.Record{}
	for _, st := range commands {
		if st.Section != menu {
			continue // before it is parsed: a big export has thousands of commands of other menus
		}
		if c, ok := ParseCommand(st.Text); ok && c.Verb == "set" && c.Target == "" {
			for _, p := range c.Params {
				r[p.Name] = unquote(p.Value)
			}
		}
	}
	return r
}

// inputTables: the tables the judge of open services reads from a router
// (the "input" area), out of a backup.
func inputTables(commands []Statement) []poller.ConfigTable {
	table := func(name string, rows []routeros.Record) poller.ConfigTable {
		return poller.ConfigTable{Name: name, Rows: rows, Total: len(rows)}
	}
	return []poller.ConfigTable{
		table("Lists", records(commands, "/interface list")),
		table("Members", records(commands, "/interface list member")),
		table("Filter", records(commands, "/ip firewall filter")),
		table("Raw", records(commands, "/ip firewall raw")),
		table("DNS", []routeros.Record{settings(commands, "/ip dns")}),
	}
}
