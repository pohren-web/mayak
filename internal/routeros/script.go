package routeros

// Scripts on the router: any text as a RouterOS string literal, and a
// multi-line command run as one script. Verified on the CHR (RouterOS 7.24.4).

import (
	"fmt"
	"strconv"
	"strings"
)

// Quote makes a RouterOS string literal of any text. Quotes, backslashes, $
// (no variable is expanded), ? (no help is shown), line ends and every byte
// outside printable ASCII are escaped, so the router gets the text unchanged.
func Quote(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 2)
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		switch c := s[i]; c {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '$':
			b.WriteString(`\$`)
		case '?':
			b.WriteString(`\?`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if c < 0x20 || c >= 0x7f {
				fmt.Fprintf(&b, `\%02X`, c)
			} else {
				b.WriteByte(c)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}

// Literals: the string literals of a script, read back as the text they stand
// for (what Quote writes; "\n", "\0A").
func Literals(script string) []string {
	var out []string
	for i := 0; i < len(script); i++ {
		if script[i] != '"' {
			continue
		}
		var b strings.Builder
		for i++; i < len(script) && script[i] != '"'; i++ {
			if script[i] != '\\' || i+1 == len(script) {
				b.WriteByte(script[i])
				continue
			}
			i++
			switch c := script[i]; c {
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			default:
				if i+1 < len(script) && isHex(c) && isHex(script[i+1]) {
					n, _ := strconv.ParseUint(script[i:i+2], 16, 8)
					b.WriteByte(byte(n))
					i++
				} else {
					b.WriteByte(c)
				}
			}
		}
		out = append(out, b.String())
	}
	return out
}

func isHex(c byte) bool { return c >= '0' && c <= '9' || c >= 'A' && c <= 'F' }

// AsScript: over SSH exec, RouterOS runs the lines of a command one by one,
// each on its own — an error does not stop the next line, and a block that
// spans lines (:if … do={ … }) breaks. Parsed as one script, the command
// stops at the first error and blocks work (REST /execute already runs a
// script). A one-line command is left as it is.
func AsScript(cmd string) string {
	cmd = strings.TrimSpace(cmd)
	if !strings.ContainsAny(cmd, "\r\n") {
		return cmd
	}
	return "{ :local f [:parse " + Quote(cmd) + "]; $f }"
}

// DeployScript: the command that adds (or, with replace, updates) the script
// name with source, refuses to overwrite a script that is there without
// replace, checks that the router stored exactly that source, and with run
// runs it once. Several lines: it runs as one script (AsScript), so the
// first error stops it.
func DeployScript(name, source string, replace, run bool) string {
	n, q := Quote(name), Quote(source)
	find := fmt.Sprintf("[/system script find where name=%s]", n)
	var b strings.Builder
	if replace {
		fmt.Fprintf(&b, ":if ([:len %s] > 0) do={ /system script set %s source=%s } else={ /system script add name=%s source=%s }\n", find, find, q, n, q)
	} else {
		fmt.Fprintf(&b, ":if ([:len %s] > 0) do={ :error %s }\n", find, Quote("a script named "+name+" is already on this router: allow replacing it"))
		fmt.Fprintf(&b, "/system script add name=%s source=%s\n", n, q)
	}
	fmt.Fprintf(&b, ":if ([/system script get %s source] != %s) do={ :error %s }\n", find, q, Quote("the router stored a different source"))
	if run {
		fmt.Fprintf(&b, "/system script run %s\n", find)
	}
	fmt.Fprintf(&b, ":put %s", Quote("script "+name+" deployed"))
	return b.String()
}
