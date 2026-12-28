package notify

// A webhook that leaves addresses out (SPEC M16.11): a public ntfy topic is
// read by whoever knows its name, so nothing sent there should say where the
// routers are. The device's host goes, known address fields go, and whatever
// still looks like an IP address or a MAC address in a text — an error
// message, say — is replaced.

import (
	"regexp"
	"strings"
)

const noAddress = "[address]"

var addressRe = regexp.MustCompile(strings.Join([]string{
	`\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?(?::\d{1,5})?\b`,         // IPv4, with a prefix length or a port
	`\[?(?:[0-9a-fA-F]{1,4}:){3,7}[0-9a-fA-F]{1,4}\]?(?:/\d{1,3})?`, // IPv6 written out; a MAC address
	`\[?[0-9a-fA-F:]*[0-9a-fA-F]::[0-9a-fA-F:]*\]?(?:/\d{1,3})?`,    // IPv6 with "::" inside or at the end
	`\[?::[0-9a-fA-F][0-9a-fA-F:.]*\]?(?:/\d{1,3})?`,                // IPv6 starting with "::"
}, "|"))

// addressKeys: fields of an event's data that are an address and nothing else.
var addressKeys = map[string]bool{"remoteAddress": true, "address": true, "host": true, "ip": true, "ips": true, "addresses": true, "previousAddresses": true}

func withoutAddresses(p payload) payload {
	host := ""
	if p.Device != nil {
		d := *p.Device
		host, d.Host = d.Host, ""
		p.Device = &d
	}
	scrub := func(s string) string {
		if host != "" {
			s = strings.ReplaceAll(s, " ("+host+")", "") // "name (host) is offline"
			s = strings.ReplaceAll(s, host, noAddress)
		}
		s = addressRe.ReplaceAllString(s, noAddress)
		return strings.ReplaceAll(s, "("+noAddress+", ", "(") // "BGP session x ([address], AS 65001)"
	}
	p.Summary = scrub(p.Summary)
	if p.Data != nil {
		data := map[string]any{}
		for k, v := range p.Data {
			if addressKeys[k] {
				continue
			}
			data[k] = scrubValue(v, scrub)
		}
		p.Data = data
	}
	return p
}

func scrubValue(v any, scrub func(string) string) any {
	switch x := v.(type) {
	case string:
		return scrub(x)
	case []string:
		out := make([]string, len(x))
		for i, s := range x {
			out[i] = scrub(s)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = scrubValue(e, scrub)
		}
		return out
	case map[string]any:
		out := map[string]any{}
		for k, e := range x {
			if !addressKeys[k] {
				out[k] = scrubValue(e, scrub)
			}
		}
		return out
	}
	return v
}
