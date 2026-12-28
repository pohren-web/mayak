package routeros

// Changing a WireGuard peer that is there (SPEC M4.7, queue 139): switched off
// and on, another name or address, deleted. A peer may be the very tunnel Mayak
// comes through, so the router is asked first (WGLook) which way it answers
// Mayak; internal/api decides with it, and what may cut Mayak off goes under an
// undo timer (ADR-0013).

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// WGPeerNow is a peer as the router has it, and Mayak's ways to the router.
type WGPeerNow struct {
	Found    bool
	Name     string
	HasName  bool // RouterOS before peers had names: the comment is all there is
	Comment  string
	Allowed  []netip.Prefix
	Disabled bool
	Ways     []WGWay
}

// WGWay: from where somebody is signed in to the router, Mayak among them, and
// the interface the router answers there through; "" = not known.
type WGWay struct {
	Remote netip.Addr
	Out    string
}

func wgVars(iface, key string) string {
	return fmt.Sprintf(":local w %s\n:local k %s\n:local x [/interface wireguard peers find where public-key=$k and interface=$w]\n", Quote(iface), Quote(key))
}

// WGLook reads the peer. Only reads.
func WGLook(iface, key string) string {
	return "# mayak wg look\n" + wgVars(iface, key) + `:foreach i in=$x do={ :put ("peer " . [:serialize to=json {"comment"=[/interface wireguard peers get $i comment];"allowed"=[/interface wireguard peers get $i allowed-address];"disabled"=[/interface wireguard peers get $i disabled]}]) }
:if ([:len $x] = 1) do={ :do { :local f [:parse (":put (\"name \" . [:serialize to=json {\"name\"=[/interface wireguard peers get " . [:pick $x 0] . " name]}])")]; $f } on-error={} }
` + signedIn(`:local o ""; :do { :set o ([/ip route check [:toip $r] once as-value]->"interface") } on-error={}; :put ("way " . [:serialize to=json {"remote"=$r;"out"=$o}])`) + `:put "end"`
}

// ParseWGLook reads the answer; one cut short is an error.
func ParseWGLook(out string) (p WGPeerNow, err error) {
	ended, peers := false, 0
	for _, l := range strings.Split(strings.ReplaceAll(out, "\r", ""), "\n") {
		kind, text, _ := strings.Cut(strings.TrimSpace(l), " ")
		if kind == "" {
			continue
		}
		if kind == "end" {
			ended = true
			continue
		}
		var v map[string]any
		d := json.NewDecoder(strings.NewReader(text))
		d.UseNumber()
		if err := d.Decode(&v); err != nil {
			return p, fmt.Errorf("unexpected line %q", l)
		}
		switch kind {
		case "peer":
			peers++
			p.Comment, p.Disabled = jsonText(v["comment"]), jsonText(v["disabled"]) == "true"
			for _, a := range strings.FieldsFunc(jsonText(v["allowed"]), func(r rune) bool { return r == ',' || r == ';' }) {
				n, err := netip.ParsePrefix(a)
				if one, e := netip.ParseAddr(a); e == nil {
					n, err = netip.PrefixFrom(one, one.BitLen()), nil
				}
				if err != nil {
					return p, fmt.Errorf("unexpected address %q", a)
				}
				p.Allowed = append(p.Allowed, n)
			}
		case "name":
			p.Name, p.HasName = jsonText(v["name"]), true
		case "way":
			w := WGWay{Out: jsonText(v["out"])}
			if a, err := netip.ParseAddr(jsonText(v["remote"])); err == nil {
				w.Remote = a.Unmap()
			}
			p.Ways = append(p.Ways, w)
		default:
			return p, fmt.Errorf("unexpected line %q", l)
		}
	}
	if !ended {
		return p, errors.New("the answer of the router was cut short")
	}
	p.Found = peers == 1
	return p, nil
}

const wgOne = `:if ([:len $x] != 1) do={ :error "mayak-wg gone" }
`

// WGSetDisabled switches the peer off or on.
func WGSetDisabled(iface, key string, off bool) string {
	verb, yes, is := "enable", "no", "!disabled"
	if off {
		verb, yes, is = "disable", "yes", "disabled"
	}
	return "# mayak wg " + verb + "\n" + wgVars(iface, key) + wgOne + "/interface wireguard peers set $x disabled=" + yes +
		"\n:if ([:len [/interface wireguard peers find where public-key=$k and interface=$w and " + is + "]] != 1) do={ :error \"mayak-wg unconfirmed\" }\n:put \"" + wgDone + "\""
}

// WGSet gives the peer these addresses, comment and - when RouterOS has names
// for peers - this name ("": left as it is).
func WGSet(iface, key, name, comment string, allowed []netip.Prefix) string {
	list := make([]string, len(allowed))
	for i, a := range allowed {
		list[i] = a.String()
	}
	s := "# mayak wg change\n" + wgVars(iface, key) + ":local c " + Quote(comment) + "\n" + wgOne +
		"/interface wireguard peers set $x comment=$c allowed-address=" + strings.Join(list, ",") + "\n"
	if name != "" {
		s += ":local f [:parse " + Quote("/interface wireguard peers set [find where public-key="+Quote(key)+" and interface="+Quote(iface)+"] name="+Quote(name)) + "]; $f\n"
	}
	return s + ":put \"" + wgDone + "\""
}

// WGRemove deletes the peer.
func WGRemove(iface, key string) string {
	return "# mayak wg delete\n" + wgVars(iface, key) + wgOne + `/interface wireguard peers remove $x
:if ([:len [/interface wireguard peers find where public-key=$k and interface=$w]] != 0) do={ :error "mayak-wg unconfirmed" }
:put "` + wgDone + `"`
}
