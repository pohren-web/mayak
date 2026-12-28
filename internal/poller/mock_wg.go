package poller

// WireGuard peers of the simulator (queue 128): the two every router with a
// WireGuard interface has, and those a command added while the program runs.

import (
	"fmt"
	"maps"
	"strings"
	"time"

	"mayak/internal/fleet"
	"mayak/internal/routeros"
)

var mockWG = map[int64][]rec{} // device -> its peers once a command changed them (mockState held)

func mockWGPeers(id int64) []rec {
	mockState.Lock()
	defer mockState.Unlock()
	return mockWGHeld(id)
}

func mockWGHeld(id int64) []rec {
	if l, ok := mockWG[id]; ok {
		return copyRecs(l)
	}
	return []rec{{".id": "*1", "interface": "wg-home", "name": "laptop-anna", "public-key": "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=", "preshared-key": "never-shown",
		"endpoint-address": "203.0.113.50", "endpoint-port": "51820", "allowed-address": "10.99.0.2/32", "last-handshake": "1m12s", "rx": "73400320", "tx": "9437184"},
		{".id": "*2", "interface": "wg-home", "name": "phone", "public-key": "HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=", "allowed-address": "10.99.0.3/32", "rx": "0", "tx": "0"}}
}

func copyRecs(list []rec) []rec {
	out := make([]rec, len(list))
	for i, r := range list {
		out[i] = maps.Clone(r)
	}
	return out
}

func mockWGAdd(t fleet.Target, readOnly bool, script string) (string, error, bool) {
	rest, ok := strings.CutPrefix(script, "# mayak wg add\n")
	if !ok {
		return "", nil, false
	}
	text := routeros.Literals(rest)
	_, allowed, _ := strings.Cut(rest, " allowed-address=")
	allowed, _, _ = strings.Cut(allowed, "\n")
	mockState.Lock()
	defer mockState.Unlock()
	list := mockWGHeld(t.ID)
	for _, p := range list {
		for _, a := range strings.Split(allowed, ",") {
			if strings.Contains(","+p["allowed-address"]+",", ","+a+",") {
				return "", &CommandError{Line: "mayak-wg taken " + a[:strings.IndexByte(a, '/')] + " (:error; line 8)"}, true
			}
		}
	}
	if readOnly {
		return "", &CommandError{Line: "not enough permissions (9) (/interface/wireguard/peers/add; line 12)"}, true
	}
	mockWG[t.ID] = append(list, rec{".id": fmt.Sprintf("*%X", 16+len(list)), "interface": text[0], "public-key": text[1], "name": text[2], "comment": text[2],
		"allowed-address": allowed, "rx": "0", "tx": "0"})
	return "mayak-wg done\r\n", nil, true
}

// mockWGEdit (queue 139): the scripts of routeros/wgedit.go by their first
// line. A router tagged sim-wg-way answers Mayak through the peer 10.99.0.2,
// one tagged sim-wg-unknown does not say how, the others through ether1. On
// one tagged sim-wg-cut switching a peer off cuts the router off all the same.
func mockWGEdit(t fleet.Target, readOnly bool, script string) (string, error, bool) {
	first, rest, _ := strings.Cut(script, "\n")
	verb, ok := strings.CutPrefix(first, "# mayak wg ")
	if !ok || verb == "add" {
		return "", nil, false
	}
	text := routeros.Literals(rest)
	mockState.Lock()
	defer mockState.Unlock()
	list, at := mockWGHeld(t.ID), -1
	for i, p := range list {
		if p["interface"] == text[0] && p["public-key"] == text[1] {
			at = i
		}
	}
	if verb == "look" {
		var b strings.Builder
		if at >= 0 {
			p := list[at]
			fmt.Fprintf(&b, "peer {\"allowed\":[%q],\"comment\":%q,\"disabled\":%t}\r\nname {\"name\":%q}\r\n",
				strings.ReplaceAll(p["allowed-address"], ",", `","`), p["comment"], p["disabled"] == "true", p["name"])
		}
		switch {
		case hasTag(t, "sim-wg-way"):
			b.WriteString("way {\"out\":\"wg-home\",\"remote\":\"10.99.0.2\"}\r\n")
		case !hasTag(t, "sim-wg-unknown") && !hasTag(t, "sim-wg-cut"):
			b.WriteString("way {\"out\":\"ether1\",\"remote\":\"203.0.113.200\"}\r\n")
		}
		return strings.ReplaceAll(b.String(), `\",\"`, `","`) + "end\r\n", nil, true
	}
	if at < 0 {
		return "", &CommandError{Line: "mayak-wg gone (:error; line 5)"}, true
	}
	if readOnly {
		return "", &CommandError{Line: "not enough permissions (9) (/interface/wireguard/peers/set; line 5)"}, true
	}
	switch verb {
	case "disable", "enable":
		list[at]["disabled"] = fmt.Sprint(verb == "disable")
		if verb == "disable" && hasTag(t, "sim-wg-cut") {
			mockState.cutUntil[t.ID] = time.Now().Add(2 * time.Minute)
		}
	case "change":
		_, allowed, _ := strings.Cut(rest, " allowed-address=")
		list[at]["allowed-address"], _, _ = strings.Cut(allowed, "\n")
		list[at]["comment"] = text[2]
		if name := parsed(rest, ""); name != "" {
			l := routeros.Literals(name)
			list[at]["name"] = l[len(l)-1]
		}
	case "delete":
		list = append(list[:at], list[at+1:]...)
	}
	mockWG[t.ID] = list
	return "mayak-wg done\r\n", nil, true
}
