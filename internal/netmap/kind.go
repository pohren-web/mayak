package netmap

import (
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

// Kinds of a thing on the map; "" = not known.
var Kinds = []string{"pc", "phone", "printer", "server", "camera", "ap", "switch", "router", "mobile", "tv", "vm", "other"}

// PortKinds: what a port with several things on it leads to. "one": they are
// one thing, or not worth a node.
var PortKinds = []string{"switch", "ap", "vms", "phone", "one"}

// labelKinds: the class a port comment begins with ("PC: name").
var labelKinds = map[string]string{
	"PC": "pc", "WS": "pc", "TEL": "phone", "PHONE": "phone", "PRN": "printer", "PRINTER": "printer", "SRV": "server", "SERVER": "server", "NAS": "server",
	"CAM": "camera", "CCTV": "camera", "AP": "ap", "WIFI": "ap", "SW": "switch", "SWITCH": "switch", "NET": "net", "UP": "uplink", "TV": "tv",
	"UNKN": "unknown", "FREE": "free",
}

// Label is a port comment written as "CLASS: name [+ name] [(hint)]".
type Label struct {
	Kind  string   // "" = the comment has no known class
	Names []string // without their addresses
	Addrs []string // the IPv4 addresses it names
}

var ipv4 = regexp.MustCompile(`\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b`)

func ParseLabel(comment string) Label {
	var l Label
	for _, a := range ipv4.FindAllString(comment, -1) {
		if p, err := netip.ParseAddr(a); err == nil {
			l.Addrs = append(l.Addrs, p.String())
		}
	}
	if low := strings.ToLower(comment); strings.Contains(low, "unused") || strings.Contains(low, "not used") {
		l.Kind = "free"
		return l
	}
	class, rest, ok := strings.Cut(comment, ":")
	if !ok {
		return l
	}
	class = strings.ToUpper(strings.TrimSpace(class))
	if l.Kind = labelKinds[class]; l.Kind == "" {
		if strings.HasPrefix(class, "WAN") {
			l.Kind = "uplink"
		}
		return l
	}
	if i := strings.IndexByte(rest, '('); i >= 0 {
		rest = rest[:i]
	}
	rest, _, _ = strings.Cut(rest, " - ")
	for _, n := range strings.Split(ipv4.ReplaceAllString(rest, ""), "+") {
		if n = strings.Trim(n, " ,;-"); n != "" {
			l.Names = append(l.Names, n)
		}
	}
	return l
}

// vmPrefixes: the first three bytes of the addresses hypervisors give
// (VMware, VirtualBox, QEMU, Hyper-V, Proxmox, Xen).
var vmPrefixes = []string{"00:0C:29", "00:50:56", "00:05:69", "08:00:27", "52:54:00", "00:15:5D", "BC:24:11", "00:16:3E"}

// Gear: whether a neighbour that is no device here is network equipment, by
// what it says it can do. Windows computers say "bridge", "router" and
// "telephone" with LLDP but give neither a name nor a system, as equipment does: without
// either the words are not believed.
func Gear(caps, platform, name string) bool {
	return strings.Contains(platform, "MikroTik") || (platform != "" || name != "") &&
		(strings.Contains(caps, "bridge") || strings.Contains(caps, "wlan") || strings.Contains(caps, "router"))
}

func Virtual(mac string) bool { return len(mac) >= 8 && slices.Contains(vmPrefixes, mac[:8]) }

// Random: an address made up by the thing itself (phones do so on Wi-Fi).
func Random(mac string) bool {
	return len(mac) >= 2 && strings.ContainsRune("26AE", rune(mac[1])) && !Virtual(mac)
}

// Thing is what is known of one MAC address.
type Thing struct {
	MAC, Name, Comment, Class string
	Wifi                      bool
}

var nameKinds = []struct {
	kind string
	re   *regexp.Regexp
}{
	{"printer", regexp.MustCompile(`(?i)^(npi[0-9a-f]{6}|br[nw][0-9a-f]{6,}|epson|kmbt|kyocera|xerox|canon|hp[0-9a-f]{6}|sec[0-9a-f]{8})|print|laserjet|\bmfp\b|\bmfu\b`)},
	{"camera", regexp.MustCompile(`(?i)camera|ipcam|hikvision|dahua|\bcam\b|cctv|\b[nx]vr\b`)},
	{"tv", regexp.MustCompile(`(?i)\btv\b|chromecast|smart-?tv|appletv|firetv`)},
	{"switch", regexp.MustCompile(`(?i)^(tl-s[gfxl]|dgs-|des-|crs|css)\d`)},
	{"phone", regexp.MustCompile(`(?i)^(grp|gxp|gxv|dph-?)\d{3}|yealink|grandstream|\bsip\b|cisco-?cp|fanvil|snom|voip`)},
	{"mobile", regexp.MustCompile(`(?i)android|iphone|ipad|galaxy|redmi|xiaomi|poco|pixel|huawei|honor|oneplus|\bphone\b`)},
	{"server", regexp.MustCompile(`(?i)\bsrv\b|server|\bnas\b|synology|qnap|esxi|proxmox|\bpve|idrac|\bilo|ipmi`)},
	{"pc", regexp.MustCompile(`(?i)^(desktop|laptop|win|pc|ws)[-_0-9]|laptop|notebook|macbook|-pc$|\bpc\b`)},
}

var sip = regexp.MustCompile(`yealink|grandstream|\bsip\b|fanvil|snom|voip`)

// KindOf guesses the type of a thing from what it says of itself; "" when
// nothing does. An owner's word (a label, a type set by hand) goes before.
func KindOf(t Thing) string {
	class := strings.ToLower(t.Class)
	switch { // LLDP: a phone or an access point is a bridge as well
	case strings.Contains(class, "telephone"):
		return "phone"
	case strings.Contains(class, "wlan-ap"), strings.Contains(class, "wlan ap"):
		return "ap"
	case strings.Contains(class, "router"):
		return "router"
	case strings.Contains(class, "bridge"):
		return "switch"
	}
	if k := ParseLabel(t.Comment).Kind; slices.Contains(Kinds, k) { // "Phone: reception"
		return k
	}
	for _, text := range []string{t.Name, t.Comment} {
		for _, n := range nameKinds {
			if text != "" && n.re.MatchString(text) {
				return n.kind
			}
		}
	}
	switch {
	case strings.HasPrefix(class, "android"):
		return "mobile"
	case Virtual(t.MAC):
		return "vm"
	case strings.HasPrefix(class, "msft"):
		return "pc"
	case sip.MatchString(class):
		return "phone"
	case t.Wifi && Random(t.MAC):
		return "mobile"
	}
	return ""
}

// PortKind: what a cable with these things behind it probably leads to: ""
// for one thing or none; "phone" a phone with a computer plugged into it;
// "vms" a server with virtual machines; "ap" an access point (phones with
// made-up addresses on a wire); else a switch.
func PortKind(things []Thing, kinds []string) string {
	if len(things) < 2 {
		return ""
	}
	phones, vms, random := 0, 0, 0
	for i, t := range things {
		switch {
		case kinds[i] == "phone":
			phones++
		case Virtual(t.MAC):
			vms++
		case Random(t.MAC):
			random++
		}
	}
	switch {
	case phones == 1 && len(things) == 2:
		return "phone"
	case vms > 0 && vms >= len(things)-1:
		return "vms"
	case random >= 2 && random*2 >= len(things):
		return "ap"
	}
	return "switch"
}
