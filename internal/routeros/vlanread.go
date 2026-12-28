package routeros

import (
	"fmt"
	"strings"
)

// VLANRead prints what a router has of VLANs, an object a line (internal/vlan
// reads it). It only reads: it is run with the account of the polls, too, and on
// routers Mayak may not write to (queue 140). service is the IP service Mayak
// came by: "ssh", "www-ssl". Each thing is read with `get`: the tables
// that `print as-value` gives leave out the set tagged and untagged ports and,
// without filtering, the bridge's own PVID (measured on a CHR 7.24.4).
func VLANRead(service string) string {
	list := func(kind, menu, where string, fields ...string) string {
		var f []string
		for _, x := range fields {
			f = append(f, fmt.Sprintf("%q=[%s get $i %s]", x, menu, x))
		}
		return fmt.Sprintf(":foreach i in=[%s find%s] do={ :put (%q . $i . \" \" . [:serialize to=json {%s}]) }\n", menu, where, kind+" ", strings.Join(f, ";"))
	}
	named := "name=" + Quote(service)
	if service != "ssh" { // so the connections are called where that service shares the port (measured, queue 139)
		named = "(" + named + ` or name="reverse-proxy")`
	}
	return "# mayak vlan read\n" +
		list("bridge", "/interface bridge", "", "name", "vlan-filtering", "pvid", "frame-types", "ether-type", "disabled") +
		list("port", "/interface bridge port", "", "bridge", "interface", "pvid", "frame-types", "ingress-filtering", "tag-stacking", "disabled", "dynamic") +
		list("row", "/interface bridge vlan", " where !dynamic", "bridge", "vlan-ids", "tagged", "untagged", "disabled") +
		list("iface", "/interface vlan", "", "name", "interface", "vlan-id", "disabled") +
		list("kind", "/interface", " where !dynamic", "name", "type") +
		list("address", "/ip address", " where !disabled", "address", "interface") +
		`:foreach i in=[/ip service find where dynamic and ` + named + `] do={ :do {
:local remote [/ip service get $i remote]
:local a [:pick $remote 0 [:find $remote ":" [:find $remote "."]]]
:local r [/ip route check [:toip $a] once as-value]
:put ("conn " . $i . " " . [:serialize to=json {"local"=[/ip service get $i local];"remote"=$a;"interface"=($r->"interface");"nexthop"=[:tostr ($r->"nexthop")]}])
} on-error={ :put "conn ? {}" } }
:foreach i in=[/ip arp find where complete] do={ :put ("arp " . $i . " " . [:serialize to=json {"address"=[/ip arp get $i address];"mac-address"=[/ip arp get $i mac-address]}]) }
:foreach c in=[/ip arp find where complete] do={ :foreach i in=[/interface bridge host find where !local and mac-address=[/ip arp get $c mac-address]] do={ :local h [/interface bridge host get $i]; :put ("host " . $i . " " . [:serialize to=json {"bridge"=($h->"bridge");"mac-address"=($h->"mac-address");"on-interface"=($h->"on-interface");"vid"=($h->"vid")}]) } }
:do { :local f [:parse ":foreach i in=[/interface ethernet switch find] do={ :put (\"chip \" . \$i . \" \" . [:serialize to=json {\"type\"=[/interface ethernet switch get \$i type]}]) }; :put (\"chipvlans * \" . [:serialize to=json {\"n\"=[:len [/interface ethernet switch vlan find]]}])"]; $f } on-error={}
:put "end * {}"`
}
