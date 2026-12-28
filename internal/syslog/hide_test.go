package syslog

import (
	"strings"
	"testing"
)

// Write-path audit A8 (queue 168): the text of a script in a line about a
// change is not kept; who changed what still is.
func TestHideScripts(t *testing.T) {
	for in, want := range map[string]string{
		`new script added by ssh-cmd:mayak-rw@10.0.2.2 (*1 = /system script add name=mayak-a8 policy="" source=":local p \"Marker-7731\"")`: `new script added by ssh-cmd:mayak-rw@10.0.2.2 (*1 = /system script add name=mayak-a8 policy="" source=[not kept])`,
		`script changed by winbox:admin@192.0.2.1 (/system script set *1 source="Marker-7731" name=x)`:                                      `script changed by winbox:admin@192.0.2.1 (/system script set *1 source=[not kept] name=x)`,
		`new script scheduled by admin (/system scheduler add interval=1h name=y on-event=Marker-7731)`:                                     `new script scheduled by admin (/system scheduler add interval=1h name=y on-event=[not kept])`,
		`script changed by admin (/system script set *1 source="cut in the middle Marker-7731`:                                              `script changed by admin (/system script set *1 source=[not kept]`,
		`script changed by admin (/system script set *1 source={ Marker-7731 more Marker-7731 })`:                                           `script changed by admin (/system script set *1 source=[not kept]`,
		`filter rule added by admin (/ip firewall filter add chain=input comment="source=x")`:                                               `filter rule added by admin (/ip firewall filter add chain=input comment="source=x")`,
		`user admin logged in from 192.0.2.1 via ssh`:                                                                                       `user admin logged in from 192.0.2.1 via ssh`,
	} {
		got := hideScripts(in)
		if got != want {
			t.Errorf("%s\n got %s\nwant %s", in, got, want)
		}
	}
	// whatever the text is, its beginning does not come through after "source="
	for _, text := range []string{`"a\"Marker"`, `"a) source=\"Marker"`, "Marker", `"a\\"`, `"`, "{ Marker }", "[x] Marker"} {
		if got := hideScripts(`x (/system script add source=` + text + `)`); strings.Contains(got, "Marker") {
			t.Errorf("%s: %s", text, got)
		}
	}
}
