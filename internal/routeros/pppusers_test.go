package routeros

import (
	"fmt"
	"slices"
	"testing"
)

func TestPPPUsers(t *testing.T) {
	got := ""
	for _, u := range PPPUsers([]Record{
		{"name": "boris", "service": "pptp", "disabled": "false", "last-logged-out": "2026-12-24 18:03:11"},
		{"name": "anna", "service": "any", "disabled": "false", "last-logged-out": "1970-01-01 00:00:00"},
		{"name": "old", "service": "l2tp", "disabled": "true", "last-logged-out": "dec/02/2023 07:00:00"},
		{"service": "l2tp"},
	}, []Record{{"name": "anna", "service": "l2tp"}, {"name": "radius-user", "service": "pptp"}, {"name": ""}}) {
		got += fmt.Sprintf("%s %s %v %s %q;", u.Name, u.Service, u.Disabled, u.LastOut.Format("060102"), u.Via)
	}
	if want := `anna any false 010101 "l2tp";boris pptp false 261224 "";old l2tp true 231202 "";radius-user any false 010101 "pptp";`; got != want {
		t.Errorf("\n got %s\nwant %s", got, want)
	}
	if slices.Contains(PPPSecretFields, "password") {
		t.Error("a password is asked for")
	}
}
