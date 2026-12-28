package fleet

import (
	"reflect"
	"testing"
)

// A1 (attack review 2026-11-12): which stored secrets an edit must carry again.
func TestSecretsMustFollow(t *testing.T) {
	str := func(s string) *string { return &s }
	num := func(n int) *int { return &n }
	cur := &Device{Host: "Router.example", Method: "ssh", SSHPort: 22, APIPort: 443, SNMPPort: 161,
		PasswordEnc: "x", WritePasswordEnc: "y", CommunityEnc: "z"}
	all := []string{"password", "writePassword", "snmpCommunity"}
	for _, c := range []struct {
		name string
		in   DeviceInput
		want []string
	}{
		{"same place", DeviceInput{Host: str(" router.example ")}, nil},
		{"same values sent", DeviceInput{Host: str("Router.example"), Method: str("ssh"), SSHPort: num(22), APIPort: num(443), SNMPPort: num(161)}, nil},
		{"new host", DeviceInput{Host: str("192.0.2.9")}, all},
		{"new ssh port", DeviceInput{Host: str("Router.example"), SSHPort: num(2222)}, all},
		{"new api port", DeviceInput{Host: str("Router.example"), APIPort: num(8443)}, all},
		{"new snmp port", DeviceInput{Host: str("Router.example"), SNMPPort: num(1161)}, all},
		{"new method", DeviceInput{Host: str("Router.example"), Method: str("rest")}, all},
		{"all given", DeviceInput{Host: str("192.0.2.9"), Password: str("a"), WritePassword: str("b"), WriteUsername: str("rw"), SNMPCommunity: str("c")}, nil},
		{"empty strings are not given", DeviceInput{Host: str("192.0.2.9"), Password: str(""), WritePassword: str(""), SNMPCommunity: str("")}, all},
		{"write account removed", DeviceInput{Host: str("192.0.2.9"), Password: str("a"), WriteUsername: str(" "), SNMPCommunity: str("c")}, nil},
	} {
		if got := secretsMustFollow(cur, c.in); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
	none := &Device{Host: "192.0.2.1", Method: "ssh", SSHPort: 22}
	if got := secretsMustFollow(none, DeviceInput{Host: str("192.0.2.2")}); got != nil {
		t.Errorf("nothing stored, nothing to type again: got %q", got)
	}
}
