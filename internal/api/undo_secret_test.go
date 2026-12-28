package api

import "testing"

// Write-path audit A3: RouterOS writes the whole undo into its log, and the log
// is read by people who may run nothing. The keys whose names the first list
// did not have; and what is no secret stays possible.
func TestUndoSecret(t *testing.T) {
	for _, s := range []string{
		"/user set x password=old", "/ppp secret set a password=b", "/interface wifi security set s passphrase = abc",
		`/ip ipsec identity set 0 secret="x"`, `/interface wireguard peers set 0 preshared-key="x"`, `/interface wireguard set wg1 private-key="x"`,
		"/routing ospf interface-template set 0 auth=md5 auth-key=abc auth-id=1", "/routing bgp connection set 0 tcp-md5-key=abc",
		"/interface wireless security-profiles set 0 static-key-0=1234567890", "/interface wireless security-profiles set 0 management-protection-key=abc",
		"/interface macsec set 0 cak=00ff", "/snmp community set [find default=yes] name=Old-Community", "/snmp/community/set 0 name=Old-Community",
		"/snmp community\nset 0 name=Old-Community", "/ip dns set servers=1.1.1.1\n/routing/bgp/connection/set 0 tcp-md5-key=abc",
	} {
		if !undoSecret(s) {
			t.Errorf("taken: %q", s)
		}
	}
	for _, s := range []string{
		"", "/ip service set www disabled=no", `/interface wireguard peers set [find where public-key="abc="] disabled=no`,
		"/interface wireless security-profiles set 0 static-transmit-key=key-1 group-key-update=5m", "/ip ssh set host-key-size=2048",
		"/interface set ether1 name=monkey comment=\"key = blue\"", "/system identity set name=old", "/snmp set enabled=yes\n/system identity set name=old",
		"/interface vlan set v10 name=mgmt",
	} {
		if undoSecret(s) {
			t.Errorf("refused: %q", s)
		}
	}
}
