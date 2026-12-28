package vpnwatch

import (
	"testing"
	"unicode/utf8"
)

// FuzzRefused (queue 176): a line of a router's log gives a known kind and a
// name of bounded length, valid when the line was.
func FuzzRefused(f *testing.F) {
	f.Add("pptp,ppp,error", "<2>: user anna authentication failed")
	f.Add("ppp,error", "user  authentication failed - radius timeout")
	f.Add("ppp,error", "<<>: user x authentication failed authentication failed")
	f.Fuzz(func(t *testing.T, topics, message string) {
		kind, name, ok := Refused(topics, message)
		if ok != (kind != "") || len(name) > nameMax+len("…") || utf8.ValidString(message) && !utf8.ValidString(name) {
			t.Fatalf("%q %q %v", kind, name, ok)
		}
		if a, ok := knocked(message); ok && a == "" {
			t.Fatal("an address that is none")
		}
	})
}
