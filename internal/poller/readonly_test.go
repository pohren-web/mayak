package poller

import (
	"errors"
	"strings"
	"testing"
)

// SPEC M2.5 over REST: the user's group, then its policy; "!write" is no write.
func TestRESTReadOnly(t *testing.T) {
	groups := map[string]string{"mayak-ro": "ssh,read,test,api,rest-api,!write,!policy,!sensitive", "mayak-rw": "ssh,read,write,test,api,rest-api", "odd": "ssh,!read"}
	users := map[string]string{"ro": "mayak-ro", "rw": "mayak-rw", "x": "odd", "q&x": "mayak-ro"}
	var asked []string
	get := func(path string, dst any) error {
		asked = append(asked, path)
		out := dst.(*[]map[string]string)
		switch {
		case strings.HasPrefix(path, "/user?name="):
			for u, g := range users {
				if strings.HasPrefix(path, "/user?name="+strings.ReplaceAll(strings.ReplaceAll(u, "&", "%26"), " ", "+")+"&") {
					*out = []map[string]string{{"name": u, "group": g}}
				}
			}
		case strings.HasPrefix(path, "/user/group?name="):
			for g, p := range groups {
				if strings.HasPrefix(path, "/user/group?name="+g+"&") {
					*out = []map[string]string{{"name": g, "policy": p}}
				}
			}
		default:
			return errors.New("unexpected")
		}
		return nil
	}
	for user, want := range map[string][2]bool{"ro": {true, true}, "rw": {false, true}, "x": {false, false}, "nobody": {false, false}, "": {false, false}, "q&x": {true, true}} {
		ro, ok := restReadOnly(get, user)
		if ro != want[0] || ok != want[1] {
			t.Errorf("%q: read-only %v ok %v, want %v", user, ro, ok, want)
		}
	}
	for _, p := range asked {
		if strings.Contains(p, "&x&") {
			t.Fatalf("a user name reached the query unescaped: %s", p)
		}
	}
}
