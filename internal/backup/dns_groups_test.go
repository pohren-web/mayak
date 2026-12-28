package backup

import (
	"context"
	"strings"
	"testing"
	"time"

	"mayak/internal/auth"
	"mayak/internal/fleet"
)

// Queue 125: a drop for all-ppp in a backup is judged by what the uplink is
// on the router, and judged again when that changes.
func TestResolverGroups(t *testing.T) {
	st := testStore(t)
	ctx := context.Background()
	id := addDevice(t, st, "gw", "ssh").ID
	text := strings.Replace(dnsExport, "in-interface-list=!LAN", "in-interface=all-ppp", 1)
	i := Analyze(text)
	if _, _, err := st.SaveBackup(ctx, fleet.NewBackup{DeviceID: id, Text: text, SHA256: i.SHA256, RouterOS: i.RouterOS, Size: i.Size, Complete: i.Complete, Problem: i.Problem, Trigger: "manual", At: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB.Exec("INSERT INTO interfaces (device_id, name, uplink) VALUES (?,'up',1)", id); err != nil {
		t.Fatal(err)
	}
	c := &Resolvers{Store: st}
	for _, x := range []struct {
		kind any
		addr string
		open bool
		why  string
	}{{nil, `["198.51.100.2/32"]`, true, "may drop it (in-interface=all-ppp)"}, {"pppoe-out", `["198.51.100.2/32"]`, false, ""},
		{"pppoe-out", `[]`, true, "may drop it (in-interface=all-ppp)"}, {"ether", `["198.51.100.2/32"]`, true, "accepts what is left)"}} {
		if _, err := st.DB.Exec("UPDATE interfaces SET type=?, addresses=? WHERE device_id=?", x.kind, x.addr, id); err != nil {
			t.Fatal(err)
		}
		r, err := c.Check(ctx, &auth.User{Role: "superadmin"}, []int64{id})
		if e, open := r.Open[id]; err != nil || open != x.open || !strings.HasSuffix(e.Why, x.why) {
			t.Errorf("type %v: %+v, %v", x.kind, r, err)
		}
	}
}
