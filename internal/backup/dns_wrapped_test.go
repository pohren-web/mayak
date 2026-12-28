package backup

// Findings of the independent check of 2026-12-23
// (the review of 2026-12-23): each test failed before.

import (
	"context"
	"strings"
	"testing"
	"time"

	"mayak/internal/auth"
	"mayak/internal/fleet"
)

func TestResolverInAWrappedLine(t *testing.T) {
	st := testStore(t)
	ctx := context.Background()
	open := strings.Replace(dnsExport, "in-interface-list=!LAN", "in-interface=ether9", 1)
	for name, text := range map[string]string{"plain": open,
		"wrapped": strings.Replace(open, "set allow-remote-requests=yes servers=192.0.2.1", "set address-list-extra-time=1h cache-size=20480KiB allow-remote-requests=\\\n    yes servers=192.0.2.1", 1)} {
		id := addDevice(t, st, name, "ssh").ID
		st.DB.Exec("INSERT INTO interfaces (device_id, name, uplink) VALUES (?,'ether1',1)", id)
		i := Analyze(text)
		if _, _, err := st.SaveBackup(ctx, fleet.NewBackup{DeviceID: id, Text: text, SHA256: i.SHA256, RouterOS: i.RouterOS, Size: i.Size, Complete: i.Complete, Problem: i.Problem, Trigger: "manual", At: time.Now()}); err != nil {
			t.Fatal(err)
		}
		r, err := (&Resolvers{Store: st}).Check(ctx, &auth.User{Role: "superadmin"}, []int64{id})
		_, listed := r.Open[id]
		if err != nil || !listed {
			t.Errorf("%s: listed as open %v, %v", name, listed, err)
		}
	}
}
