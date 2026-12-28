//go:build load

package backup

// How long the Security page waits for the backups of a big fleet (queue
// 169): after a start each is read, unpacked and judged once.
//
//	go test -tags load -count=1 -run FleetOfBackups -v ./internal/backup

import (
	"context"
	"fmt"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"mayak/internal/auth"
	"mayak/internal/fleet"
	"mayak/internal/store"
)

func bigExport(i int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# 2026-12-25 02:00:00 by RouterOS 7.25.3\n# software id = LOAD-%04d\n/interface list\nadd name=WAN\nadd name=LAN\n/interface list member\nadd interface=ether1 list=WAN\n/ip firewall address-list\n", i)
	for n := range 700 {
		fmt.Fprintf(&b, "add address=198.51.%d.%d comment=\"a customer, number %d\" list=customers\n", n/250, n%250, n)
	}
	b.WriteString("/ip dns\nset allow-remote-requests=yes servers=192.0.2.1\n/ip firewall filter\n")
	for n := range 100 {
		fmt.Fprintf(&b, "add action=accept chain=input comment=\"rule %d of the office\" dst-port=%d protocol=tcp src-address-list=customers\n", n, 1000+n)
	}
	b.WriteString("add action=drop chain=input in-interface-list=WAN\n/ppp secret\n")
	for n := range 200 {
		fmt.Fprintf(&b, "add comment=\"accounts department %d\" name=user%d profile=vpn remote-address=10.9.%d.%d service=l2tp\n", n, n, n/250, n%250)
	}
	fmt.Fprintf(&b, "/system identity\nset name=load-%d\n", i)
	return b.String()
}

func TestFleetOfBackups(t *testing.T) {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(2))
	const devices = 1000
	ctx := context.Background()
	db, err := store.Open(filepath.Join(t.TempDir(), "mayak.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	st := &fleet.Store{DB: db}
	ids := make([]int64, 0, devices)
	for i := range devices {
		r, err := db.Exec("INSERT INTO devices (name, host) VALUES (?, ?)", fmt.Sprintf("load-%d", i), fmt.Sprintf("10.0.%d.%d", i/250, i%250+1))
		if err != nil {
			t.Fatal(err)
		}
		id, _ := r.LastInsertId()
		if _, err := db.Exec("INSERT INTO interfaces (device_id, name, type, running, uplink, addresses) VALUES (?, 'ether1', 'ether', 1, 1, '[\"198.51.100.2/30\"]')", id); err != nil {
			t.Fatal(err)
		}
		text := bigExport(i)
		if _, _, err := st.SaveBackup(ctx, fleet.NewBackup{DeviceID: id, Text: text, SHA256: text[:80], Size: len(text), Complete: true, Trigger: "manual", At: time.Now()}); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	c := &Resolvers{Store: st}
	u := &auth.User{Role: "superadmin"}
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	for _, round := range []string{"after a start", "again"} {
		at := time.Now()
		r, err := c.Check(ctx, u, ids)
		if err != nil || r.Judged != devices {
			t.Fatal(r.Judged, err)
		}
		t.Logf("%s: %d backups of %d KB on two cores in %v", round, devices, len(bigExport(0))/1024, time.Since(at).Round(time.Millisecond))
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	t.Logf("kept in memory: %.1f MB", float64(after.HeapAlloc-before.HeapAlloc)/(1<<20))
}
