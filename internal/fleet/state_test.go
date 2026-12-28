package fleet

import (
	"context"
	"reflect"
	"testing"

	"mayak/internal/auth"
)

// Queue 63-66: each part is kept until it is read again; a part never read is
// nil; only tunnels the router has can be watched, one that is gone stays
// chosen.
func TestRouterState(t *testing.T) {
	s := testStore(t)
	ctx, u := context.Background(), &auth.User{Role: "superadmin"}
	id := addDevice(t, s, "r1", nil)
	if _, err := s.DB.Exec("UPDATE devices SET enabled=1 WHERE id=?", id); err != nil {
		t.Fatal(err)
	}
	poll := func(snap Snapshot) {
		t.Helper()
		if ok, err := s.RecordPoll(ctx, Target{ID: id}, snap); err != nil || !ok {
			t.Fatal(ok, err)
		}
	}
	read := func() *RouterState {
		t.Helper()
		st, err := s.RouterState(ctx, u, id)
		if err != nil {
			t.Fatal(err)
		}
		return st
	}
	if st := read(); st.Storage != nil || st.Clock != nil || st.Pools != nil || st.Tunnels != nil || st.Accounts != nil || len(st.Watched) != 0 {
		t.Fatalf("never read: %+v", st)
	}
	off, on := int64(-5), true
	acc := []AccountSnap{{Name: "admin", Rights: "full", Addresses: []string{}}}
	poll(Snapshot{Status: "online", Storage: &StorageSnap{Free: 1, Total: 2}, Clock: &ClockSnap{Offset: &off, NTPEnabled: &on, NTPStatus: "waiting"},
		Accounts: acc, Pools: []PoolSnap{}, Tunnels: []TunnelSnap{{ID: "wg-1", Kind: "wireguard", Name: "a", Up: true}}})
	poll(Snapshot{Status: "online", Storage: &StorageSnap{Free: 3, Total: 4}})
	poll(Snapshot{Status: "offline", Storage: &StorageSnap{Free: 9, Total: 9}})
	st := read()
	if st.Storage.Free != 3 || st.Storage.BadBlocks != nil || *st.Clock.Offset != -5 || !*st.Clock.NTPEnabled || st.Pools == nil || !reflect.DeepEqual(st.Accounts, acc) {
		t.Fatalf("%+v", st)
	}

	if _, err := s.WatchTunnels(ctx, u, id, []string{"wg-2"}); err == nil {
		t.Error("a tunnel the router does not have is watched")
	}
	if _, err := s.WatchTunnels(ctx, u, id, []string{"wg-1"}); err != nil {
		t.Fatal(err)
	}
	if ts, err := s.PollTargets(ctx); err != nil || !reflect.DeepEqual(ts[0].Tunnels, []string{"wg-1"}) {
		t.Fatal(ts, err)
	}
	if up, known := s.TunnelUp(ctx, id, "wg-1"); !up || !known {
		t.Error("up, but said", up, known)
	}
	poll(Snapshot{Status: "online", Tunnels: []TunnelSnap{}})
	if _, known := s.TunnelUp(ctx, id, "wg-1"); known {
		t.Error("a tunnel that is gone is known")
	}
	if _, err := s.WatchTunnels(ctx, u, id, []string{"wg-1"}); err != nil {
		t.Error("one that is gone cannot stay chosen:", err)
	}
	if names, err := s.WatchTunnels(ctx, u, id, []string{}); err != nil || len(names) != 0 || len(read().Watched) != 0 {
		t.Error(names, err)
	}
}

func TestAccountIssues(t *testing.T) {
	a := DeviceAccounts{Own: []string{"mayak-ro"}, Accounts: []AccountSnap{
		{Name: "Admin", Rights: "read"}, {Name: "ivan", Rights: "full", Addresses: []string{"10.0.0.0/8"}}, {Name: "mayak-ro", Rights: "read"},
		{Name: "old", Rights: "full", Disabled: true}, {Name: "root", Rights: "full"}}}
	refs := func(expected ...string) (out []string) {
		for _, x := range AccountIssues(a, expected) {
			out = append(out, x.AckRef)
		}
		return out
	}
	if got := refs(); !reflect.DeepEqual(got, []string{"Admin: default-name", "root: unlimited"}) {
		t.Error(got)
	}
	if got := refs("ivan"); !reflect.DeepEqual(got, []string{"Admin: default-name, unexpected", "root: unexpected, unlimited"}) {
		t.Error(got)
	}
}
