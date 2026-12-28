package fleet

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"mayak/internal/auth"
)

// Queue 183: when each was last there is kept over the readings, over what
// too; who is gone from the router is gone here; another site sees nothing.
func TestVPNUsers(t *testing.T) {
	s := testStore(t)
	ctx, u := context.Background(), &auth.User{Role: "superadmin"}
	id := addDevice(t, s, "r1", nil)
	if _, err := s.DB.Exec("UPDATE devices SET enabled=1 WHERE id=?", id); err != nil {
		t.Fatal(err)
	}
	poll := func(list []VPNUserSnap) string {
		t.Helper()
		time.Sleep(3 * time.Millisecond) // a reading is told from the one before by its time
		if ok, err := s.RecordPoll(ctx, Target{ID: id}, Snapshot{Status: "online", VPNUsers: list}); err != nil || !ok {
			t.Fatal(ok, err)
		}
		all, err := s.VPNUsers(ctx, u)
		if err != nil {
			t.Fatal(err)
		}
		out := ""
		for _, x := range all[id] {
			out += fmt.Sprintf("%s %q now=%v pptp=%v l2tp=%v;", x.Name, x.Via, x.Now, x.UsedSince("pptp", time.Now().Add(-time.Hour)), x.UsedSince("l2tp", time.Now().Add(-time.Hour)))
		}
		return out
	}
	recent, old := time.Now().Add(-time.Minute).UnixMilli(), time.Now().Add(-48*time.Hour).UnixMilli()
	for i, step := range []struct {
		list []VPNUserSnap
		want string
	}{
		{[]VPNUserSnap{{Name: "anna", Service: "any", Via: "l2tp"}, {Name: "boris", Service: "pptp", LastOut: &recent}, {Name: "vera", Service: "any", LastOut: &old}, {Name: "off", Service: "any", LastOut: &old, Disabled: true}},
			`anna "l2tp" now=true pptp=false l2tp=true;boris "" now=false pptp=true l2tp=false;off "" now=false pptp=false l2tp=false;vera "" now=false pptp=false l2tp=false;`},
		{nil, `anna "l2tp" now=true pptp=false l2tp=true;boris "" now=false pptp=true l2tp=false;off "" now=false pptp=false l2tp=false;vera "" now=false pptp=false l2tp=false;`}, // not read this time
		{[]VPNUserSnap{{Name: "anna", Service: "any"}, {Name: "boris", Service: "pptp"}}, `anna "l2tp" now=false pptp=false l2tp=true;boris "" now=false pptp=true l2tp=false;`},
		{[]VPNUserSnap{}, ""},
	} {
		if got := poll(step.list); got != step.want {
			t.Errorf("%d:\n got %s\nwant %s", i, got, step.want)
		}
	}
	// queue 189: once seen over L2TP; a later session nobody saw may have been PPTP
	poll([]VPNUserSnap{{Name: "carl", Service: "any", Via: "l2tp"}})
	soon, later := time.Now().Add(4*time.Minute).UnixMilli(), time.Now().Add(3*time.Hour).UnixMilli()
	if got, want := poll([]VPNUserSnap{{Name: "carl", Service: "any", LastOut: &soon}}), `carl "l2tp" now=false pptp=false l2tp=true;`; got != want {
		t.Errorf("the same session: %s", got)
	}
	if got, want := poll([]VPNUserSnap{{Name: "carl", Service: "any", LastOut: &later}}), `carl "" now=false pptp=true l2tp=true;`; got != want {
		t.Errorf("another session: %s", got)
	}
	poll([]VPNUserSnap{{Name: "anna", Service: "any", LastOut: &recent}})
	// queue 185: moved, kept over a reading; back on the old one after an hour
	left := func() (l, m bool) {
		all, err := s.VPNUsers(ctx, u)
		if err != nil || len(all[id]) != 1 {
			t.Fatal(all, err)
		}
		return all[id][0].Left("pptp", time.Now().Add(-24*time.Hour)), all[id][0].MovedAt != nil
	}
	if l, m := left(); !l || m {
		t.Error("used and not moved:", l, m)
	}
	if err := s.SetVPNMoved(ctx, id, "anna", "nora", true); err != nil {
		t.Fatal(err)
	}
	poll([]VPNUserSnap{{Name: "anna", Service: "any", LastOut: &recent}})
	if l, m := left(); l || !m {
		t.Error("moved:", l, m)
	}
	if _, err := s.DB.Exec("UPDATE vpn_moved SET at=at-7200000"); err != nil {
		t.Fatal(err)
	}
	if l, m := left(); !l || !m {
		t.Error("came back:", l, m)
	}
	if err := s.SetVPNMoved(ctx, id, "nobody", "nora", true); !errors.Is(err, ErrNotFound) {
		t.Error("nobody of that name:", err)
	}
	if err := s.SetVPNMoved(ctx, id, "anna", "nora", false); err != nil {
		t.Fatal(err)
	}
	if l, m := left(); !l || m {
		t.Error("the mark taken back:", l, m)
	}
	if all, err := s.VPNUsers(ctx, &auth.User{Role: "operator"}); err != nil || len(all) != 0 {
		t.Errorf("an operator of no site: %v %v", all, err)
	}
}

// Queue 203: how many people a router lets in from outside.
func TestVPNPeople(t *testing.T) {
	at := func(days int) *int64 { v := time.Now().AddDate(0, 0, -days).UnixMilli(); return &v }
	list := []VPNUser{{Name: "a", UsedAt: at(1)}, {Name: "b", UsedAt: at(20)}, {Name: "long ago", UsedAt: at(90)}, {Name: "never"}, {Name: "off", UsedAt: at(1), Disabled: true}}
	if n := VPNPeople(list, time.Now().AddDate(0, 0, -30)); n != 2 {
		t.Fatal(n)
	}
}
