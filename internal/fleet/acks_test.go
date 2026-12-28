package fleet

import (
	"context"
	"testing"
	"time"
)

// SPEC M17.3: an acknowledgement holds until its time, a patch-gap one until
// a newer release; renewing replaces it; deleting the device takes it along.
func TestAcks(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	a := addDevice(t, s, "a", nil)
	b := addDevice(t, s, "b", nil)
	base := time.Date(2026, 11, 21, 10, 0, 0, 0, time.UTC)
	defer func(f func() time.Time) { now = f }(now)
	now = func() time.Time { return base }
	in3 := base.Add(3 * 24 * time.Hour)
	if err := s.AddAcks(ctx, AckInput{Kind: "cve", DeviceIDs: []int64{a, b}, Ref: "CVE-2024-1", Reason: "planned", By: "olga", Until: &in3}); err != nil {
		t.Fatal(err)
	}
	if err := s.AddAcks(ctx, AckInput{Kind: "patch-gap", DeviceIDs: []int64{a}, Reason: "waiting", By: "olga", Release: "7.23.6"}); err != nil {
		t.Fatal(err)
	}
	if err := s.AddAcks(ctx, AckInput{Kind: "nonsense", DeviceIDs: []int64{a}, Reason: "x", By: "olga", Until: &in3}); err == nil {
		t.Fatal("an unknown kind accepted")
	}
	set, err := s.AckSetOf(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !set.Has("cve", a, "CVE-2024-1") || !set.Has("cve", b, "CVE-2024-1") || set.Has("cve", a, "CVE-2024-2") || !set.AnyFor("cve", b) {
		t.Fatalf("cve acks: %v", set)
	}
	if !set.HasRelease("patch-gap", a, "7.23.6") || set.HasRelease("patch-gap", a, "7.23.7") || set.HasRelease("patch-gap", b, "7.23.6") {
		t.Fatal("a patch-gap ack must hold for the release it was made for only")
	}
	list, _ := s.Acks(ctx, nil)
	if len(list) != 3 || list[0].By != "olga" || list[0].At != "2026-11-21 10:00:00" {
		t.Fatalf("list: %+v", list)
	}
	for _, x := range list {
		if x.Kind == "cve" && (x.Until == nil || *x.Until != "2026-11-24 10:00:00") || x.Kind == "patch-gap" && (x.Until != nil || x.Release != "7.23.6") {
			t.Fatalf("ack %+v", x)
		}
	}
	// three days on: the CVE comes back by itself, the patch gap does not
	now = func() time.Time { return in3 }
	if set, _ = s.AckSetOf(ctx, nil); set.Has("cve", a, "CVE-2024-1") || !set.HasRelease("patch-gap", a, "7.23.6") {
		t.Fatalf("after three days: %v", set)
	}
	if gone, _ := s.DeleteAck(ctx, "patch-gap", a, ""); !gone {
		t.Fatal("not deleted")
	}
	if gone, _ := s.DeleteAck(ctx, "patch-gap", a, ""); gone {
		t.Fatal("deleted twice")
	}
	in1 := in3.Add(24 * time.Hour)
	s.AddAcks(ctx, AckInput{Kind: "flagged", DeviceIDs: []int64{b}, Reason: "lab", By: "ivan", Until: &in1})
	if err := s.DeleteDevice(ctx, b); err != nil {
		t.Fatal(err)
	}
	// for a time, an acknowledgement holds whatever the release (it once held for none)
	if err := s.AddAcks(ctx, AckInput{Kind: "patch-gap", DeviceIDs: []int64{a}, Reason: "window", By: "olga", Until: &in1}); err != nil {
		t.Fatal(err)
	}
	if err := s.AddAcks(ctx, AckInput{Kind: "upgrade", DeviceIDs: []int64{a}, Reason: "waiting", By: "olga", Release: "7.24.4"}); err != nil {
		t.Fatal(err)
	}
	set, _ = s.AckSetOf(ctx, nil)
	if !set.HasRelease("patch-gap", a, "7.23.6") || !set.HasRelease("patch-gap", a, "7.99") {
		t.Fatal("a patch-gap acknowledged for a day must hold for any release")
	}
	if !set.HasRelease("upgrade", a, "7.24.4") || set.HasRelease("upgrade", a, "7.24.5") || set.HasRelease("patch-gap", b, "7.24.4") {
		t.Fatal("an upgrade ack must hold until a newer latest only")
	}
	var left int
	s.DB.QueryRow("SELECT COUNT(*) FROM acks WHERE device_id=?", b).Scan(&left)
	if left != 0 {
		t.Fatalf("%d acks of a deleted device", left)
	}
}
