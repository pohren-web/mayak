package fleet

import (
	"context"
	"slices"
	"testing"

	"mayak/internal/auth"
)

// The activity log by site (SPEC M1.4), in the store: which entries a user of
// some sites, one of no site and an API key see.
func TestActivityBySite(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	one, two := int64(1), int64(2)
	s.LogAt(ctx, nil, At(&one), "a1", "", "")
	s.LogAt(ctx, nil, At(&two), "a2", "", "")
	s.LogAt(ctx, nil, At(&one, &two), "a12", "", "")
	s.LogAt(ctx, nil, At(nil), "loose", "", "")
	s.Log(ctx, nil, "fleet", "", "")
	key := &auth.User{Username: "key:ci", Role: "admin", SiteScope: []int64{1}, APIKeyID: 9}
	s.Log(ctx, key, "by-key", "", "")
	mine := &auth.User{ID: 7, Username: "nora", Role: "admin", SiteScope: []int64{1}}
	s.Log(ctx, mine, "by-nora", "", "")

	seen := func(u *auth.User) []string {
		t.Helper()
		list, err := s.ListActivity(ctx, u, 100)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, a := range list {
			out = append(out, a.Action)
		}
		slices.Sort(out)
		return out
	}
	for _, c := range []struct {
		u    *auth.User
		want []string
	}{
		{nil, []string{"a1", "a12", "a2", "by-key", "by-nora", "fleet", "loose"}},
		{&auth.User{ID: 1, Role: "admin", AllSites: true}, []string{"a1", "a12", "a2", "by-key", "by-nora", "fleet", "loose"}},
		{mine, []string{"a1", "by-nora", "loose"}},
		{key, []string{"a1", "by-key", "loose"}},
		{&auth.User{ID: 8, Role: "admin", SiteScope: []int64{}}, []string{"loose"}},
		{&auth.User{ID: 9, Role: "admin", SiteScope: []int64{1, 2}}, []string{"a1", "a12", "a2", "loose"}},
	} {
		if got := seen(c.u); !slices.Equal(got, c.want) {
			t.Errorf("%+v: %v, want %v", c.u, got, c.want)
		}
	}
}
