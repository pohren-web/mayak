package auth

import "testing"

func ptr(v int64) *int64 { return &v }

// Table-driven matrix of SPEC M1.1/M1.2 (REVIEW SEC-9, SEC-10, SEC-13).
func TestAccessMatrix(t *testing.T) {
	hq, east := ptr(1), ptr(2)
	cases := []struct {
		name                             string
		u                                User
		hq, east, siteless               bool
		manageSites, manageDevices, test bool
	}{
		{"superadmin", User{Role: "superadmin"}, true, true, true, true, true, true},
		{"admin, all sites", User{Role: "admin", AllSites: true}, true, true, true, true, true, true},
		{"admin, HQ only", User{Role: "admin", SiteScope: []int64{1}}, true, false, true, false, true, true},
		{"operator, all sites", User{Role: "operator", AllSites: true}, true, true, false, false, false, true},
		{"operator, HQ only", User{Role: "operator", SiteScope: []int64{1}}, true, false, false, false, false, true},
		{"viewer, all sites", User{Role: "viewer", AllSites: true}, true, true, false, false, false, false},
		{"viewer, HQ only", User{Role: "viewer", SiteScope: []int64{1}}, true, false, false, false, false, false},
		// SEC-13: a scoped user whose last site was deleted sees nothing
		{"viewer, no sites left", User{Role: "viewer", SiteScope: []int64{}}, false, false, false, false, false, false},
	}
	for _, c := range cases {
		u := c.u
		got := []bool{u.CanAccessSite(hq), u.CanAccessSite(east), u.CanAccessSite(nil), u.ManagesSites(), u.ManagesDevices(), u.AtLeast("operator")}
		want := []bool{c.hq, c.east, c.siteless, c.manageSites, c.manageDevices, c.test}
		for i, label := range []string{"HQ", "EAST", "site-less", "manage sites", "manage devices", "test connection"} {
			if got[i] != want[i] {
				t.Errorf("%s: %s = %v, want %v", c.name, label, got[i], want[i])
			}
		}
		// the SQL filter must agree with CanAccessSite
		where, args := u.DeviceFilter("d")
		if (where == "0") != (!c.hq && !c.east && !c.siteless) {
			t.Errorf("%s: DeviceFilter %q %v", c.name, where, args)
		}
	}
}

// REVIEW R15/R21: templates and presets are changed by their owner or an
// admin, and only by those who see every site they were made for.
func TestMayChange(t *testing.T) {
	hq, east := Made{Sites: []int64{1}}, Made{Sites: []int64{2}}
	all, none := Made{All: true}, Made{Sites: []int64{}}
	owner := ptr(7)
	cases := []struct {
		name  string
		u     User
		owner *int64
		m     Made
		want  bool
	}{
		{"superadmin, anything", User{ID: 1, Role: "superadmin"}, nil, all, true},
		{"admin of every site, made for all", User{ID: 2, Role: "admin", AllSites: true}, owner, all, true},
		{"HQ admin, made for HQ", User{ID: 3, Role: "admin", SiteScope: []int64{1}}, owner, hq, true},
		{"HQ admin, made for EAST", User{ID: 3, Role: "admin", SiteScope: []int64{1}}, owner, east, false},
		{"HQ admin, made for all", User{ID: 3, Role: "admin", SiteScope: []int64{1}}, nil, all, false},
		{"HQ operator, owner", User{ID: 7, Role: "operator", SiteScope: []int64{1}}, owner, hq, true},
		{"HQ operator, not the owner", User{ID: 8, Role: "operator", SiteScope: []int64{1}}, owner, hq, false},
		{"owner moved to EAST", User{ID: 7, Role: "operator", SiteScope: []int64{2}}, owner, hq, false},
		{"operator of every site, not the owner", User{ID: 8, Role: "operator", AllSites: true}, owner, all, false},
		{"owner gone", User{ID: 7, Role: "operator", AllSites: true}, nil, all, false},
		{"API key, operator", User{Role: "operator", AllSites: true, APIKeyID: 7}, ptr(0), all, false},
		{"made for no site", User{ID: 9, Role: "admin", SiteScope: []int64{}}, owner, none, true},
	}
	for _, c := range cases {
		if got := c.u.MayChange(c.owner, c.m); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
	if m := (&User{Role: "operator", SiteScope: []int64{1, 2}}).Making(); m.All || len(m.Sites) != 2 {
		t.Errorf("Making of a scoped user: %+v", m)
	}
	if m := (&User{Role: "operator", AllSites: true}).Making(); !m.All {
		t.Errorf("Making of a user of every site: %+v", m)
	}
}
