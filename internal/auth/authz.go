package auth

// Authorisation rules of SPEC M1.1/M1.2 in one place (REVIEW SEC-9, SEC-10,
// SEC-13). Handlers never decide visibility themselves: they ask these
// methods, and list endpoints filter in SQL with DeviceFilter / SiteFilter.

import (
	"fmt"
	"strings"
)

var roleRank = map[string]int{"viewer": 0, "operator": 1, "admin": 2, "superadmin": 3}

// ValidRole reports whether r is one of the four roles.
func ValidRole(r string) bool { _, ok := roleRank[r]; return ok }

// AtLeast: the user's role is r or higher.
func (u *User) AtLeast(r string) bool { return roleRank[u.Role] >= roleRank[r] }

// Unrestricted: sees every site (superadmin always; others with scope 'all').
func (u *User) Unrestricted() bool { return u.Role == "superadmin" || u.AllSites }

// SeesSiteless: devices without a site are visible to superadmin and admin only.
func (u *User) SeesSiteless() bool { return u.AtLeast("admin") }

// CanAccessSite: siteID nil means "no site".
func (u *User) CanAccessSite(siteID *int64) bool {
	if siteID == nil {
		return u.SeesSiteless()
	}
	if u.Unrestricted() {
		return true
	}
	for _, s := range u.SiteScope {
		if s == *siteID {
			return true
		}
	}
	return false
}

// ManagesSites: create, rename, delete sites — superadmin or unrestricted admin.
func (u *User) ManagesSites() bool {
	return u.Role == "superadmin" || (u.Role == "admin" && u.AllSites)
}

// ManagesDevices: add, edit, duplicate, delete devices — admin and up (SEC-10).
// Operators run day-to-day operations (test connection, later commands and upgrades).
func (u *User) ManagesDevices() bool { return u.AtLeast("admin") }

// DeviceFilter returns an SQL condition on the devices table alias that keeps
// only devices this user may see, plus its arguments.
func (u *User) DeviceFilter(alias string) (string, []any) {
	col := alias + ".site_id"
	var parts []string
	var args []any
	switch {
	case u.Unrestricted():
		parts = append(parts, col+" IS NOT NULL")
	case len(u.SiteScope) > 0:
		parts = append(parts, col+" IN ("+placeholders(len(u.SiteScope))+")")
		for _, s := range u.SiteScope {
			args = append(args, s)
		}
	}
	if u.SeesSiteless() {
		parts = append(parts, col+" IS NULL")
	}
	if len(parts) == 0 {
		return "0", nil
	}
	return "(" + strings.Join(parts, " OR ") + ")", args
}

// SiteFilter returns an SQL condition on the sites table alias.
func (u *User) SiteFilter(alias string) (string, []any) {
	if u.Unrestricted() {
		return "1", nil
	}
	if len(u.SiteScope) == 0 {
		return "0", nil
	}
	args := make([]any, len(u.SiteScope))
	for i, s := range u.SiteScope {
		args[i] = s
	}
	return fmt.Sprintf("%s.id IN (%s)", alias, placeholders(len(u.SiteScope))), args
}

func placeholders(n int) string { return strings.TrimSuffix(strings.Repeat("?,", n), ",") }

// Made: the sites something a user made (a template, a preset) is made for
// — the sites its maker saw when making it (REVIEW R15, R21). All: every
// site (made by someone who sees them all, or before this was kept).
type Made struct {
	All   bool
	Sites []int64
}

// Making: what u makes now is made for the sites u sees.
func (u *User) Making() Made {
	if u.Unrestricted() {
		return Made{All: true}
	}
	return Made{Sites: append([]int64{}, u.SiteScope...)}
}

// Covers: u sees every site m was made for.
func (u *User) Covers(m Made) bool {
	if u.Unrestricted() {
		return true
	}
	if m.All {
		return false
	}
	for _, s := range m.Sites {
		if !u.CanAccessSite(&s) {
			return false
		}
	}
	return true
}

// MayChange: u may change or delete what owner (nil: unknown, or the
// account is gone) made for m — its owner or an admin, and either only while
// they see every site it was made for. An API key owns nothing.
func (u *User) MayChange(owner *int64, m Made) bool {
	if !u.Covers(m) {
		return false
	}
	if u.AtLeast("admin") {
		return true
	}
	return owner != nil && u.APIKeyID == 0 && u.ID != 0 && *owner == u.ID
}
