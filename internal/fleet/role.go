package fleet

import "strings"

// Roles of a device (SPEC M16.9). A fleet is not only routers: a site may be
// a gateway, five switches and three access points.
var Roles = []string{"router", "switch", "ap"}

// ValidRole reports whether r is one of Roles.
func ValidRole(r string) bool {
	for _, x := range Roles {
		if x == r {
			return true
		}
	}
	return false
}

// RoleOfModel tells the role from the board name RouterOS reports: MikroTik's
// switch lines (CRS, CSS, netPower) and its access points without routing as
// their purpose (cAP, wAP, mAP is a router). Everything else — and a model
// not read yet — is a router. A guess: the role set by hand wins.
func RoleOfModel(board *string) string {
	if board == nil {
		return "router"
	}
	b := strings.ToLower(strings.TrimSpace(*board))
	switch {
	case strings.HasPrefix(b, "crs"), strings.HasPrefix(b, "css"), strings.HasPrefix(b, "netpower"):
		return "switch"
	case strings.HasPrefix(b, "cap"), strings.HasPrefix(b, "wap"), strings.HasPrefix(b, "rbcap"), strings.HasPrefix(b, "rbwap"):
		return "ap"
	}
	return "router"
}
