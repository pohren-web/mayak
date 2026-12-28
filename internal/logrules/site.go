package logrules

// The digest of a site (SPEC M17.5): the items of its devices' digests
// summed up in one block, so a site is read at a glance before its devices.
// Items are joined by kind; an account (changed-by) or an address
// (new-source) is joined only with itself, since the same account or address
// on several routers is the point.

import (
	"fmt"
	"slices"
	"strings"
)

// SiteDevice: one device's digest, as the site block reads it.
type SiteDevice struct {
	ID       int64
	Name     string
	Problems []DigestItem
	Changes  []DigestItem
}

// SiteRouter: a device an item of a site block is seen on.
type SiteRouter struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

// SiteItem: one line of a site block.
type SiteItem struct {
	Kind    string       `json:"kind"`
	Key     string       `json:"key"` // the account or the address; "" for the others
	Title   string       `json:"title"`
	Count   int          `json:"count"`
	Change  bool         `json:"change"` // a change (else a problem)
	Routers []SiteRouter `json:"routers"`
}

// kindOrder: problems first, as the device digest orders them.
var kindOrder = []string{"login-failures", "flapping", "tunnel", "conflict", "script", "slow-uplink", "changed-by", "new-source"}

// SiteDigest sums up the digests of a site's devices.
func SiteDigest(devices []SiteDevice) []SiteItem {
	byKey := map[string]*SiteItem{}
	var keys []string
	add := func(d SiteDevice, it DigestItem, change bool) {
		key := ""
		if it.Kind == "changed-by" || it.Kind == "new-source" {
			key = it.Key
		}
		k := it.Kind + "\x00" + key
		x := byKey[k]
		if x == nil {
			x = &SiteItem{Kind: it.Kind, Key: key, Change: change}
			byKey[k] = x
			keys = append(keys, k)
		}
		x.Count += max(it.Count, 1)
		if !slices.ContainsFunc(x.Routers, func(r SiteRouter) bool { return r.ID == d.ID }) {
			x.Routers = append(x.Routers, SiteRouter{ID: d.ID, Name: d.Name})
		}
	}
	for _, d := range devices {
		for _, it := range d.Problems {
			add(d, it, false)
		}
		for _, it := range d.Changes {
			add(d, it, true)
		}
	}
	out := make([]SiteItem, 0, len(keys))
	for _, k := range keys {
		x := byKey[k]
		x.Title = siteTitle(x)
		out = append(out, *x)
	}
	slices.SortStableFunc(out, func(a, b SiteItem) int {
		if c := slices.Index(kindOrder, a.Kind) - slices.Index(kindOrder, b.Kind); c != 0 {
			return c
		}
		if c := len(b.Routers) - len(a.Routers); c != 0 {
			return c
		}
		return strings.Compare(a.Key, b.Key)
	})
	return out
}

func siteTitle(x *SiteItem) string {
	on := fmt.Sprintf("on %d router%s", len(x.Routers), plural(len(x.Routers)))
	switch x.Kind {
	case "login-failures":
		return fmt.Sprintf("%d failed login%s %s", x.Count, plural(x.Count), on)
	case "flapping":
		return fmt.Sprintf("ports going up and down %s (%d times)", on, x.Count)
	case "tunnel":
		return fmt.Sprintf("tunnels not staying up %s (%d times)", on, x.Count)
	case "conflict":
		return fmt.Sprintf("%d address conflict message%s %s", x.Count, plural(x.Count), on)
	case "script":
		return fmt.Sprintf("scripts failing %s (%d errors)", on, x.Count)
	case "slow-uplink": // now, from the polls (internal/api/digest.go)
		return fmt.Sprintf("uplinks below their usual speed %s", on)
	case "changed-by":
		return fmt.Sprintf("%d configuration change%s by %s %s", x.Count, plural(x.Count), x.Key, on)
	case "new-source":
		return fmt.Sprintf("logins from %s, not seen before, %s", x.Key, on)
	}
	return fmt.Sprintf("%s %s", x.Kind, on)
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}
