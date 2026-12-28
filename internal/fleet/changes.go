package fleet

// What an edit changed, for the activity log (queue 24): "field: old → new"
// for every field that differs. A secret is never written, only that it
// changed (docs/DEVELOPING.md: secrets never logged).

import (
	"fmt"
	"maps"
	"slices"
	"strings"
)

// changes collects "name: a → b" lines.
type changes []string

func (c *changes) add(name string, a, b any) {
	sa, sb := show(a), show(b)
	if sa != sb {
		*c = append(*c, fmt.Sprintf("%s: %s → %s", name, sa, sb))
	}
}

func (c *changes) note(s string) { *c = append(*c, s) }

func (c changes) String() string { return strings.Join(c, "; ") }

// show: a value as one short line; nil and "" as "–".
func show(v any) string {
	var s string
	switch x := v.(type) {
	case nil:
		return "–"
	case *string:
		if x == nil {
			return "–"
		}
		s = *x
	case *int64:
		if x == nil {
			return "–"
		}
		s = fmt.Sprint(*x)
	case []string:
		s = strings.Join(x, ", ")
	case map[string]int:
		keys := slices.Sorted(maps.Keys(x))
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			parts = append(parts, fmt.Sprintf("%s=%d", k, x[k]))
		}
		s = strings.Join(parts, ", ")
	default:
		s = fmt.Sprint(x)
	}
	s = strings.Join(strings.Fields(s), " ")
	if s == "" {
		return "–"
	}
	if r := []rune(s); len(r) > 60 {
		s = string(r[:59]) + "…"
	}
	return s
}

// DeviceChanges: what an update changed on a device. siteName names a site
// id (nil: no site); in tells which secrets were given.
func DeviceChanges(a, b *Device, in DeviceInput, siteName func(*int64) string) string {
	var c changes
	c.add("name", a.Name, b.Name)
	c.add("host", a.Host, b.Host)
	c.add("second address", a.Host2, b.Host2)
	c.add("site", siteName(a.SiteID), siteName(b.SiteID))
	c.add("method", a.Method, b.Method)
	c.add("SSH port", a.SSHPort, b.SSHPort)
	c.add("REST port", a.APIPort, b.APIPort)
	c.add("SNMP port", a.SNMPPort, b.SNMPPort)
	c.add("user", a.Username, b.Username)
	c.add("SSH key", a.SSHKeyName, b.SSHKeyName)
	c.add("account for changes", a.WriteUsername, b.WriteUsername)
	c.add("poll interval ms", a.PollIntervalMs, b.PollIntervalMs)
	c.add("enabled", a.Enabled, b.Enabled)
	c.add("role", a.RoleSet, b.RoleSet)
	c.add("powered by device", a.PoweredBy, b.PoweredBy)
	c.add("alert limits", a.Thresholds, b.Thresholds)
	c.add("tags", a.Tags, b.Tags)
	c.add("notes", a.Notes, b.Notes)
	if in.Password != nil && *in.Password != "" {
		c.note("password changed")
	}
	if in.WritePassword != nil && *in.WritePassword != "" {
		c.note("password for changes changed")
	}
	if in.SNMPCommunity != nil {
		if *in.SNMPCommunity == "" {
			c.note("SNMP community removed")
		} else {
			c.note("SNMP community changed")
		}
	}
	return c.String()
}

// SiteChanges: what an update changed on a site.
func SiteChanges(a, b *Site) string {
	var c changes
	c.add("name", a.Name, b.Name)
	c.add("location", a.Location, b.Location)
	c.add("description", a.Description, b.Description)
	return c.String()
}
