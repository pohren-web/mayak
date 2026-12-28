package poller

// Watched ports (queue 90, SPEC M4.1): the interfaces chosen on the device
// page. A poll is compared with the interfaces as stored before it, not with
// what this server remembers: a port that went down while Mayak was stopped
// (every update is a stop) is told by the first poll after it, once.

import "mayak/internal/fleet"

// PortChange is a watched interface that stopped running or runs again.
type PortChange struct {
	Interface, Comment string
	Up                 bool
	Gone               bool // down: the router has no such interface any more
	Disabled           bool // down: it was switched off on the router
	Uplink             bool // it is an uplink too
}

func portChanges(watched []string, before map[string]fleet.IfaceSnap, list []fleet.IfaceSnap) []PortChange {
	if len(before) == 0 || len(list) == 0 {
		return nil // nothing to compare with, or nothing read
	}
	now := make(map[string]fleet.IfaceSnap, len(list))
	for _, i := range list {
		now[i.Name] = i
	}
	var out []PortChange
	for _, name := range watched {
		was, had := before[name]
		is, has := now[name]
		up := has && is.Running && !is.Disabled
		if up == (had && was.Running && !was.Disabled) {
			continue
		}
		c := PortChange{Interface: name, Comment: is.Comment, Up: up, Gone: !has, Disabled: has && is.Disabled, Uplink: is.Uplink}
		if !has {
			c.Comment, c.Uplink = was.Comment, was.Uplink
		}
		out = append(out, c)
	}
	return out
}
