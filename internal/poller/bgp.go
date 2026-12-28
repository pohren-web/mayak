package poller

import (
	"strings"

	"mayak/internal/fleet"
	"mayak/internal/routeros"
)

// BGPChange: a session that went down, came up, or was reset between two
// polls (SPEC M10: "BGP session down/reset").
type BGPChange struct {
	Session fleet.BGPSnap // as the router has it now (for "down": as it was)
	State   string        // down, up, reset
}

// bgpChanges compares two reads of a device's sessions. Down: established
// before, now not or gone from the cache. Up: established now, not before (a
// session new to a device already read counts too). Reset: established both
// times but started again in between — last-started changed, or, when the
// router gives none, the uptime went back.
func bgpChanges(before, now []fleet.BGPSnap) []BGPChange {
	was := map[string]fleet.BGPSnap{}
	for _, b := range before {
		was[b.Name] = b
	}
	var out []BGPChange
	seen := map[string]bool{}
	for _, n := range now {
		seen[n.Name] = true
		p, known := was[n.Name]
		switch {
		case known && p.Established && !n.Established:
			out = append(out, BGPChange{n, "down"})
		case (!known || !p.Established) && n.Established:
			out = append(out, BGPChange{n, "up"})
		case p.Established && n.Established && restartedSession(p, n):
			out = append(out, BGPChange{n, "reset"})
		}
	}
	for _, b := range before {
		if !seen[b.Name] && b.Established {
			out = append(out, BGPChange{b, "down"})
		}
	}
	return out
}

func restartedSession(before, now fleet.BGPSnap) bool {
	if before.LastStarted != "" && now.LastStarted != "" {
		return before.LastStarted != now.LastStarted
	}
	b := routeros.BGPUptime(strings.ReplaceAll(before.Uptime, " ", ""))
	n := routeros.BGPUptime(strings.ReplaceAll(now.Uptime, " ", ""))
	return b > 0 && n < b
}
