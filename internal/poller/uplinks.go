package poller

// Uplinks (SPEC M17.2): which interfaces are uplinks is decided here, before
// the poll is stored (fleet.MarkUplinks), and each poll is compared with the
// last one, the first after a start with what was stored before it (recall):
// an uplink that stops running is down,
// one that runs again is up, one whose addresses change while it runs has a
// new address, one that runs at another speed than the last one read has a
// new speed (queue 42) - each an event for the subscribers and the webhooks.

import (
	"slices"
	"strings"
	"sync"

	"mayak/internal/fleet"
)

type uplinkState struct {
	running bool
	addrs   string // sorted, comma-separated; "" with addresses not read
	read    bool   // the addresses were read
	speed   string // the last speed read while it ran; kept while it is down
}

// UplinkChange is one change of one uplink between two polls.
type UplinkChange struct {
	Interface, Comment, State string // State: down | up | address | speed
	Addresses, Before         []string
	From, To                  string // speed: the last one read, the new one
	Slower                    bool   // speed: the new one is lower
}

type matcherCache struct {
	mu    sync.Mutex
	words string
	match func(string) bool
}

func (c *matcherCache) get(words string) func(string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.match == nil || c.words != words {
		c.words, c.match = words, fleet.UplinkMatcher(words)
	}
	return c.match
}

func uplinkStates(ifaces []fleet.IfaceSnap) map[string]uplinkState {
	out := map[string]uplinkState{}
	for _, i := range ifaces {
		if !i.Uplink {
			continue
		}
		st := uplinkState{running: i.Running && !i.Disabled, read: i.Addresses != nil}
		if st.running && fleet.RateMbps(i.Speed) > 0 {
			st.speed = i.Speed
		}
		if st.read {
			a := slices.Clone(i.Addresses)
			slices.Sort(a)
			st.addrs = strings.Join(a, ",")
		}
		out[i.Name] = st
	}
	return out
}

// uplinkChanges compares two polls; an interface that is an uplink in only
// one of them (picked anew, renamed) tells nothing.
func uplinkChanges(before map[string]uplinkState, ifaces []fleet.IfaceSnap) []UplinkChange {
	var out []UplinkChange
	for _, i := range ifaces {
		if !i.Uplink {
			continue
		}
		prev, ok := before[i.Name]
		if !ok {
			continue
		}
		now := uplinkStates([]fleet.IfaceSnap{i})[i.Name]
		c := UplinkChange{Interface: i.Name, Comment: i.Comment, Addresses: nonNil(i.Addresses), Before: split(prev.addrs)}
		switch {
		case prev.running && !now.running:
			c.State = "down"
		case !prev.running && now.running:
			c.State = "up"
		case now.running && prev.read && now.read && prev.addrs != now.addrs:
			c.State = "address"
		}
		if c.State != "" {
			out = append(out, c)
		}
		// the speed, apart: a link that came back at another speed tells up,
		// then the speed (a speed not read yet tells nothing)
		if now.speed != "" && prev.speed != "" && now.speed != prev.speed {
			from, to := fleet.RateMbps(prev.speed), fleet.RateMbps(now.speed)
			if from != to {
				out = append(out, UplinkChange{Interface: i.Name, Comment: i.Comment, State: "speed", From: prev.speed, To: now.speed, Slower: to < from,
					Addresses: nonNil(i.Addresses), Before: split(prev.addrs)})
			}
		}
	}
	return out
}

// nextUplinkStates: the states to compare the next poll with; an uplink that
// is down (or whose speed is not read) keeps the last speed it ran at.
func nextUplinkStates(before map[string]uplinkState, ifaces []fleet.IfaceSnap) map[string]uplinkState {
	next := uplinkStates(ifaces)
	for name, st := range next {
		if st.speed == "" {
			st.speed = before[name].speed
			next[name] = st
		}
	}
	return next
}

func nonNil(v []string) []string {
	if v == nil {
		return []string{}
	}
	return v
}

func split(v string) []string {
	if v == "" {
		return []string{}
	}
	return strings.Split(v, ",")
}
