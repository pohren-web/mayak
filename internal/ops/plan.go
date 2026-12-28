package ops

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"time"

	"mayak/internal/auth"
	"mayak/internal/fleet"
	"mayak/internal/poller"
	"mayak/internal/updates"
)

// UpgradeCheck is what PlanUpgrade found.
type UpgradeCheck struct {
	Targets []fleet.Target
	Plans   map[int64]UpgradePlan
	Items   []fleet.ScheduleItem // the plan, as a schedule keeps it
	Refused []string             // "name: why" — any refusal means nothing runs
	Done    []string             // scheduled routers that already run their planned version
	Notes   []string             // the PoE order explained (PoENotes)
}

// ErrStaleVersions: the latest versions were not checked within a day.
var ErrStaleVersions = errors.New("the latest versions were not checked within a day: check for new versions first")

// PlanUpgrade checks the routers for u now (SPEC M6.7): visible, able to take
// commands, behind the latest of the channel they install from — never down,
// never past the channel. With pinned (a schedule, M6.8), each router must
// still run the version it was scheduled from, and its channel still offer
// exactly the version pinned then: nothing is installed that was not
// approved. A router already running its pinned version is done, not
// refused. needWriteAccount: nobody will be there to give a run-as account.
// A new plan runs in the PoE order (PoEOrder); a pinned one keeps the order
// confirmed when it was scheduled.
func PlanUpgrade(ctx context.Context, st *fleet.Store, u *auth.User, live bool, ids []int64, pinned map[int64]fleet.ScheduleItem, needWriteAccount bool) (*UpgradeCheck, error) {
	releases, err := st.Releases(ctx)
	if err != nil {
		return nil, err
	}
	latest, fresh := map[string]string{}, int64(0)
	for _, x := range releases {
		latest[x.Channel] = x.Version
		fresh = max(fresh, x.CheckedAt)
	}
	if time.Since(time.UnixMilli(fresh)) > 24*time.Hour {
		return nil, ErrStaleVersions
	}
	c := &UpgradeCheck{Plans: map[int64]UpgradePlan{}}
	for _, id := range ids {
		d, err := st.GetDevice(ctx, u, id)
		if err != nil {
			var fe *fleet.Error
			if errors.As(err, &fe) {
				name := fmt.Sprintf("device %d", id)
				if p, ok := pinned[id]; ok {
					name = p.Name
				}
				c.Refused = append(c.Refused, name+": not found, or not visible to "+u.Username)
				continue
			}
			return nil, err
		}
		if why := poller.Refusal(d, live); why != "" {
			c.Refused = append(c.Refused, d.Name+": "+why)
			continue
		}
		if needWriteAccount && d.ReadOnly && !d.HasWriteAccount {
			c.Refused = append(c.Refused, d.Name+": its account is read-only and it has no account for changes (device settings) — nobody will be there to give one")
			continue
		}
		installed, ch := str(d.RouterOS), fleet.ChannelOf(d)
		to, state := updates.DeviceState(installed, ch, latest)
		if p, ok := pinned[id]; ok {
			switch {
			case installed == p.To:
				c.Done = append(c.Done, fmt.Sprintf("%s: already runs %s", d.Name, p.To))
				continue
			case installed != p.From:
				c.Refused = append(c.Refused, fmt.Sprintf("%s: runs %s, not %s as when scheduled", d.Name, installed, p.From))
				continue
			case to != p.To:
				c.Refused = append(c.Refused, fmt.Sprintf("%s: %s offers %s now, not %s as when scheduled — not installed unapproved", d.Name, ch, to, p.To))
				continue
			}
		}
		switch state {
		case "behind":
		case "current":
			c.Refused = append(c.Refused, d.Name+": already runs the latest of its channel")
			continue
		case "newer":
			c.Refused = append(c.Refused, fmt.Sprintf("%s: runs %s, newer than its channel's %s — never a downgrade", d.Name, installed, to))
			continue
		default:
			c.Refused = append(c.Refused, d.Name+": its version or channel is not known")
			continue
		}
		c.Plans[d.ID] = UpgradePlan{From: installed, To: to, Channel: ch}
		c.Items = append(c.Items, fleet.ScheduleItem{DeviceID: d.ID, Name: d.Name, From: installed, To: to, Channel: ch})
		c.Targets = append(c.Targets, fleet.TargetOf(d))
	}
	if pinned == nil && len(c.Items) > 0 {
		if err := c.poeOrder(ctx, st, u); err != nil {
			return nil, err
		}
	}
	return c, nil
}

// poeOrder puts the plan in the PoE order and explains it.
func (c *UpgradeCheck) poeOrder(ctx context.Context, st *fleet.Store, u *auth.User) error {
	by, err := st.PoweredBy(ctx)
	if err != nil || len(by) == 0 {
		return err
	}
	ids := make([]int64, len(c.Items))
	for i, x := range c.Items {
		ids[i] = x.DeviceID
	}
	order := PoEOrder(ids, by)
	pos := map[int64]int{}
	for i, id := range order {
		pos[id] = i
	}
	sort.SliceStable(c.Items, func(i, j int) bool { return pos[c.Items[i].DeviceID] < pos[c.Items[j].DeviceID] })
	sort.SliceStable(c.Targets, func(i, j int) bool { return pos[c.Targets[i].ID] < pos[c.Targets[j].ID] })
	devices, err := st.ListDevices(ctx, u, fleet.DeviceQuery{})
	if err != nil {
		return err
	}
	name := map[int64]string{}
	for _, d := range devices {
		name[d.ID] = d.Name
	}
	c.Notes = PoENotes(order, by, name)
	return nil
}

// Lines: "name: from → to (channel)" for the history and the activity log.
func (c *UpgradeCheck) Lines() []string {
	out := make([]string, 0, len(c.Items))
	for _, x := range c.Items {
		out = append(out, fmt.Sprintf("%s: %s → %s (%s)", x.Name, x.From, x.To, x.Channel))
	}
	return out
}
