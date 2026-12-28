package api

// The upgrades an admin makes by hand (queue 196): for an installation that
// only reads, and for routers not marked for writing. Mayak gives the order,
// what to look at first and the commands; it sends nothing.

import (
	"cmp"
	"net/http"
	"slices"
	"time"

	"mayak/internal/auth"
	"mayak/internal/fleet"
	"mayak/internal/ops"
	"mayak/internal/updates"
)

type handRow struct {
	ID          int64   `json:"id"`
	Name        string  `json:"name"`
	Site        *string `json:"site"`
	Status      string  `json:"status"`
	From        string  `json:"from"`
	To          string  `json:"to"`
	Channel     string  `json:"channel"`
	Board       *string `json:"board"`
	Gateway     bool    `json:"gateway"`     // it has an uplink: after those that have none
	Depend      int     `json:"depend"`      // about so many devices and people are connected through it
	RouterBoard bool    `json:"routerBoard"` // it has a firmware of its own
	BackupAt    *int64  `json:"backupAt"`    // the newest complete backup, epoch ms
	DiskFree    *int64  `json:"diskFree"`    // bytes; nil: not read
	DiskTotal   *int64  `json:"diskTotal"`
}

// handOrder: the least important first, so that a failure cuts off as little
// as possible: devices inside before those with an uplink, in each group the
// fewer depend on it the earlier (queue 199); what does not answer now comes
// last. Nobody goes before what it powers (ops.PoEOrder).
func handOrder(rows []handRow, poweredBy map[int64]int64) []handRow {
	slices.SortStableFunc(rows, func(a, b handRow) int {
		one := func(b bool) int {
			if b {
				return 1
			}
			return 0
		}
		return cmp.Or(cmp.Compare(one(a.Status != "online"), one(b.Status != "online")), cmp.Compare(one(a.Gateway), one(b.Gateway)),
			cmp.Compare(a.Depend, b.Depend), cmp.Compare(a.Name, b.Name))
	})
	ids, by := make([]int64, len(rows)), map[int64]handRow{}
	for i, r := range rows {
		ids[i], by[r.ID] = r.ID, r
	}
	for i, id := range ops.PoEOrder(ids, poweredBy) {
		rows[i] = by[id]
	}
	return rows
}

func (s *Server) upgradesByHand(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if !u.AtLeast("operator") {
		writeError(w, http.StatusForbidden, "forbidden")
		return
	}
	if _, ok := query(w, r); !ok {
		return
	}
	ctx := r.Context()
	releases, err := s.Store.Releases(ctx)
	if err != nil {
		s.internal(w, err)
		return
	}
	latest, checked := map[string]string{}, int64(0)
	for _, x := range releases {
		latest[x.Channel] = x.Version
		checked = max(checked, x.CheckedAt)
	}
	devices, err := s.Store.ListDevices(ctx, u, fleet.DeviceQuery{})
	if err != nil {
		s.internal(w, err)
		return
	}
	acks, err := s.Store.AckSetOf(ctx, u)
	if err != nil {
		s.internal(w, err)
		return
	}
	backups, err := s.Store.BackupRows(ctx, u)
	if err != nil {
		s.internal(w, err)
		return
	}
	saved := map[int64]fleet.BackupRow{}
	for _, b := range backups {
		saved[b.DeviceID] = b
	}
	hosts, err := s.Store.HostCounts(ctx)
	if err != nil {
		s.internal(w, err)
		return
	}
	vpn, err := s.Store.VPNUsers(ctx, u)
	if err != nil {
		s.internal(w, err)
		return
	}
	month := time.Now().AddDate(0, 0, -30)
	rows, ids := []handRow{}, []int64{}
	for _, d := range devices {
		ch := fleet.ChannelOf(&d)
		to, state := updates.DeviceState(str(d.RouterOS), ch, latest)
		if !d.Enabled || state != "behind" || acks.HasRelease("upgrade", d.ID, to) {
			continue
		}
		row := handRow{ID: d.ID, Name: d.Name, Site: saved[d.ID].Site, Status: d.Status, From: str(d.RouterOS), To: to, Channel: ch, Board: d.Board,
			RouterBoard: str(d.FirmwareCurrent) != "", BackupAt: saved[d.ID].LastGood}
		st, err := s.Store.RouterState(ctx, u, d.ID)
		if err != nil {
			s.fail(w, err)
			return
		}
		if st != nil {
			leases := 0
			for _, p := range st.Pools {
				leases += p.Used
			}
			row.Depend = max(hosts[d.ID], leases) // most of the ones are among the others
		}
		row.Depend += fleet.VPNPeople(vpn[d.ID], month) // who dials in from outside is in neither (queue 203)
		if st != nil && st.Storage != nil {
			row.DiskFree, row.DiskTotal = &st.Storage.Free, &st.Storage.Total
		}
		rows, ids = append(rows, row), append(ids, d.ID)
	}
	uplinks, err := s.Store.UplinksOf(ctx, ids)
	if err != nil {
		s.internal(w, err)
		return
	}
	for i := range rows {
		rows[i].Gateway = len(uplinks[rows[i].ID]) > 0
	}
	powered, err := s.Store.PoweredBy(ctx)
	if err != nil {
		s.internal(w, err)
		return
	}
	rows = handOrder(rows, powered)
	order, names := make([]int64, len(rows)), map[int64]string{}
	for i, x := range rows {
		order[i] = x.ID
	}
	for _, d := range devices {
		names[d.ID] = d.Name
	}
	notes := ops.PoENotes(order, powered, names)
	if notes == nil {
		notes = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"checkedAt": checked, "routers": rows, "notes": notes})
}
