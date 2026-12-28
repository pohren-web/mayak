package api

import (
	"net/http"
	"strconv"

	"mayak/internal/auth"
	"mayak/internal/backup"
	"mayak/internal/fleet"
)

type adviceRow struct {
	backup.Advice
	Acked bool `json:"acked"`
}

type hardeningRow struct {
	DeviceID  int64       `json:"deviceId"`
	Device    string      `json:"device"`
	Site      *string     `json:"site"`
	CheckedAt *int64      `json:"checkedAt"` // nil: no complete backup, nothing is known
	Items     []adviceRow `json:"items"`
}

// hardening (queue 166): what to improve on the routers, by their backups.
// The text of configurations, so for admins, as they are.
func (s *Server) hardening(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if !mayReadBackups(w, u) || !s.backupsOn(w) {
		return
	}
	q, ok := query(w, r, "device")
	if !ok {
		return
	}
	devices, err := s.Store.ListDevices(r.Context(), u, fleet.DeviceQuery{})
	if err != nil {
		s.internal(w, err)
		return
	}
	acks, err := s.Store.AckSetOf(r.Context(), u)
	if err != nil {
		s.internal(w, err)
		return
	}
	sites, err := s.Store.ListSites(r.Context(), u)
	if err != nil {
		s.internal(w, err)
		return
	}
	siteName := map[int64]string{}
	for _, x := range sites {
		siteName[x.ID] = x.Name
	}
	out, ids := []hardeningRow{}, []int64{}
	for _, d := range devices {
		if !d.Enabled || q["device"] != "" && strconv.FormatInt(d.ID, 10) != q["device"] {
			continue
		}
		row := hardeningRow{DeviceID: d.ID, Device: d.Name, Items: []adviceRow{}}
		if d.SiteID != nil {
			n := siteName[*d.SiteID]
			row.Site = &n
		}
		out, ids = append(out, row), append(ids, d.ID)
	}
	report, err := s.Resolvers.Check(r.Context(), u, ids)
	if err != nil {
		s.internal(w, err)
		return
	}
	for i := range out {
		a, ok := report.Advice[out[i].DeviceID]
		if !ok {
			continue
		}
		out[i].CheckedAt = &a.CheckedAt
		for _, x := range a.Items {
			out[i].Items = append(out[i].Items, adviceRow{Advice: x, Acked: acks.Has(fleet.HardeningKind, out[i].DeviceID, x.ID)})
		}
	}
	writeJSON(w, http.StatusOK, out)
}
