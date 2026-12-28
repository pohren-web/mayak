package api

// The routers Mayak may write to (SPEC M16.6, queue 138): writing begins with
// one router, goes on to a site and then to all of them, as the admin marks
// them. It is asked in poller.Refusal and again by poller.Gate before every
// command. Nothing here goes to a router.

import (
	"fmt"
	"net/http"
	"strings"

	"mayak/internal/auth"
	"mayak/internal/fleet"
)

// markWrites marks routers, or takes the mark off: a signed-in admin (an API
// key never decides where writes go, ADR-0005 §4), for the devices they see,
// all or none. Marking needs a confirmation; taking it off works at once, in
// the middle of a run, too. In a read-only installation routers can be marked
// beforehand: READ_ONLY=true still refuses every write.
func (s *Server) markWrites(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if !sessionOnly(w, u) {
		return
	}
	if !u.ManagesDevices() {
		writeError(w, http.StatusForbidden, "only admins choose the routers Mayak may write to")
		return
	}
	var in struct {
		DeviceIDs []int64 `json:"deviceIds"`
		Allowed   *bool   `json:"allowed"`
		Confirm   bool    `json:"confirm"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if len(in.DeviceIDs) == 0 || in.Allowed == nil {
		writeError(w, http.StatusBadRequest, "deviceIds and allowed are required")
		return
	}
	if *in.Allowed && !in.Confirm {
		writeError(w, http.StatusBadRequest, "Mayak may then change these routers: send \"confirm\": true with the exact device ids")
		return
	}
	visible, err := s.Store.ListDevices(r.Context(), u, fleet.DeviceQuery{})
	if err != nil {
		s.internal(w, err)
		return
	}
	byID := map[int64]*fleet.Device{}
	for i := range visible {
		byID[visible[i].ID] = &visible[i]
	}
	names, sites := []string{}, []*int64{}
	for _, id := range in.DeviceIDs {
		d := byID[id]
		if d == nil {
			writeError(w, http.StatusNotFound, fmt.Sprintf("device %d not found", id))
			return
		}
		if *in.Allowed && d.Method == "snmp" {
			writeError(w, http.StatusConflict, d.Name+": SNMP-only device: no commands")
			return
		}
		names, sites = append(names, d.Name), append(sites, d.SiteID)
	}
	if err := s.Store.SetWriteAllowed(r.Context(), in.DeviceIDs, *in.Allowed); err != nil {
		s.internal(w, err)
		return
	}
	action := map[bool]string{true: "write-allowed", false: "write-forbidden"}[*in.Allowed]
	s.Store.LogAt(r.Context(), u, fleet.At(sites...), action, strings.Join(names, ", "), fmt.Sprintf("%d routers", len(names)))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
