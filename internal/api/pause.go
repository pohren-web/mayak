package api

// Pausing a device or a site (SPEC M16.2): admins, for devices they see.
// {"seconds": 3600} pauses for an hour; without it, until resumed by hand.

import (
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"mayak/internal/auth"
	"mayak/internal/fleet"
	"mayak/internal/notify"
)

const maxPause = 7 * 24 * time.Hour

type pauseRequest struct {
	Seconds int `json:"seconds"`
}

// until: the end of a pause asked for, zero = by hand.
func (p pauseRequest) until(w http.ResponseWriter) (time.Time, string, bool) {
	switch {
	case p.Seconds < 0 || time.Duration(p.Seconds)*time.Second > maxPause:
		writeError(w, http.StatusBadRequest, "seconds: 0 (until resumed) to 604800 (a week)")
		return time.Time{}, "", false
	case p.Seconds == 0:
		return time.Time{}, "until resumed", true
	}
	t := time.Now().Add(time.Duration(p.Seconds) * time.Second)
	return t, "until " + t.UTC().Format("2006-01-02 15:04:05") + " UTC", true
}

func (s *Server) forgetAll(ids []int64) {
	for _, id := range ids {
		s.forget(id) // the polling session ends; a resumed device starts a new one
	}
}

func (s *Server) pauseDevice(w http.ResponseWriter, r *http.Request, u *auth.User) {
	id, ok := pathID(w, r, "id")
	if !ok || !s.devicesAllowed(w, u) {
		return
	}
	d, err := s.Store.GetDevice(r.Context(), u, id)
	if err != nil {
		s.fail(w, err)
		return
	}
	var in pauseRequest
	if !readJSON(w, r, &in) {
		return
	}
	until, text, ok := in.until(w)
	if !ok {
		return
	}
	if !d.Enabled && !d.Paused {
		writeError(w, http.StatusConflict, "the device is disabled: there is nothing to pause")
		return
	}
	done, err := s.Store.Pause(r.Context(), []int64{id}, until)
	if err != nil {
		s.internal(w, err)
		return
	}
	s.forgetAll(done)
	s.Store.LogAt(r.Context(), u, fleet.At(d.SiteID), "device-pause", d.Name, text)
	s.deviceAnswer(w, r, id)
}

func (s *Server) resumeDevice(w http.ResponseWriter, r *http.Request, u *auth.User) {
	id, ok := pathID(w, r, "id")
	if !ok || !s.devicesAllowed(w, u) {
		return
	}
	d, err := s.Store.GetDevice(r.Context(), u, id)
	if err != nil {
		s.fail(w, err)
		return
	}
	if !d.Paused {
		writeError(w, http.StatusConflict, "the device is not paused")
		return
	}
	done, err := s.Store.Resume(r.Context(), []int64{id})
	if err != nil {
		s.internal(w, err)
		return
	}
	s.forgetAll(done)
	if s.IDS != nil {
		s.IDS.ReleasePending(done) // releases it missed while paused (REVIEW R4)
	}
	resumed(s.Notify, done, "by hand", u.Username)
	s.Store.LogAt(r.Context(), u, fleet.At(d.SiteID), "device-resume", d.Name, "")
	s.deviceAnswer(w, r, id)
}

func (s *Server) deviceAnswer(w http.ResponseWriter, r *http.Request, id int64) {
	d, err := s.Store.GetDevice(r.Context(), nil, id)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, d)
}

// siteDevices: the site as the user sees it, and its devices the user sees.
func (s *Server) siteDevices(w http.ResponseWriter, r *http.Request, u *auth.User) (*fleet.Site, []fleet.Device, bool) {
	id, ok := pathID(w, r, "id")
	if !ok || !s.devicesAllowed(w, u) {
		return nil, nil, false
	}
	sites, err := s.Store.ListSites(r.Context(), u)
	if err != nil {
		s.internal(w, err)
		return nil, nil, false
	}
	for i := range sites {
		if sites[i].ID == id {
			devices, err := s.Store.ListDevices(r.Context(), u, fleet.DeviceQuery{Site: &id})
			if err != nil {
				s.internal(w, err)
				return nil, nil, false
			}
			return &sites[i], devices, true
		}
	}
	writeError(w, http.StatusNotFound, "site not found")
	return nil, nil, false
}

// pauseWithSite pauses a device added to a paused site, or moved into one,
// until the site's pause ends; it returns a note for the activity log.
func (s *Server) pauseWithSite(r *http.Request, id int64) string {
	paused, err := s.Store.PauseIfSitePaused(r.Context(), id)
	if err != nil {
		slog.Warn("pausing a device with its site", "device", id, "err", err)
		return ""
	}
	if !paused {
		return ""
	}
	s.forget(id)
	return "paused with its site"
}

// resumed tells the webhooks that devices are polled again (SPEC M16.2): a
// device coming back from a pause goes through "unknown", which raises no
// "online" event. how: "by hand" or "its time ran out".
// Resumed: the same for the pauses that end by themselves (app).
func Resumed(n *notify.Service, ids []int64) { resumed(n, ids, "its time ran out", "") }

func resumed(n *notify.Service, ids []int64, how, by string) {
	if n == nil {
		return
	}
	for _, id := range ids {
		data := map[string]any{"how": how}
		if by != "" {
			data["by"] = by
		}
		n.Emit(notify.Event{Type: "device.resumed", DeviceID: id, Data: data})
	}
}

// pauseSite pauses the site's devices that are polled now and marks the site
// paused: a device added to it or moved into it before the end is paused too.
func (s *Server) pauseSite(w http.ResponseWriter, r *http.Request, u *auth.User) {
	site, devices, ok := s.siteDevices(w, r, u)
	if !ok {
		return
	}
	var in pauseRequest
	if !readJSON(w, r, &in) {
		return
	}
	until, text, ok := in.until(w)
	if !ok {
		return
	}
	ids := make([]int64, 0, len(devices))
	for _, d := range devices {
		ids = append(ids, d.ID)
	}
	done, err := s.Store.PauseSite(r.Context(), site.ID, ids, until)
	if err != nil {
		s.internal(w, err)
		return
	}
	s.forgetAll(done)
	s.Store.LogAt(r.Context(), u, fleet.At(&site.ID), "site-pause", site.Name, fmt.Sprintf("%d device(s) %s", len(done), text))
	writeJSON(w, http.StatusOK, map[string]any{"paused": len(done)})
}

func (s *Server) resumeSite(w http.ResponseWriter, r *http.Request, u *auth.User) {
	site, devices, ok := s.siteDevices(w, r, u)
	if !ok {
		return
	}
	ids := make([]int64, 0, len(devices))
	for _, d := range devices {
		ids = append(ids, d.ID)
	}
	done, err := s.Store.ResumeSite(r.Context(), site.ID, ids)
	if err != nil {
		s.internal(w, err)
		return
	}
	s.forgetAll(done)
	if s.IDS != nil {
		s.IDS.ReleasePending(done) // releases it missed while paused (REVIEW R4)
	}
	resumed(s.Notify, done, "by hand", u.Username)
	s.Store.LogAt(r.Context(), u, fleet.At(&site.ID), "site-resume", site.Name, fmt.Sprintf("%d device(s)", len(done)))
	writeJSON(w, http.StatusOK, map[string]any{"resumed": len(done)})
}
