package api

import (
	"net/http"

	"mayak/internal/auth"
	"mayak/internal/updates"
)

// getMapLayers: what the layers of the network map are drawn from (queue 206).
func (s *Server) getMapLayers(w http.ResponseWriter, r *http.Request, u *auth.User) {
	q, ok := query(w, r, "site")
	if !ok {
		return
	}
	site, none, ok := s.topologyView(w, r, u, q)
	if !ok {
		return
	}
	out, err := s.Store.MapLayers(r.Context(), u, site, none)
	if err != nil {
		s.fail(w, err)
		return
	}
	releases, err := s.Store.Releases(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	latest := map[string]string{}
	for _, x := range releases {
		latest[x.Channel] = x.Version
	}
	for _, d := range out.Devices {
		if v, state := updates.DeviceState(d.RouterOS, d.Channel, latest); state == "behind" {
			d.Latest = v
		}
		d.Firmware = updates.FirmwareBehind(d.FirmwareCurrent, d.FirmwareUpgrade)
	}
	writeJSON(w, http.StatusOK, out)
}
