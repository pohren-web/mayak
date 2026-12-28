package api

// Fleet register (SPEC M16.13): one CSV line per device the user sees — what
// an owner keeps by hand otherwise: serial, software-id, model, RouterOS and
// channel, firmware, the open CVEs by id, last seen. No addresses of the
// management plane beyond the host the device is reached at, no credentials.

import (
	"encoding/csv"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"mayak/internal/auth"
	"mayak/internal/fleet"
)

func (s *Server) deviceRegister(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if _, ok := query(w, r); !ok {
		return
	}
	list, err := s.Store.ListDevices(r.Context(), u, fleet.DeviceQuery{})
	if err != nil {
		s.fail(w, err)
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
	// the CVE column says what it is worth: nothing is claimed without a feed
	cveKnown := s.CVEs != nil && s.CVEs.Status(r.Context()).LastSync != nil
	open := map[string]string{} // RouterOS version -> its CVE column
	cves := func(version *string) string {
		switch {
		case version == nil:
			return "unknown (version not read)"
		case !cveKnown:
			return "unknown (no CVE feed yet)"
		}
		v, ok := open[*version]
		if !ok {
			list, err := s.CVEs.Matching(r.Context(), *version)
			switch {
			case err != nil:
				v = "unknown"
			case len(list) == 0:
				v = "none open (" + *version + ")"
			default:
				ids := make([]string, 0, len(list))
				for _, c := range list {
					ids = append(ids, c.ID)
				}
				sort.Strings(ids)
				v = "open: " + strings.Join(ids, " ")
			}
			open[*version] = v
		}
		return v
	}
	if err := s.earliestCerts(r.Context(), list); err != nil {
		s.internal(w, err)
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="mayak-fleet-`+time.Now().UTC().Format("2006-01-02")+`.csv"`)
	cw := csv.NewWriter(w)
	cw.Write([]string{"serial", "software_id", "name", "site", "host", "method", "role", "model", "architecture", "routeros", "channel",
		"update_channel", "firmware", "firmware_upgrade", "status", "read_only", "device_mode", "flagged", "cve_status", "cert_earliest_expiry_utc", "last_seen_utc", "tags"})
	for i := range list {
		d := &list[i]
		site := ""
		if d.SiteID != nil {
			site = siteName[*d.SiteID]
		}
		flagged := ""
		if d.DeviceFlagged != nil {
			flagged = map[bool]string{true: "yes", false: "no"}[*d.DeviceFlagged]
		}
		status := d.Status
		if d.Paused {
			status = "paused"
		}
		cw.Write([]string{csvCell(str(d.Serial)), csvCell(str(d.SoftwareID)), csvCell(d.Name), csvCell(site), csvCell(d.Host), d.Method, d.Role,
			csvCell(str(d.Board)), csvCell(str(d.Architecture)), csvCell(str(d.RouterOS)), csvCell(str(d.Channel)), csvCell(str(d.UpdateChannel)),
			csvCell(str(d.FirmwareCurrent)), csvCell(str(d.FirmwareUpgrade)), status, map[bool]string{true: "yes", false: "no"}[d.ReadOnly],
			csvCell(str(d.DeviceMode)), flagged, cves(d.RouterOS), str(d.CertExpires), str(d.LastSeen), csvCell(strings.Join(d.Tags, " "))})
	}
	cw.Flush()
	// the whole fleet in one file: who took it is worth a line (audit D38)
	s.Store.Log(r.Context(), u, "register-export", "", strconv.Itoa(len(list))+" device(s)")
}
