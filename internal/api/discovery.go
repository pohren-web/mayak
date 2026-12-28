package api

// Discovery (SPEC M12, M2.8): routers that are not devices here yet — the
// neighbours the polls stored, and a scan of addresses — and adding them.
// A scan only knocks at ports (internal/scan): no user name or password is
// sent anywhere. Adding them is the same as adding devices by hand, with
// the same checks; they are added disabled unless asked, so a password
// reaches a router only when an admin switches it on.

import (
	"fmt"
	"net/http"
	"net/netip"
	"strings"

	"mayak/internal/auth"
	"mayak/internal/fleet"
	"mayak/internal/routeros"
	"mayak/internal/scan"
)

func (s *Server) listCandidates(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if _, ok := query(w, r); !ok || !s.devicesAllowed(w, u) {
		return
	}
	list, err := s.Store.Candidates(r.Context(), u)
	if err != nil {
		s.fail(w, err)
		return
	}
	// the CVEs the version a MikroTik neighbour reports has (SPEC M16.9)
	type withCVEs struct {
		fleet.Candidate
		CVEs   int    `json:"cves"`
		CVEMax string `json:"cveMax,omitempty"`
	}
	out := make([]withCVEs, len(list))
	cache := cveCounts{}
	for i, c := range list {
		out[i].Candidate = c
		if v, _ := routeros.SplitVersion(c.Version); c.MikroTik && v != "" {
			out[i].CVEs, out[i].CVEMax = s.cveCount(r.Context(), cache, &v)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"neighbours": out})
}

// scanAllowed: a scan reaches any address, so admins of every site only.
func (s *Server) scanAllowed(w http.ResponseWriter, u *auth.User) bool {
	switch {
	case !u.ManagesDevices():
		writeError(w, http.StatusForbidden, "only admins scan the network")
	case !u.Unrestricted():
		writeError(w, http.StatusForbidden, "a scan reaches any address: admins of every site only")
	case s.Scan == nil:
		writeError(w, http.StatusServiceUnavailable, "the scanner is not running")
	default:
		return true
	}
	return false
}

func (s *Server) getScan(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if _, ok := query(w, r); !ok || !s.scanAllowed(w, u) {
		return
	}
	writeJSON(w, http.StatusOK, s.Scan.Status(r.Context()))
}

func (s *Server) startScan(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if _, ok := query(w, r); !ok || !s.scanAllowed(w, u) {
		return
	}
	var body scanInput
	if !readJSON(w, r, &body) {
		return
	}
	addrs, ranges, ports, ok := body.read(w)
	if !ok {
		return
	}
	st, err := s.Scan.Start(r.Context(), addrs, ranges, ports, u.Username)
	if scan.ErrBusy(err) {
		writeError(w, http.StatusConflict, "a scan is already running: wait for it or stop it")
		return
	} else if err != nil {
		s.fail(w, err)
		return
	}
	s.Store.LogAt(r.Context(), u, nil, "network-scan", shortRanges(ranges),
		fmt.Sprintf("%d address(es); ports ssh %d, https %d, http %d (0: skipped)", len(addrs), ports.SSH, ports.HTTPS, ports.HTTP))
	writeJSON(w, http.StatusAccepted, st)
}

func shortRanges(s string) string {
	if r := []rune(s); len(r) > 300 {
		return string(r[:300]) + "…"
	}
	return s
}

// scanInput: what to knock at, for a scan now or every day.
type scanInput struct {
	Ranges string      `json:"ranges"`
	Ports  *scan.Ports `json:"ports"`
}

func (body scanInput) read(w http.ResponseWriter) (addrs []netip.Addr, ranges string, ports scan.Ports, ok bool) {
	ports = scan.DefaultPorts
	if body.Ports != nil {
		ports = *body.Ports
	}
	for _, p := range []struct {
		f string
		v int
	}{{"ssh", ports.SSH}, {"https", ports.HTTPS}, {"http", ports.HTTP}} {
		if p.v < 0 || p.v > 65535 {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("ports.%s: 1..65535, or 0 to skip it", p.f))
			return
		}
	}
	if ports.SSH == 0 && ports.HTTPS == 0 && ports.HTTP == 0 {
		writeError(w, http.StatusBadRequest, "ports: at least one port to knock at")
		return
	}
	if len(body.Ranges) > 10000 {
		writeError(w, http.StatusBadRequest, "ranges: at most 10 000 characters")
		return
	}
	addrs, err := scan.Expand(body.Ranges)
	if err != nil {
		writeError(w, http.StatusBadRequest, "ranges: "+err.Error())
		return
	}
	return addrs, strings.Join(strings.Fields(strings.NewReplacer(",", " ", ";", " ").Replace(body.Ranges)), " "), ports, true
}

// ---- the scan once a day (queue 116)

func (s *Server) getScanPlan(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if _, ok := query(w, r); !ok || !s.scanAllowed(w, u) {
		return
	}
	p, err := s.Store.ScanPlan(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"plan": p})
}

func (s *Server) putScanPlan(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if _, ok := query(w, r); !ok || !s.scanAllowed(w, u) {
		return
	}
	var body struct {
		scanInput
		Hour *int `json:"hour"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	if body.Hour == nil || *body.Hour < 0 || *body.Hour > 23 {
		writeError(w, http.StatusBadRequest, "hour: 0 to 23")
		return
	}
	addrs, ranges, ports, ok := body.read(w)
	if !ok {
		return
	}
	if err := s.Store.SaveScanPlan(r.Context(), fleet.ScanPlan{Ranges: ranges, SSH: ports.SSH, HTTPS: ports.HTTPS, HTTP: ports.HTTP, Hour: *body.Hour, By: u.Username}); err != nil {
		s.fail(w, err)
		return
	}
	s.Store.LogAt(r.Context(), u, nil, "scan-schedule", shortRanges(ranges),
		fmt.Sprintf("every day at %02d:00; %d address(es); ports ssh %d, https %d, http %d (0: skipped)", *body.Hour, len(addrs), ports.SSH, ports.HTTPS, ports.HTTP))
	if s.ScanDaily != nil {
		s.ScanDaily.Changed()
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) deleteScanPlan(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if _, ok := query(w, r); !ok || !s.scanAllowed(w, u) {
		return
	}
	was, err := s.Store.DropScanPlan(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	if !was {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	s.Store.LogAt(r.Context(), u, nil, "scan-schedule-off", "", "")
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) stopScan(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if _, ok := query(w, r); !ok || !s.scanAllowed(w, u) {
		return
	}
	if !s.Scan.Cancel() {
		writeError(w, http.StatusConflict, "no scan is running")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// addDiscovered adds the routers found, all or none, with one account and
// one site for all of them.
func (s *Server) addDiscovered(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if _, ok := query(w, r); !ok || !s.devicesAllowed(w, u) {
		return
	}
	var body struct {
		Devices []struct {
			Host string `json:"host"`
			Name string `json:"name"`
		} `json:"devices"`
		SiteID   fleet.Opt[int64] `json:"siteId"`
		Method   string           `json:"method"`
		SSHPort  *int             `json:"sshPort"`
		APIPort  *int             `json:"apiPort"`
		Username string           `json:"username"`
		Password string           `json:"password"`
		Tags     *[]string        `json:"tags"`
		Enabled  bool             `json:"enabled"` // poll at once; false: added disabled
	}
	if !readJSON(w, r, &body) {
		return
	}
	if len(body.Devices) == 0 || len(body.Devices) > maxBulk {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("devices: 1 to %d", maxBulk))
		return
	}
	if body.Method != "ssh" && body.Method != "rest" {
		writeError(w, http.StatusBadRequest, "method must be ssh or rest")
		return
	}
	if strings.TrimSpace(body.Username) == "" {
		writeError(w, http.StatusBadRequest, "username required: the account Mayak polls with")
		return
	}
	var ins []fleet.DeviceInput
	var names []string
	skipped := []importSkip{}
	sites := []*int64{}
	inRequest := map[string]string{}
	for _, d := range body.Devices {
		host, name := strings.TrimSpace(d.Host), strings.TrimSpace(d.Name)
		if name == "" {
			name = host
		}
		port := s.Store.DefaultSSHPort
		if body.SSHPort != nil {
			port = *body.SSHPort
		}
		if body.Method == "rest" {
			port = s.Store.DefaultAPIPort
			if body.APIPort != nil {
				port = *body.APIPort
			}
		}
		key := strings.ToLower(host)
		if first, dup := inRequest[key]; dup {
			skipped = append(skipped, importSkip{name, "the same address as " + first})
			continue
		}
		inRequest[key] = name
		if here, err := s.Store.SameDevice(r.Context(), u, host, body.Method, port); err != nil {
			s.internal(w, err)
			return
		} else if here != "" {
			skipped = append(skipped, importSkip{name, here})
			continue
		}
		in := fleet.DeviceInput{Name: ptr(name), Host: ptr(host), Method: ptr(body.Method), SSHPort: body.SSHPort, APIPort: body.APIPort,
			Username: ptr(body.Username), Password: ptr(body.Password), Enabled: ptr(body.Enabled), SiteID: body.SiteID}
		if !in.SiteID.Set {
			in.SiteID = fleet.Opt[int64]{Set: true, Null: true}
		}
		if body.Tags != nil {
			tags := append([]string(nil), *body.Tags...)
			in.Tags = &tags
		}
		if err := s.validateDevice(r.Context(), u, &in); err != nil {
			s.fail(w, prefixed(name, err))
			return
		}
		ins = append(ins, in)
		names = append(names, name)
		sites = append(sites, in.SiteRef())
	}
	added := []map[string]any{}
	if len(ins) > 0 {
		ids, err := s.Store.ImportDevices(r.Context(), ins, make([]fleet.Pins, len(ins)))
		if err != nil {
			s.fail(w, err)
			return
		}
		for i, id := range ids {
			s.pauseWithSite(r, id)
			added = append(added, map[string]any{"id": id, "name": names[i]})
		}
		s.devicesChanged()
	}
	detail := strings.Join(names, ", ")
	if len(skipped) > 0 {
		var left []string
		for _, k := range skipped {
			left = append(left, k.Name)
		}
		detail += fmt.Sprintf("; %d left out: %s", len(skipped), strings.Join(left, ", "))
	}
	if !body.Enabled {
		detail += "; added disabled"
	}
	s.Store.LogAt(r.Context(), u, fleet.At(sites...), "devices-discovered", fmt.Sprintf("%d device(s)", len(added)), detail)
	writeJSON(w, http.StatusOK, map[string]any{"added": added, "skipped": skipped})
}
