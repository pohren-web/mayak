package api

// Configuration of a device, read on demand (SPEC M17.1, M17.7): a tab of
// the device page asks for one area and gets the router's tables as it
// answers now, over the device's polling session. Reads only - fixed print
// commands or GETs, secrets dropped - so no router-safety list; operators
// and up (a read is load on the router). An area read is answered again from
// memory for 30 s.

import (
	"context"
	"net/http"
	"slices"
	"strconv"
	"time"

	"mayak/internal/auth"
	"mayak/internal/fleet"
	"mayak/internal/poller"
)

type configAnswer struct {
	Area   string               `json:"area"`
	ReadAt string               `json:"readAt"` // UTC
	Tables []poller.ConfigTable `json:"tables"`
	at     time.Time
}

func (s *Server) configAreas(w http.ResponseWriter, r *http.Request, u *auth.User) {
	writeJSON(w, http.StatusOK, poller.ConfigAreaNames)
}

func (s *Server) readConfig(w http.ResponseWriter, r *http.Request, u *auth.User) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	area := r.PathValue("area")
	if !slices.Contains(poller.ConfigAreaNames, area) {
		writeError(w, http.StatusNotFound, "unknown area; one of the names GET /api/config-areas lists")
		return
	}
	q, ok := query(w, r, "fresh")
	if !ok {
		return
	}
	d, err := s.Store.GetDevice(r.Context(), u, id)
	if err != nil {
		s.fail(w, err)
		return
	}
	if a, ok := s.loadConfig(w, r, u, d, area, q["fresh"] != ""); ok {
		writeJSON(w, http.StatusOK, a)
	}
}

// loadConfig reads an area of a device the user sees, from memory if read
// within 30 s; false: an error was written.
func (s *Server) loadConfig(w http.ResponseWriter, r *http.Request, u *auth.User, d *fleet.Device, area string, fresh bool) (configAnswer, bool) {
	if !u.AtLeast("operator") {
		writeError(w, http.StatusForbidden, "operators and up read a router's configuration (each read is a request to the router)")
		return configAnswer{}, false
	}
	reader, ok := s.Prober.(poller.ConfigReader)
	if !ok {
		writeError(w, http.StatusNotImplemented, "this provider reads no configuration")
		return configAnswer{}, false
	}
	t := fleet.TargetOf(d)
	if d.RouterOS != nil {
		t.RouterOS = *d.RouterOS
	}
	switch {
	case s.Live && poller.IsDemo(t):
		writeError(w, http.StatusConflict, "demo device: never contacted in live mode")
		return configAnswer{}, false
	case !d.Enabled:
		writeError(w, http.StatusConflict, "the device is disabled or paused: it is not contacted")
		return configAnswer{}, false
	case d.Method == "snmp":
		writeError(w, http.StatusConflict, "an SNMP device has no configuration to read")
		return configAnswer{}, false
	}
	key := strconv.FormatInt(d.ID, 10) + "/" + area
	if v, ok := s.configCache.Load(key); ok && !fresh {
		if a := v.(configAnswer); time.Since(a.at) < 30*time.Second {
			return a, true
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	tables, err := reader.ReadConfig(ctx, t, area)
	if err != nil {
		writeError(w, http.StatusBadGateway, "the router did not answer: "+err.Error())
		return configAnswer{}, false
	}
	now := time.Now()
	a := configAnswer{Area: area, ReadAt: now.UTC().Format(time.DateTime), Tables: tables, at: now}
	s.configCache.Store(key, a)
	return a, true
}

// exposure (SPEC M16.8): whether the IPv4 firewall closes each IP service
// that is enabled with no "available from", and the router's own DNS if it
// answers others (queue 91), judged from the uplinks. Reads the firewall, the
// interface lists and /ip dns (the area "input": fixed prints, kept 30 s).
func (s *Server) exposure(w http.ResponseWriter, r *http.Request, u *auth.User) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	q, ok := query(w, r, "fresh")
	if !ok {
		return
	}
	d, err := s.Store.DeviceDetail(r.Context(), u, id)
	if err != nil {
		s.fail(w, err)
		return
	}
	var open []poller.OpenPort
	for _, sv := range d.Services {
		if !sv.Disabled && fleet.AnyAddress(sv.Allowed) {
			open = append(open, poller.OpenPort{Name: sv.Name, Port: sv.Port})
		}
	}
	all, kinds := []fleet.IfaceSnap{}, []fleet.IfaceSnap{}
	for _, i := range d.Interfaces {
		if i.Uplink {
			all = append(all, fleet.IfaceSnap{Name: i.Name, Running: i.Running})
			if i.Type != nil {
				kinds = append(kinds, fleet.IfaceSnap{Name: i.Name, Type: *i.Type, Addresses: i.Addresses})
			}
		}
	}
	uplinks, idle := poller.UplinkNames(all)
	picked, err := s.Store.UplinksOf(r.Context(), []int64{id})
	if err != nil {
		s.internal(w, err)
		return
	}
	if found, known := picked[id]; known && len(found) == 0 && u.AtLeast("operator") { // the router need not be asked
		services := []poller.Exposure{}
		for _, o := range open {
			services = append(services, poller.Inside(o.Name, o.Port))
		}
		writeJSON(w, http.StatusOK, map[string]any{"uplinks": []string{}, "services": services, "readAt": time.Now().UTC().Format(time.DateTime)})
		return
	}
	// the rules with their matchers and the interface lists: the area
	// "input", not a tab (the Firewall tab's print has counters, no matchers)
	in, ok := s.loadConfig(w, r, u, &d.Device, "input", q["fresh"] != "")
	if !ok {
		return
	}
	tables := slices.Concat(in.Tables, []poller.ConfigTable{poller.KindsTable(kinds)}) // a new slice: in is kept in memory
	services := poller.ExposureOf(open, uplinks, tables)
	if dns, answers := poller.DNSExposure(uplinks, tables); answers {
		services = append(services, dns)
	}
	for i := range services {
		services[i] = services[i].WithLinks(idle)
	}
	writeJSON(w, http.StatusOK, map[string]any{"uplinks": uplinks, "services": services, "readAt": in.ReadAt})
}
