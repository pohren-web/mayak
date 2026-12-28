package api

// VLANs of a bridge, to look at only (SPEC M5, queue 140, ADR-0014): what is
// set, what a change would come to, the commands it needs, and why a plan is
// refused. Nothing here goes to a router but the one script that reads
// (poller.VLANReader); there is no way from here to run a plan.

import (
	"context"
	"net/http"
	"strconv"
	"time"

	"mayak/internal/auth"
	"mayak/internal/fleet"
	"mayak/internal/poller"
	"mayak/internal/vlan"
)

// vlanKept: how long what was read serves for plans: somebody tries one change
// after the other, and the page says when it was read.
const vlanKept = 10 * time.Minute

type vlanRead struct {
	state *vlan.State
	at    time.Time
}

// vlanState is what the router has: from memory, or read now.
func (s *Server) vlanState(w http.ResponseWriter, r *http.Request, u *auth.User, d *fleet.Device, fresh bool) (vlanRead, bool) {
	if !u.AtLeast("operator") {
		writeError(w, http.StatusForbidden, "operators and up read a router's configuration (each read is a request to the router)")
		return vlanRead{}, false
	}
	reader, ok := s.Prober.(poller.VLANReader)
	if !ok {
		writeError(w, http.StatusNotImplemented, "this provider reads no configuration")
		return vlanRead{}, false
	}
	t := fleet.TargetOf(d)
	switch {
	case s.Live && poller.IsDemo(t):
		writeError(w, http.StatusConflict, "demo device: never contacted in live mode")
		return vlanRead{}, false
	case !d.Enabled:
		writeError(w, http.StatusConflict, "the device is disabled or paused: it is not contacted")
		return vlanRead{}, false
	case d.Method == "snmp":
		writeError(w, http.StatusConflict, "an SNMP device has no configuration to read")
		return vlanRead{}, false
	}
	key := strconv.FormatInt(d.ID, 10) + "/vlans"
	if v, ok := s.configCache.Load(key); ok && !fresh {
		if a := v.(vlanRead); time.Since(a.at) < vlanKept {
			return a, true
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	out, err := reader.ReadVLANs(ctx, t)
	var state *vlan.State
	if err == nil {
		state, err = vlan.Parse(out)
	}
	if err != nil {
		writeError(w, http.StatusBadGateway, "the router did not answer: "+err.Error())
		return vlanRead{}, false
	}
	a := vlanRead{state: state, at: time.Now()}
	s.configCache.Store(key, a)
	return a, true
}

type vlanPort struct {
	Name     string   `json:"name"`
	PVID     int      `json:"pvid"`   // the VLAN of its frames without a tag; 0 = takes none
	Tagged   []string `json:"tagged"` // "10", "20-22"
	Dynamic  bool     `json:"dynamic,omitempty"`
	Disabled bool     `json:"disabled,omitempty"`
}

type vlanBridge struct {
	Name      string        `json:"name"`
	Filtering bool          `json:"filtering"`
	PVID      int           `json:"pvid"`   // of the router itself
	Tagged    []string      `json:"tagged"` // the VLANs the router itself is in
	Ports     []vlanPort    `json:"ports"`
	Ifaces    []vlanIface   `json:"interfaces"` // the VLAN interfaces on it
	Members   []vlan.Member `json:"members"`
	Problem   string        `json:"problem"` // why no plan is made for it: a scheme that is not understood
	Ways      []vlan.Way    `json:"ways"`    // how Mayak passes it
}

type vlanIface struct {
	Name     string `json:"name"`
	VLAN     int    `json:"vlan"`
	Disabled bool   `json:"disabled,omitempty"`
}

func (s *Server) deviceVLANs(w http.ResponseWriter, r *http.Request, u *auth.User) {
	id, ok := pathID(w, r, "id")
	if !ok {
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
	in, ok := s.vlanState(w, r, u, d, q["fresh"] == "1")
	if !ok {
		return
	}
	ways, unsure := in.state.Ways()
	list := []vlanBridge{}
	for _, b := range in.state.Bridges {
		cur, err := in.state.Current(b.Name)
		if err != nil {
			s.internal(w, err)
			return
		}
		x := vlanBridge{Name: b.Name, Filtering: b.Filtering, PVID: cur.PVID, Tagged: vlan.Ranges(cur.Tagged), Ports: []vlanPort{}, Ifaces: []vlanIface{}, Members: cur.Members(), Ways: []vlan.Way{}}
		if _, err := in.state.PlanFor(cur); err != nil { // a plan of no change: does it understand what is there?
			x.Problem = err.Error()
		}
		for _, p := range in.state.Ports {
			if p.Bridge == b.Name {
				x.Ports = append(x.Ports, vlanPort{Name: p.Interface, PVID: cur.Ports[p.Interface].PVID, Tagged: vlan.Ranges(cur.Ports[p.Interface].Tagged), Dynamic: p.Dynamic, Disabled: p.Disabled})
			}
		}
		for _, i := range in.state.Ifaces {
			if i.On == b.Name {
				x.Ifaces = append(x.Ifaces, vlanIface{Name: i.Name, VLAN: i.VLAN, Disabled: i.Disabled})
			}
		}
		for _, way := range ways {
			if way.Bridge == b.Name {
				x.Ways = append(x.Ways, way)
			}
		}
		list = append(list, x)
	}
	if unsure == nil {
		unsure = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"readAt": in.at.UTC().Format(time.DateTime), "bridges": list, "unsure": unsure,
		"chipVLANs": in.state.ChipVLANs, "chips": append([]string{}, in.state.Chips...)})
}

// planVLANs works out a change and answers with it. It sends nothing: not a
// write in the sense of ADR-0005, so neither the mark for writing nor a
// confirmation is asked, and a read-only installation answers, too.
func (s *Server) planVLANs(w http.ResponseWriter, r *http.Request, u *auth.User) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	type port struct {
		PVID   int      `json:"pvid"`
		Tagged []string `json:"tagged"`
	}
	var in struct {
		Bridge    string          `json:"bridge"`
		Filtering bool            `json:"filtering"`
		PVID      int             `json:"pvid"`
		Tagged    []string        `json:"tagged"`
		Ports     map[string]port `json:"ports"` // every port of the bridge
	}
	if !readJSON(w, r, &in) {
		return
	}
	if in.Bridge == "" || len(in.Ports) > 1000 {
		writeError(w, http.StatusBadRequest, "bridge: which one, and ports: each port of it with pvid and tagged")
		return
	}
	d, err := s.Store.GetDevice(r.Context(), u, id)
	if err != nil {
		s.fail(w, err)
		return
	}
	now, ok := s.vlanState(w, r, u, d, false)
	if !ok {
		return
	}
	out := struct {
		ReadAt   string        `json:"readAt"`
		Do       []string      `json:"do"`       // the commands; none = nothing to change, or no plan
		Undo     []string      `json:"undo"`     // what would take them back
		Refused  []string      `json:"refused"`  // why it must not be run
		Warnings []string      `json:"warnings"` // what is not known or worth a look
		Members  []vlan.Member `json:"members"`  // the VLANs afterwards
	}{ReadAt: now.at.UTC().Format(time.DateTime), Do: []string{}, Undo: []string{}, Refused: []string{}, Warnings: []string{}, Members: []vlan.Member{}}
	want := vlan.Want{Bridge: in.Bridge, Filtering: in.Filtering, PVID: in.PVID, Ports: map[string]vlan.PortWant{}}
	want.Tagged, err = vlan.ParseIDs(in.Tagged)
	for name, p := range in.Ports {
		tagged, bad := vlan.ParseIDs(p.Tagged)
		if bad != nil && err == nil {
			err = bad
		}
		want.Ports[name] = vlan.PortWant{PVID: p.PVID, Tagged: tagged}
	}
	if err == nil {
		var p *vlan.Plan
		if p, err = now.state.PlanFor(want); err == nil {
			out.Members = want.Members()
			out.Do, out.Undo = append(out.Do, p.Do...), append(out.Undo, p.Undo...)
			out.Refused, out.Warnings = append(out.Refused, p.Refused...), append(out.Warnings, p.Warnings...)
		}
	}
	if err != nil {
		out.Refused = append(out.Refused, err.Error())
	}
	writeJSON(w, http.StatusOK, out)
}
