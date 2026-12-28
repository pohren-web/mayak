package api

// Where is it (queue 74, SPEC M4.4, M4.5): GET /api/find?q=&site= looks for a
// MAC address, an address or a name over the routers the user sees. Each
// router is read once with the fixed prints of the area "find" (DHCP leases,
// ARP, bridge hosts), several at a time; the text itself is compared here and
// never goes to a router. The Wi-Fi clients and the neighbours are those of
// the last polls. Nothing is kept. Operators and up, like every read of a
// configuration.

import (
	"context"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"mayak/internal/auth"
	"mayak/internal/fleet"
	"mayak/internal/guard"
	"mayak/internal/locate"
	"mayak/internal/poller"
)

const (
	findAtOnce = 8                // routers read at the same time
	findEach   = 20 * time.Second // one router
	findAll    = 75 * time.Second // the whole search
	findQuery  = 64               // characters
)

type findSkipped struct {
	DeviceID int64  `json:"deviceId"`
	Device   string `json:"device"`
	Why      string `json:"why"`
}

type findAnswer struct {
	Results []locate.Result `json:"results"`
	More    bool            `json:"more"`
	Asked   int             `json:"asked"`   // routers read
	Partly  []findSkipped   `json:"partly"`  // read, but not every table
	Skipped []findSkipped   `json:"skipped"` // not read at all
}

func (s *Server) find(w http.ResponseWriter, r *http.Request, u *auth.User) {
	q, ok := query(w, r, "q", "site")
	if !ok {
		return
	}
	if !u.AtLeast("operator") {
		writeError(w, http.StatusForbidden, "operators and up search the network (each search is a request to every router)")
		return
	}
	look, ok := locate.Parse(q["q"])
	if !ok || len([]rune(q["q"])) > findQuery {
		writeError(w, http.StatusBadRequest, "q: a MAC address, an address or a name, 3 to 64 characters")
		return
	}
	dq := fleet.DeviceQuery{}
	if v := q["site"]; v != "" {
		id, err := strconv.ParseInt(v, 10, 64)
		if err != nil || id < 1 {
			writeError(w, http.StatusBadRequest, "site: an id")
			return
		}
		dq.Site = &id
	}
	reader, ok := s.Prober.(poller.ConfigReader)
	if !ok {
		writeError(w, http.StatusNotImplemented, "this provider reads no configuration")
		return
	}
	if _, going := s.finding.LoadOrStore(u.ID, true); going { // a second one would only slow down the first
		writeError(w, http.StatusConflict, "a search of yours is still going: wait for it")
		return
	}
	defer s.finding.Delete(u.ID)
	devices, err := s.Store.ListDevices(r.Context(), u, dq)
	if err != nil {
		s.internal(w, err)
		return
	}
	seen, err := s.Store.SeenByPolls(r.Context(), u)
	if err != nil {
		s.internal(w, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), findAll)
	defer cancel()
	out := findAnswer{Partly: []findSkipped{}, Skipped: []findSkipped{}}
	var routers []*locate.Router
	var mu sync.Mutex
	var wg sync.WaitGroup
	slots := make(chan struct{}, findAtOnce)
	for i := range devices {
		d := &devices[i]
		x := seen[d.ID]
		if x == nil { // deleted meanwhile
			continue
		}
		routers = append(routers, x)
		skip := func(why string) {
			mu.Lock()
			defer mu.Unlock()
			out.Skipped = append(out.Skipped, findSkipped{d.ID, d.Name, why})
		}
		if why := s.notRead(d); why != "" {
			skip(why)
			continue
		}
		wg.Add(1)
		guard.Go("network search", func() {
			defer wg.Done()
			select {
			case slots <- struct{}{}:
				defer func() { <-slots }()
			case <-ctx.Done():
				skip("not reached in time")
				return
			}
			t := fleet.TargetOf(d)
			if d.RouterOS != nil {
				t.RouterOS = *d.RouterOS
			}
			rctx, cancel := context.WithTimeout(ctx, findEach)
			defer cancel()
			tables, err := reader.ReadConfig(rctx, t, "find")
			if err != nil {
				skip("the router did not answer: " + err.Error())
				return
			}
			mu.Lock()
			defer mu.Unlock()
			var bad []string
			for _, tb := range tables {
				switch tb.Name {
				case "Leases":
					x.Leases = tb.Rows
				case "ARP":
					x.ARP = tb.Rows
				case "Hosts":
					x.Hosts = tb.Rows
				}
				if tb.Error != "" {
					bad = append(bad, tb.Name+": "+tb.Error)
				} else if tb.Truncated {
					bad = append(bad, tb.Name+": "+tb.Note)
				}
			}
			out.Asked++
			if len(bad) > 0 {
				out.Partly = append(out.Partly, findSkipped{d.ID, d.Name, strings.Join(bad, "; ")})
			}
		})
	}
	wg.Wait()
	if r.Context().Err() != nil { // the page is gone: nobody to answer
		return
	}
	list := make([]locate.Router, len(routers))
	for i, x := range routers {
		list[i] = *x
	}
	out.Results, out.More = locate.Find(look, list)
	byName := func(a, b findSkipped) int { return strings.Compare(a.Device, b.Device) }
	slices.SortFunc(out.Partly, byName)
	slices.SortFunc(out.Skipped, byName)
	writeJSON(w, http.StatusOK, out)
}

// notRead: why a search does not ask this device, "" when it does.
func (s *Server) notRead(d *fleet.Device) string {
	switch {
	case s.Live && poller.IsDemo(fleet.TargetOf(d)):
		return "demo device: never contacted in live mode"
	case !d.Enabled:
		return "the device is disabled or paused: it is not contacted"
	case d.Method == "snmp":
		return "an SNMP device has no configuration to read"
	case d.Status != "online":
		return "not online at its last poll"
	}
	return ""
}
