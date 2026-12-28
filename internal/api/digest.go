package api

// The log digest (SPEC M17.5): per device, what its stored syslog of the
// last 24 hours says, for the devices the user sees - one device
// (?device=), one site (?site=) or all - and, from the same items, one
// block per site (logrules.SiteDigest). Read from the stored logs, and the
// uplinks below their usual speed now from the last polls (queue 45).

import (
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"time"

	"mayak/internal/auth"
	"mayak/internal/fleet"
	"mayak/internal/logrules"
)

type digestDevice struct {
	DeviceID   int64                 `json:"deviceId"`
	DeviceName string                `json:"deviceName"`
	Site       string                `json:"site"`
	SiteID     int64                 `json:"siteId"` // 0: no site
	Problems   []logrules.DigestItem `json:"problems"`
	Changes    []logrules.DigestItem `json:"changes"`
}

// digestMaxLines: the most stored lines the digest reads of one device (the
// newest). One device at a time is in memory.
var digestMaxLines = 50000

// sourceMemory: an address not logged in from for so long is new again.
const sourceMemory = 90 * 24 * time.Hour

func (s *Server) logDigest(w http.ResponseWriter, r *http.Request, u *auth.User) {
	q, ok := query(w, r, "device", "site")
	if !ok {
		return
	}
	var device, site int64
	for k, dst := range map[string]*int64{"device": &device, "site": &site} {
		if v := q[k]; v != "" {
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil || n < 1 {
				writeError(w, http.StatusBadRequest, k+": an id")
				return
			}
			*dst = n
		}
	}
	devices, err := s.Store.ListDevices(r.Context(), u, fleet.DeviceQuery{})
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
	now := time.Now()
	since := now.Add(-24 * time.Hour)
	expected := []string{} // a list in the JSON even when none is set (the page reads its length)
	if s.Settings != nil {
		expected = append(expected, s.Settings.ExpectedAccounts()...)
	}
	acks, err := s.Store.AckSetOf(r.Context(), u) // acknowledged items leave the digest (SPEC M17.3)
	if err != nil {
		s.internal(w, err)
		return
	}
	unacked := func(id int64, items []logrules.DigestItem) []logrules.DigestItem {
		out := []logrules.DigestItem{}
		for _, it := range items {
			if !acks.Has("digest", id, it.Kind+":"+it.Key) {
				out = append(out, it)
			}
		}
		return out
	}
	slow, err := s.slowUplinkItems(r, u, acks)
	if err != nil {
		s.internal(w, err)
		return
	}
	out, truncated := []digestDevice{}, []string{}
	doubtful := map[int64][]string{} // new addresses, as far as the newest lines tell
	for _, d := range devices {
		if device != 0 && d.ID != device || site != 0 && (d.SiteID == nil || *d.SiteID != site) {
			continue
		}
		lines, more, err := s.Store.DeviceLines(r.Context(), d.ID, since, digestMaxLines)
		if err != nil {
			s.internal(w, err)
			return
		}
		if len(lines) == 0 && len(slow[d.ID]) == 0 {
			continue
		}
		if more {
			truncated = append(truncated, d.Name)
		}
		today := map[string]bool{}
		for _, l := range lines {
			if a := logrules.LoginSource(l.Message); a != "" {
				today[a] = true
			}
		}
		known, err := s.Store.RecentSources(r.Context(), d.ID, since.Add(-sourceMemory), since, today)
		if err != nil {
			s.internal(w, err)
			return
		}
		comments, tunnels, err := s.Store.InterfaceNotes(r.Context(), d.ID)
		if err != nil {
			s.internal(w, err)
			return
		}
		problems, changes := logrules.Digest(logrules.DigestInput{Lines: lines, Known: known, Expected: expected, Comments: comments, Tunnels: tunnels})
		problems, changes = append(unacked(d.ID, problems), slow[d.ID]...), unacked(d.ID, changes)
		if len(problems)+len(changes) == 0 {
			continue
		}
		for _, c := range changes {
			if c.Kind == "new-source" {
				doubtful[d.ID] = append(doubtful[d.ID], c.Key)
			}
		}
		dd := digestDevice{DeviceID: d.ID, DeviceName: d.Name, Problems: nonNilItems(problems), Changes: nonNilItems(changes)}
		if d.SiteID != nil {
			dd.Site, dd.SiteID = siteName[*d.SiteID], *d.SiteID
		}
		out = append(out, dd)
	}
	seen, err := s.Store.OlderSources(r.Context(), since.Add(-sourceMemory), since, doubtful)
	if err != nil {
		s.internal(w, err)
		return
	}
	for i, d := range out {
		out[i].Changes = slices.DeleteFunc(d.Changes, func(c logrules.DigestItem) bool { return c.Kind == "new-source" && seen[d.DeviceID][c.Key] })
	}
	out = slices.DeleteFunc(out, func(d digestDevice) bool { return len(d.Problems)+len(d.Changes) == 0 })
	slices.SortStableFunc(out, func(a, b digestDevice) int {
		return len(b.Problems) + len(b.Changes) - len(a.Problems) - len(a.Changes)
	})
	writeJSON(w, http.StatusOK, map[string]any{"since": since.UTC().Format(time.DateTime), "devices": out, "sites": siteBlocks(out),
		"truncated": len(truncated) > 0, "truncatedDevices": truncated, "expected": expected})
}

// slowUplinkItems: per device, its uplinks below their usual speed that are
// not acknowledged - the same acknowledgement as on the dashboard; the key of
// an item is its ref.
func (s *Server) slowUplinkItems(r *http.Request, u *auth.User, acks fleet.AckSet) (map[int64][]logrules.DigestItem, error) {
	list, err := s.Store.SlowUplinks(r.Context(), u)
	if err != nil {
		return nil, err
	}
	out := map[int64][]logrules.DigestItem{}
	for _, p := range list {
		if acks.Has("uplink-speed", p.DeviceID, p.AckRef) {
			continue
		}
		label := p.Port
		if p.Comment != nil && *p.Comment != "" {
			label = fmt.Sprintf("%s (%s)", p.Port, *p.Comment)
		}
		out[p.DeviceID] = append(out[p.DeviceID], logrules.DigestItem{Kind: "slow-uplink", Key: p.AckRef, Count: 1, Lines: []logrules.ShownLine{},
			Title: fmt.Sprintf("uplink %s runs at %s now, below its usual %s", label, p.Speed, *p.Usual),
			Args:  map[string]string{"port": label, "speed": p.Speed, "usual": *p.Usual}})
	}
	return out, nil
}

func nonNilItems(v []logrules.DigestItem) []logrules.DigestItem {
	if v == nil {
		return []logrules.DigestItem{}
	}
	return v
}

// digestSite: the block of one site (SPEC M17.5).
type digestSite struct {
	SiteID  int64               `json:"siteId"` // 0: devices without a site
	Site    string              `json:"site"`
	Routers int                 `json:"routers"` // devices with something in their digest
	Items   []logrules.SiteItem `json:"items"`
}

// siteBlocks: the devices' digests summed up per site, the site with the
// most routers in it first.
func siteBlocks(devices []digestDevice) []digestSite {
	bySite := map[int64][]logrules.SiteDevice{}
	names := map[int64]string{}
	var order []int64
	for _, d := range devices {
		if _, ok := bySite[d.SiteID]; !ok {
			order = append(order, d.SiteID)
			names[d.SiteID] = d.Site
		}
		bySite[d.SiteID] = append(bySite[d.SiteID], logrules.SiteDevice{ID: d.DeviceID, Name: d.DeviceName, Problems: d.Problems, Changes: d.Changes})
	}
	out := []digestSite{}
	for _, id := range order {
		out = append(out, digestSite{SiteID: id, Site: names[id], Routers: len(bySite[id]), Items: logrules.SiteDigest(bySite[id])})
	}
	slices.SortStableFunc(out, func(a, b digestSite) int { return b.Routers - a.Routers })
	return out
}
