// Package mapread reads the tables the network map is made of (SPEC M12):
// every few minutes the bridge hosts and ports, the DHCP leases, the ARP
// table and the error counters of every device that is online, with the fixed
// prints of the area "map". Only reads, over the session of the polls but not
// in their turn: a command that hangs is given up (poller.mapCommand) before
// the poll that waits for the session would give up. What the tables
// say is worked out by internal/netmap and kept by internal/fleet; the
// tables themselves stay in memory.
package mapread

import (
	"context"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	"mayak/internal/fleet"
	"mayak/internal/guard"
	"mayak/internal/netmap"
	"mayak/internal/poller"
)

const (
	atOnce = 4                // devices read at the same time
	each   = 45 * time.Second // one device

	pruneEvery = time.Hour
)

type Service struct {
	Store  *fleet.Store
	Reader poller.ConfigReader
	Live   bool
	// Every: the time between two rounds, 0 = off; Keep: how long a thing is
	// remembered after it was last seen
	Every, Keep func() time.Duration
	First       time.Duration // before the first round: the polls go first
	Tick        time.Duration // how often it looks whether a round is due

	mu    sync.Mutex
	last  map[int64]*netmap.Read
	asked map[int64]bool // sites to read now (0: the devices without one)
	busy  bool
}

// Skipped: why the tables of a device are not read; "" when they are.
func Skipped(t fleet.Target, live bool) string {
	switch {
	case live && poller.IsDemo(t):
		return "demo"
	case t.Method == "snmp":
		return "snmp"
	case slices.Contains(t.Tags, fleet.NoMapTag):
		return "tag"
	case t.Status != "online":
		return "offline"
	}
	return ""
}

// Ask for a site to be read now rather than when it is due. False: a round
// is going on.
func (s *Service) Ask(site int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.busy {
		return false
	}
	if s.asked == nil {
		s.asked = map[int64]bool{}
	}
	s.asked[site] = true
	return true
}

func (s *Service) Run(ctx context.Context) {
	due := time.Now().Add(s.First)
	prune := time.Time{}
	off := false
	t := time.NewTicker(s.Tick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		// also with reading off: what is known of people's devices goes in time
		if now := time.Now(); !now.Before(prune) {
			if err := s.Store.PruneMap(ctx, now.Add(-s.Keep()).UnixMilli()); err != nil {
				slog.Error("network map: not pruned", "err", err)
			}
			prune = now.Add(min(pruneEvery, 60*s.Tick))
		}
		every := s.Every()
		if every <= 0 {
			if !off { // once: what was read before is of the past
				if err := s.Store.MapOff(ctx); err != nil {
					slog.Error("network map: switching off", "err", err)
					continue
				}
				s.forget()
				off = true
			}
			continue
		}
		off = false
		s.mu.Lock()
		asked := s.asked
		s.asked = nil
		s.mu.Unlock()
		switch now := time.Now(); {
		case !now.Before(due):
			due = now.Add(every)
			s.Round(ctx, every, nil)
		case len(asked) > 0:
			s.Round(ctx, every, asked)
		}
	}
}

func (s *Service) forget() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.last = nil
}

// Round reads the devices of the sites (nil: of all) once and stores what
// their tables say.
func (s *Service) Round(ctx context.Context, every time.Duration, sites map[int64]bool) {
	s.mu.Lock()
	s.busy = true
	if s.last == nil {
		s.last = map[int64]*netmap.Read{}
	}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.busy = false
		s.mu.Unlock()
	}()
	targets, err := s.Store.PollTargets(ctx)
	if err != nil {
		slog.Error("network map: devices", "err", err)
		return
	}
	start := time.Now()
	slots := make(chan struct{}, atOnce)
	var wg sync.WaitGroup
	known := map[int64]bool{}
	var done []fleet.MapRead
	var dmu sync.Mutex
	for _, t := range targets {
		site := int64(0)
		if t.SiteID != nil {
			site = *t.SiteID
		}
		known[t.ID] = !slices.Contains(t.Tags, fleet.NoMapTag)
		if sites != nil && !sites[site] || Skipped(t, s.Live) != "" {
			continue
		}
		wg.Add(1)
		guard.Go("network map", func() {
			defer wg.Done()
			select {
			case slots <- struct{}{}:
				defer func() { <-slots }()
			case <-ctx.Done():
				return
			}
			rctx, cancel := context.WithTimeout(ctx, each)
			defer cancel()
			r := s.read(rctx, t)
			dmu.Lock()
			done = append(done, r)
			dmu.Unlock()
		})
	}
	wg.Wait()
	if err := s.Store.MapReads(context.WithoutCancel(ctx), done); err != nil {
		slog.Error("network map: reads not stored", "err", err)
	}
	if ctx.Err() != nil {
		return
	}
	bySite, owner, err := s.Store.MapDevices(ctx)
	if err != nil {
		slog.Error("network map: what the polls know", "err", err)
		return
	}
	// a thing is connected when one of the last two rounds saw it; the tables
	// of a device that did not answer count for as long
	since := start.Add(-every - every/2).UnixMilli()
	s.mu.Lock()
	for id, r := range s.last {
		if r.At < since || !known[id] {
			delete(s.last, id)
		} else if r.At < start.UnixMilli() && !r.Old {
			old := *r
			old.Old = true
			s.last[id] = &old
		}
	}
	for _, devs := range bySite {
		for i := range devs {
			devs[i].Read = s.last[devs[i].ID]
		}
	}
	s.mu.Unlock()
	for site, devs := range bySite {
		if sites != nil && !sites[site] {
			continue
		}
		hosts, sees := netmap.Place(devs, owner)
		if err := s.Store.SaveMap(ctx, devs, hosts, sees, since); err != nil {
			slog.Error("network map: not stored", "site", site, "err", err)
		}
	}
}

func (s *Service) read(ctx context.Context, t fleet.Target) fleet.MapRead {
	at := time.Now().UnixMilli()
	tables, err := s.Reader.ReadConfig(ctx, t, "map")
	r := &netmap.Read{At: at}
	var bad []string
	ok, hosts := err == nil, false
	if err != nil {
		bad = []string{err.Error()}
	}
	for _, tb := range tables {
		switch tb.Name {
		case "Hosts":
			r.Hosts = tb.Rows
			ok = ok && tb.Error == "" && !tb.Truncated // cut off is not empty
			hosts = true
		case "Ports":
			r.Ports, r.NoRoles = tb.Rows, tb.Error != "" || tb.Note != ""
		case "Leases":
			r.Leases = tb.Rows
		case "ARP":
			r.ARP = tb.Rows
		case "Ethernet":
			r.Ethernet = tb.Rows
		}
		if tb.Error != "" {
			bad = append(bad, tb.Name+": "+tb.Error)
		} else if tb.Note != "" {
			bad = append(bad, tb.Name+": "+tb.Note)
		}
	}
	if ok = ok && hosts; ok {
		s.mu.Lock()
		if s.last != nil {
			s.last[t.ID] = r
		}
		s.mu.Unlock()
	}
	return fleet.MapRead{Device: t.ID, At: at, OK: ok, Problem: strings.Join(bad, "; ")}
}
