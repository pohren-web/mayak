package api

// Active tasks (SPEC M6.10): what goes on now and what is due, for the tray
// every page shows. It is read again after each "tasks" nudge on the
// WebSocket, so it survives a reload: nothing lives in the browser.
//
// What a user sees:
//   - their own runs (commands and upgrades) with the device each is at;
//   - somebody else's upgrade run that touches a router they see: who, how
//     far, and the router it is at only when they see that one — never its
//     command or output (a command run of another person stays private);
//   - somebody else's run of any kind they may stop in an emergency (a
//     superadmin, an admin who sees every device of it — REVIEW R6): the
//     same, never its command or output;
//   - pending and running schedules whose every router they see, and
//     whether the schedules are paused.

import (
	"net/http"

	"mayak/internal/auth"
	"mayak/internal/fleet"
)

type taskRun struct {
	ID        int64   `json:"id"`
	Kind      string  `json:"kind"`
	Own       bool    `json:"own"`
	Username  string  `json:"username"`
	Command   string  `json:"command,omitempty"` // own runs only: its first line
	Total     int     `json:"total"`
	OK        int     `json:"ok"`
	Failed    int     `json:"failed"`
	StartedAt int64   `json:"startedAt"`
	Current   *string `json:"current"`      // the router it is at, if the user sees it
	Since     *int64  `json:"currentSince"` // epoch ms
	CanStop   bool    `json:"canStop"`      // own, or an emergency stop (REVIEW R6)
}

type taskSchedule struct {
	ID      int64  `json:"id"`
	RunAt   int64  `json:"runAt"`
	Status  string `json:"status"`
	Routers int    `json:"routers"`
	Note    string `json:"note"`
	RunID   *int64 `json:"runId"`
}

func (s *Server) activeTasks(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if _, ok := query(w, r); !ok {
		return
	}
	devices, err := s.Store.ListDevices(r.Context(), u, fleet.DeviceQuery{})
	if err != nil {
		s.internal(w, err)
		return
	}
	sees := map[int64]bool{}
	for _, d := range devices {
		sees[d.ID] = true
	}
	active, err := s.Store.ActiveRuns(r.Context())
	if err != nil {
		s.internal(w, err)
		return
	}
	runs := []taskRun{}
	for _, a := range active {
		own := a.UserID != nil && *a.UserID == u.ID
		canStop := own || s.mayHalt(r, u, a.ID)
		if !own && !canStop {
			touches := false
			for _, d := range a.Devices {
				touches = touches || sees[d]
			}
			if a.Kind != "upgrade" || !touches {
				continue
			}
		}
		t := taskRun{ID: a.ID, Kind: a.Kind, Own: own, Username: a.Username, Total: a.Total, OK: a.OK, Failed: a.Failed, StartedAt: a.StartedAt, CanStop: canStop}
		if own {
			t.Command = firstLine(a.Command)
		}
		if a.Current != nil && (own || sees[*a.Current]) {
			name := a.CurName
			t.Current, t.Since = &name, a.CurSince
		}
		runs = append(runs, t)
	}
	// the pause before the list: a schedule that stops ends and pauses in one
	// step, so whoever is told of the pause no longer sees it as going on
	paused, err := s.pausedFor(r, u)
	if err != nil {
		s.internal(w, err)
		return
	}
	schedules := []taskSchedule{}
	list, err := s.visibleSchedules(r, u)
	if err != nil {
		s.internal(w, err)
		return
	}
	for _, x := range list {
		if x.Status == "pending" || x.Status == "starting" || x.Status == "running" {
			schedules = append(schedules, taskSchedule{ID: x.ID, RunAt: x.RunAt, Status: x.Status, Routers: len(x.Plan), Note: x.Note, RunID: x.RunID})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"runs": runs, "schedules": schedules, "schedulesPaused": paused})
}

func firstLine(s string) string {
	for i, c := range s {
		if c == '\n' || c == '\r' {
			return s[:i]
		}
	}
	if len(s) > 200 {
		return s[:200] + "…"
	}
	return s
}
