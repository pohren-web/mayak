package api

// Bulk commands (SPEC M6.1–M6.4, ADR-0005): the targets of a filter with
// what may take commands, a run on exactly the devices the user confirmed,
// one after another with a safety stop, and the user's own history. Output
// stays with the user who started the run.

import (
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"mayak/internal/auth"
	"mayak/internal/fleet"
	"mayak/internal/ops"
	"mayak/internal/poller"
)

const (
	maxCommandBytes = 16 << 10
	maxRunDevices   = 5000
	maxUndoBytes    = 4 << 10 // twice quoted inside the timer on the router
)

// readOnlyText: the answer to anything that would change a router in a
// read-only installation (SPEC M16.6).
const readOnlyText = "read-only installation: Mayak does not change routers here (READ_ONLY=true at start)"

// noWrites answers a request that needs the write path when there is none.
func (s *Server) noWrites(w http.ResponseWriter) {
	if s.Cfg.ReadOnly {
		writeError(w, http.StatusForbidden, readOnlyText)
		return
	}
	writeError(w, http.StatusNotImplemented, "this provider cannot run commands")
}

func (s *Server) commandsAllowed(w http.ResponseWriter, u *auth.User) bool {
	if !sessionOnly(w, u) {
		return false
	}
	if !u.AtLeast("operator") {
		writeError(w, http.StatusForbidden, "forbidden")
		return false
	}
	if s.Runner == nil {
		s.noWrites(w)
		return false
	}
	return true
}

type commandTarget struct {
	ID       int64    `json:"id"`
	Name     string   `json:"name"`
	Host     string   `json:"host"`
	Site     *string  `json:"site"`
	Status   string   `json:"status"`
	Method   string   `json:"method"`
	RouterOS *string  `json:"routeros"`
	Board    *string  `json:"board"`
	Tags     []string `json:"tags"`
	ReadOnly bool     `json:"readOnly"`
	Eligible bool     `json:"eligible"`
	Reason   string   `json:"reason,omitempty"`
}

// commandTargets: the devices the filter matches, among those the user sees.
func (s *Server) commandTargets(w http.ResponseWriter, r *http.Request, u *auth.User) {
	q, ok := query(w, r, "filter")
	if !ok || !s.commandsAllowed(w, u) {
		return
	}
	f, err := ops.ParseFilter(q["filter"])
	if err != nil {
		writeError(w, http.StatusBadRequest, "filter: "+err.Error())
		return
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
	latest, err := s.Store.LatestByChannel(r.Context())
	if err != nil {
		s.internal(w, err)
		return
	}
	out := []commandTarget{}
	for i := range devices {
		d := &devices[i]
		var site *string
		if d.SiteID != nil {
			n := siteName[*d.SiteID]
			site = &n
		}
		if !f.Match(d, ops.Facts{Site: str(site), Latest: latest[fleet.ChannelOf(d)]}) {
			continue
		}
		why := poller.Refusal(d, s.Live)
		out = append(out, commandTarget{ID: d.ID, Name: d.Name, Host: d.Host, Site: site, Status: d.Status, Method: d.Method,
			RouterOS: d.RouterOS, Board: d.Board, Tags: d.Tags, ReadOnly: d.ReadOnly, Eligible: why == "", Reason: why})
	}
	writeJSON(w, http.StatusOK, map[string]any{"devices": out, "of": len(devices)})
}

func str(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func (s *Server) startRun(w http.ResponseWriter, r *http.Request, u *auth.User) {
	var in struct {
		Command        string  `json:"command"`
		DeviceIDs      []int64 `json:"deviceIds"`
		Confirm        bool    `json:"confirm"`
		RunAs          *runAs  `json:"runAs"`
		StopAfter      *int    `json:"stopAfter"`
		StopPercent    *int    `json:"stopPercent"`
		CheckReachable *bool   `json:"checkReachable"`
		Undo           string  `json:"undo"`      // what takes the command back: an undo timer on each router (ADR-0013)
		UndoAfter      int     `json:"undoAfter"` // seconds the router waits for the confirmation; 0 = 120
	}
	if !readJSON(w, r, &in) || !s.commandsAllowed(w, u) || !validRunAs(w, in.RunAs) {
		return
	}
	cmd := strings.TrimSpace(strings.ReplaceAll(in.Command, "\r\n", "\n"))
	safety := ops.Safety{StopAfter: 1, CheckReachable: true}
	if in.StopAfter != nil {
		safety.StopAfter = *in.StopAfter
	}
	if in.StopPercent != nil {
		safety.StopPercent = *in.StopPercent
	}
	if in.CheckReachable != nil {
		safety.CheckReachable = *in.CheckReachable
	}
	safety.Undo = strings.TrimSpace(strings.ReplaceAll(in.Undo, "\r\n", "\n"))
	safety.UndoAfter = time.Duration(in.UndoAfter) * time.Second
	if safety.Undo != "" && in.UndoAfter == 0 {
		safety.UndoAfter = ops.UndoAfterDefault
	}
	switch {
	case cmd == "":
		writeError(w, http.StatusBadRequest, "a command")
		return
	case safety.Undo == "" && in.UndoAfter != 0:
		writeError(w, http.StatusBadRequest, "undoAfter needs undo: the commands that take the change back")
		return
	case len(safety.Undo) > maxUndoBytes || strings.ContainsRune(safety.Undo, 0):
		writeError(w, http.StatusBadRequest, "what takes the command back is too long (4 KB at most) or not text")
		return
	case safety.Undo != "" && (in.UndoAfter < 0 || in.UndoAfter > 900 || safety.UndoAfter < ops.UndoAfterMin):
		writeError(w, http.StatusBadRequest, "undoAfter: 60 to 900 seconds")
		return
	case noUndoFor(safety.Undo): // it would come again after each start (check of queue 126, finding 1)
		writeError(w, http.StatusBadRequest, "what takes the command back must not reboot, reset or restore the router")
		return
	case undoSecret(safety.Undo):
		writeError(w, http.StatusBadRequest, "no passwords or keys in what takes the command back: the router writes it into its log")
		return
	case safety.Undo != "" && noUndoFor(cmd):
		writeError(w, http.StatusBadRequest, "a reboot, a reset or a restored backup cannot run under an undo timer: it does not outlive them, or takes the change back when the router starts again")
		return
	case len(cmd) > maxCommandBytes || strings.ContainsRune(cmd, 0):
		writeError(w, http.StatusBadRequest, "the command is too long or not text")
		return
	case len(in.DeviceIDs) == 0 || len(in.DeviceIDs) > maxRunDevices:
		writeError(w, http.StatusBadRequest, fmt.Sprintf("between 1 and %d devices", maxRunDevices))
		return
	case safety.StopAfter < 0 || safety.StopAfter > 1000 || safety.StopPercent < 0 || safety.StopPercent > 100:
		writeError(w, http.StatusBadRequest, "stopAfter 0–1000, stopPercent 0–100")
		return
	case !safety.Limited():
		writeError(w, http.StatusBadRequest, "a safety stop is required: stopAfter or stopPercent at least 1")
		return
	case !in.Confirm:
		writeError(w, http.StatusBadRequest, "a run needs confirm: true")
		return
	}
	if s.Runner.Busy(u.ID) { // told early; StartJob decides
		writeError(w, http.StatusConflict, ops.ErrUserBusy.Error())
		return
	}
	seen := map[int64]bool{}
	var targets []fleet.Target
	var refused []string
	for _, id := range in.DeviceIDs {
		if seen[id] {
			writeError(w, http.StatusBadRequest, "a device is listed twice")
			return
		}
		seen[id] = true
		d, err := s.Store.GetDevice(r.Context(), u, id)
		if err != nil {
			var fe *fleet.Error
			if errors.As(err, &fe) {
				writeError(w, http.StatusNotFound, fmt.Sprintf("device %d not found", id))
				return
			}
			s.internal(w, err)
			return
		}
		if why := poller.Refusal(d, s.Live); why != "" {
			refused = append(refused, d.Name+": "+why)
			continue
		}
		targets = append(targets, fleet.TargetOf(d))
	}
	if len(refused) > 0 {
		writeError(w, http.StatusConflict, "these devices cannot take commands — "+strings.Join(refused, "; "))
		return
	}
	id, err := s.Runner.Start(r.Context(), u, cmd, in.RunAs.cred(), safety, targets)
	if err != nil {
		s.runFailed(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"id": id})
}

// undoSecret: the undo names a password or a key. RouterOS logs the whole undo
// when the timer is set, and the log comes here and is read by people who may
// not run commands (check of queue 126, finding 2; write-path audit A3). A help,
// not a guard, like noUndoFor. The community of SNMP is a "name" in its menu.
func undoSecret(undo string) bool {
	if secretWord.MatchString(undo) || snmpCommunity.MatchString(undo) {
		return true
	}
	for _, m := range keyName.FindAllStringSubmatch(undo, -1) {
		if n := strings.ToLower(m[1]); n != "public-key" && n != "static-transmit-key" { // the second says which key, not the key
			return true
		}
	}
	return false
}

var (
	secretWord    = regexp.MustCompile(`(?i)(password|passphrase|secret|psk|community|(private|shared|encryption|authentication)-key|\bcak|\btoken)[a-z0-9-]*\s*=`)
	keyName       = regexp.MustCompile(`(?i)(?:^|[\s\[({;])((?:[a-z0-9]+-)+key(?:-\d+)?)=`) // auth-key, tcp-md5-key, static-key-0
	snmpCommunity = regexp.MustCompile(`(?i)/snmp[\s/]+community[\s/][^/]*\bname\s*=`)
)

// noUndoFor: the text of the command says that it reboots or resets the
// router. A help, not a guard: a command can be written so that no reading of
// it finds that.
func noUndoFor(cmd string) bool {
	return slices.ContainsFunc(ops.Warnings(cmd), func(w string) bool {
		return strings.Contains(w, "reboots") || strings.Contains(w, "resets the whole")
	})
}

// runFailed: a device or a user already in a run is a 409, a server that
// stops a 503, anything else a 500.
func (s *Server) runFailed(w http.ResponseWriter, err error) {
	var busy *ops.DevicesBusyError
	if errors.As(err, &busy) {
		writeError(w, http.StatusConflict, busy.Error())
		return
	}
	if errors.Is(err, ops.ErrUserBusy) {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	if errors.Is(err, ops.ErrClosing) {
		writeError(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	s.internal(w, err)
}

// checkCommand: what in a command may cut a router off or lose data, told in
// the confirmation (writes audit W6; a template has had it since M6.5).
// Nothing goes to a router.
func (s *Server) checkCommand(w http.ResponseWriter, r *http.Request, u *auth.User) {
	var in struct {
		Command string `json:"command"`
	}
	if !readJSON(w, r, &in) || !s.commandsAllowed(w, u) {
		return
	}
	if len(in.Command) > maxCommandBytes {
		writeError(w, http.StatusBadRequest, "the command is too long or not text")
		return
	}
	warnings := ops.Warnings(in.Command)
	if warnings == nil {
		warnings = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"warnings": warnings})
}

func (s *Server) listRuns(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if !s.commandsAllowed(w, u) {
		return
	}
	runs, err := s.Store.Runs(r.Context(), u.ID, 50)
	if err != nil {
		s.internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, runs)
}

func (s *Server) getRun(w http.ResponseWriter, r *http.Request, u *auth.User) {
	id, ok := pathID(w, r, "id")
	if !ok || !s.commandsAllowed(w, u) {
		return
	}
	run, results, err := s.Store.RunOf(r.Context(), u.ID, id)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"run": run, "results": results})
}

func (s *Server) stopRun(w http.ResponseWriter, r *http.Request, u *auth.User) {
	id, ok := pathID(w, r, "id")
	if !ok || !s.commandsAllowed(w, u) {
		return
	}
	if _, _, err := s.Store.RunOf(r.Context(), u.ID, id); err != nil {
		if !s.mayHalt(r, u, id) {
			s.fail(w, err)
			return
		}
		// the emergency stop of another user's run (REVIEW R6)
		if !s.Runner.Halt(id, u.Username) {
			writeError(w, http.StatusConflict, "the run is not going any more")
			return
		}
		var ran []int64
		if devices, err := s.Store.RunDevices(r.Context(), id); err == nil {
			for _, d := range devices {
				if d != nil {
					ran = append(ran, *d)
				}
			}
		}
		s.Store.LogAt(r.Context(), u, s.Store.SitesOfDevices(r.Context(), ran), "command-run-stop", fmt.Sprintf("run %d", id), "emergency stop of another user's run")
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		return
	}
	if !s.Runner.Stop(u.ID, id, u.Username) {
		writeError(w, http.StatusConflict, "the run is not going any more")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// mayHalt: the user may stop a run somebody else started — a superadmin, or
// an admin who sees every device of the run (REVIEW R6). Anything in doubt
// (a device deleted since, not visible) is a no: the run stays the owner's.
func (s *Server) mayHalt(r *http.Request, u *auth.User, runID int64) bool {
	if !u.AtLeast("admin") {
		return false
	}
	devices, err := s.Store.RunDevices(r.Context(), runID)
	if err != nil {
		return false
	}
	if u.Role == "superadmin" {
		return true
	}
	for _, id := range devices {
		if id == nil {
			return false
		}
		if _, err := s.Store.GetDevice(r.Context(), u, *id); err != nil {
			return false
		}
	}
	return true
}
