package api

// Upgrades, read-only part (SPEC M6.6): the latest RouterOS of every channel
// from MikroTik's upgrade server, where each device stands against it, the
// RouterBOARD firmware, and the release notes with important and CVE lines
// first. Nothing here goes to a router.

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
	"mayak/internal/updates"
)

type upgradeRow struct {
	ID              int64      `json:"id"`
	Name            string     `json:"name"`
	Site            *string    `json:"site"`
	Status          string     `json:"status"`
	Board           *string    `json:"board"`
	Channel         *string    `json:"channel"`
	Installed       *string    `json:"installed"`
	Latest          string     `json:"latest"`
	State           string     `json:"state"` // current, behind, newer, unknown
	FirmwareCurrent *string    `json:"firmwareCurrent"`
	FirmwareUpgrade *string    `json:"firmwareUpgrade"`
	FirmwareBehind  bool       `json:"firmwareBehind"`
	SecurityFixes   int        `json:"securityFixes"`   // security lines of the newer versions of its branch (SPEC M9.2)
	CanTakeCommands bool       `json:"canTakeCommands"` // not SNMP-only, enabled, identity sure (ADR-0005)
	Acked           *fleet.Ack `json:"acked,omitempty"` // behind, but acknowledged (SPEC M17.3)
	Why             string     `json:"why,omitempty"`
}

func (s *Server) upgradesOverview(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if _, ok := query(w, r); !ok {
		return
	}
	releases, err := s.Store.Releases(r.Context())
	if err != nil {
		s.internal(w, err)
		return
	}
	latest := map[string]string{}
	for _, x := range releases {
		latest[x.Channel] = x.Version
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
	acks, err := s.Store.AckSetOf(r.Context(), u)
	if err != nil {
		s.internal(w, err)
		return
	}
	rows := []upgradeRow{}
	gaps := gapCache{}
	for _, d := range devices {
		ch := fleet.ChannelOf(&d)
		row := upgradeRow{ID: d.ID, Name: d.Name, Status: d.Status, Board: d.Board, Channel: &ch, Installed: d.RouterOS,
			FirmwareCurrent: d.FirmwareCurrent, FirmwareUpgrade: d.FirmwareUpgrade, FirmwareBehind: updates.FirmwareBehind(d.FirmwareCurrent, d.FirmwareUpgrade)}
		if d.SiteID != nil {
			n := siteName[*d.SiteID]
			row.Site = &n
		}
		row.Latest, row.State = updates.DeviceState(str(d.RouterOS), ch, latest)
		if row.State == "behind" && acks.HasRelease("upgrade", d.ID, row.Latest) {
			a := acks[fleet.AckKey{Kind: "upgrade", DeviceID: d.ID}]
			row.Acked = &a
		}
		row.Why = poller.Refusal(&d, s.Live)
		row.CanTakeCommands = row.Why == ""
		fixes, err := s.gap(r.Context(), gaps, d.RouterOS)
		if err != nil {
			s.internal(w, err)
			return
		}
		for _, f := range fixes {
			row.SecurityFixes += len(f.Lines)
		}
		rows = append(rows, row)
	}
	var feed updates.Status
	if s.Updates != nil {
		feed = s.Updates.Status()
	}
	writeJSON(w, http.StatusOK, map[string]any{"feed": feed, "channels": releases, "devices": rows})
}

// checkReleases: ask the upgrade server now (operators and up; once a minute).
func (s *Server) checkReleases(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if !u.AtLeast("operator") {
		writeError(w, http.StatusForbidden, "forbidden")
		return
	}
	if s.Updates == nil {
		writeError(w, http.StatusNotImplemented, "no version feed")
		return
	}
	err := s.Updates.Check(r.Context(), true)
	switch {
	case errors.Is(err, updates.ErrOff):
		writeError(w, http.StatusConflict, err.Error())
		return
	case errors.Is(err, updates.ErrTooSoon):
		writeError(w, http.StatusTooManyRequests, err.Error())
		return
	}
	s.Store.Log(r.Context(), u, "releases-check", "MikroTik version feed", errText(err))
	list, lerr := s.Store.Releases(r.Context())
	if lerr != nil {
		s.internal(w, lerr)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"channels": list, "error": errText(err)})
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

var versionRe = regexp.MustCompile(`^\d+\.\d+(?:\.\d+)?(?:(?:alpha|beta|rc)\d+)?$`)

// releaseNotes: ?version=7.24.4 — that version; ?from=7.23.5&to=7.24.4 —
// every version an upgrade from→to brings, newest first.
func (s *Server) releaseNotes(w http.ResponseWriter, r *http.Request, u *auth.User) {
	q, ok := query(w, r, "version", "from", "to")
	if !ok {
		return
	}
	if s.Updates == nil {
		writeError(w, http.StatusNotImplemented, "no version feed")
		return
	}
	var list []updates.Notes
	var err error
	switch {
	case q["version"] != "" && q["from"] == "" && q["to"] == "" && versionRe.MatchString(q["version"]):
		var n updates.Notes
		n, err = s.Updates.Notes(r.Context(), q["version"])
		list = []updates.Notes{n}
	case q["version"] == "" && versionRe.MatchString(q["from"]) && versionRe.MatchString(q["to"]):
		list, err = s.Updates.Between(r.Context(), q["from"], q["to"])
	default:
		writeError(w, http.StatusBadRequest, "version=X.Y.Z, or from=X.Y.Z&to=X.Y.Z")
		return
	}
	switch {
	case errors.Is(err, updates.ErrOff):
		writeError(w, http.StatusConflict, err.Error())
	case errors.Is(err, updates.ErrNotFound):
		writeError(w, http.StatusNotFound, "MikroTik has no release notes for this version")
	case err != nil:
		writeError(w, http.StatusBadGateway, "the upgrade server did not answer: "+err.Error())
	default:
		writeJSON(w, http.StatusOK, list)
	}
}

// ---- installing (SPEC M6.7, M6.8, M6.11) --------------------------------------------

type upgradeRequest struct {
	DeviceIDs []int64 `json:"deviceIds"`
	Confirm   bool    `json:"confirm"`
	RunAs     *runAs  `json:"runAs"`
	StopAfter *int    `json:"stopAfter"`
	RunAt     *int64  `json:"runAt"` // schedules: epoch ms
	Note      string  `json:"note"`
	// Versions: device id -> the version the confirmation showed. Another one
	// by now is refused (independent audit I11); the page always sends it
	Versions map[int64]string `json:"versions"`
}

// upgradeInput: the checks both an upgrade now and a schedule start with.
func (s *Server) upgradeInput(w http.ResponseWriter, r *http.Request, u *auth.User, in *upgradeRequest) (ops.Safety, bool) {
	if !readJSON(w, r, in) || !s.commandsAllowed(w, u) || !validRunAs(w, in.RunAs) {
		return ops.Safety{}, false
	}
	if s.Upgrader == nil && s.Cfg.ReadOnly {
		s.noWrites(w)
		return ops.Safety{}, false
	}
	if s.Upgrader == nil {
		writeError(w, http.StatusNotImplemented, "upgrades need backups and commands")
		return ops.Safety{}, false
	}
	safety := ops.Safety{StopAfter: 1}
	if in.StopAfter != nil {
		safety.StopAfter = *in.StopAfter
	}
	seen := map[int64]bool{}
	for _, id := range in.DeviceIDs {
		if seen[id] {
			writeError(w, http.StatusBadRequest, "a device is listed twice")
			return safety, false
		}
		seen[id] = true
	}
	switch {
	case len(in.DeviceIDs) == 0 || len(in.DeviceIDs) > 500:
		writeError(w, http.StatusBadRequest, "between 1 and 500 devices")
	case safety.StopAfter < 0 || safety.StopAfter > 100:
		writeError(w, http.StatusBadRequest, "stopAfter 0–100")
	case safety.StopAfter == 0 && len(in.DeviceIDs) > 1: // REVIEW R20: a failed install never lets the run go on to the next router
		writeError(w, http.StatusBadRequest, "stopAfter at least 1 for an upgrade of several routers (0 only for one)")
	case !in.Confirm:
		writeError(w, http.StatusBadRequest, "an upgrade needs confirm: true")
	case len(in.Note) > 200:
		writeError(w, http.StatusBadRequest, "a note of up to 200 characters")
	default:
		return safety, true
	}
	return safety, false
}

// plan runs ops.PlanUpgrade and answers its refusals.
func (s *Server) plan(w http.ResponseWriter, r *http.Request, u *auth.User, ids []int64, needWriteAccount bool) (*ops.UpgradeCheck, bool) {
	c, err := ops.PlanUpgrade(r.Context(), s.Store, u, s.Live, ids, nil, needWriteAccount)
	switch {
	case errors.Is(err, ops.ErrStaleVersions):
		writeError(w, http.StatusConflict, err.Error())
		return nil, false
	case err != nil:
		s.internal(w, err)
		return nil, false
	case len(c.Refused) > 0:
		writeError(w, http.StatusConflict, "these routers cannot be upgraded now — "+strings.Join(c.Refused, "; "))
		return nil, false
	}
	return c, true
}

// asShown: the plan still brings each router to the version that was shown
// when it was confirmed.
func asShown(w http.ResponseWriter, c *ops.UpgradeCheck, shown map[int64]string) bool {
	var other []string
	for _, x := range c.Items {
		if v, ok := shown[x.DeviceID]; ok && v != x.To {
			other = append(other, x.Name+": "+x.To+", not "+v)
		}
	}
	if len(other) > 0 {
		writeError(w, http.StatusConflict, "a newer version came out since this was shown, so nothing was started — "+strings.Join(other, "; "))
	}
	return len(other) == 0
}

// planUpgrade: what an upgrade of these routers would do, before it is
// confirmed — the order it runs in (PoE-aware, SPEC M6.8) with the reasons,
// and what would be refused. Nothing goes to a router.
func (s *Server) planUpgrade(w http.ResponseWriter, r *http.Request, u *auth.User) {
	var in struct {
		DeviceIDs []int64 `json:"deviceIds"`
		Schedule  bool    `json:"schedule"` // for a schedule: the accounts for changes are needed
	}
	if !readJSON(w, r, &in) || !s.commandsAllowed(w, u) {
		return
	}
	seen := map[int64]bool{}
	for _, id := range in.DeviceIDs {
		if seen[id] {
			writeError(w, http.StatusBadRequest, "a device is listed twice")
			return
		}
		seen[id] = true
	}
	if len(in.DeviceIDs) == 0 || len(in.DeviceIDs) > 500 {
		writeError(w, http.StatusBadRequest, "between 1 and 500 devices")
		return
	}
	c, err := ops.PlanUpgrade(r.Context(), s.Store, u, s.Live, in.DeviceIDs, nil, in.Schedule)
	switch {
	case errors.Is(err, ops.ErrStaleVersions):
		writeError(w, http.StatusConflict, err.Error())
		return
	case err != nil:
		s.internal(w, err)
		return
	}
	items, refused, notes := c.Items, c.Refused, c.Notes
	if items == nil {
		items = []fleet.ScheduleItem{}
	}
	if refused == nil {
		refused = []string{}
	}
	if notes == nil {
		notes = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "refused": refused, "notes": notes})
}

// startUpgrade: RouterOS on the confirmed routers now, one after another, to
// the latest of each one's channel (ops.PlanUpgrade); backup first, back with
// the new version or the run stops.
func (s *Server) startUpgrade(w http.ResponseWriter, r *http.Request, u *auth.User) {
	var in upgradeRequest
	safety, ok := s.upgradeInput(w, r, u, &in)
	if !ok {
		return
	}
	if in.RunAt != nil || in.Note != "" {
		writeError(w, http.StatusBadRequest, "runAt and note belong to a schedule (POST /api/upgrades/schedules)")
		return
	}
	if s.Runner.Busy(u.ID) {
		writeError(w, http.StatusConflict, ops.ErrUserBusy.Error())
		return
	}
	c, ok := s.plan(w, r, u, in.DeviceIDs, false)
	if !ok || !asShown(w, c, in.Versions) {
		return
	}
	as := in.RunAs.cred()
	job := ops.Job{Kind: "upgrade", As: as, Safety: safety, Step: s.Upgrader.Step(as, c.Plans), Timeout: s.Upgrader.Timing.Max + 15*time.Minute,
		Command: "upgrade RouterOS to the latest of its channel (backup first)\n" + strings.Join(c.Lines(), "\n")}
	id, err := s.Runner.StartJob(r.Context(), u, job, c.Targets)
	if err != nil {
		s.runFailed(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"id": id})
}

// scheduleUpgrade (SPEC M6.8): the same checks now, the plan pinned, run at
// runAt with the accounts stored for changes.
func (s *Server) scheduleUpgrade(w http.ResponseWriter, r *http.Request, u *auth.User) {
	var in upgradeRequest
	safety, ok := s.upgradeInput(w, r, u, &in)
	if !ok {
		return
	}
	switch {
	case in.RunAs != nil:
		writeError(w, http.StatusBadRequest, "a schedule runs with the accounts stored for changes: no run-as (its password is never kept)")
		return
	case in.RunAt == nil || *in.RunAt < time.Now().Add(-time.Minute).UnixMilli() || *in.RunAt > time.Now().Add(90*24*time.Hour).UnixMilli():
		writeError(w, http.StatusBadRequest, "runAt: a time from now to 90 days ahead (epoch ms)")
		return
	}
	c, ok := s.plan(w, r, u, in.DeviceIDs, true)
	if !ok || !asShown(w, c, in.Versions) {
		return
	}
	id, err := s.Store.CreateUpgradeSchedule(r.Context(), fleet.UpgradeSchedule{UserID: &u.ID, Username: u.Username, Note: strings.TrimSpace(in.Note),
		RunAt: *in.RunAt, Plan: c.Items, StopAfter: safety.StopAfter})
	if err != nil {
		s.internal(w, err)
		return
	}
	planned := make([]int64, 0, len(c.Items))
	for _, x := range c.Items {
		planned = append(planned, x.DeviceID)
	}
	s.Store.LogAt(r.Context(), u, s.Store.SitesOfDevices(r.Context(), planned), "upgrade-schedule", fmt.Sprintf("schedule %d at %s UTC", id, time.UnixMilli(*in.RunAt).UTC().Format("2006-01-02 15:04")),
		strings.Join(c.Lines(), "; "))
	s.Runner.Nudge()
	writeJSON(w, http.StatusCreated, map[string]any{"id": id})
}

// seenDevices: the ids of the devices the user sees.
func (s *Server) seenDevices(r *http.Request, u *auth.User) (map[int64]bool, error) {
	devices, err := s.Store.ListDevices(r.Context(), u, fleet.DeviceQuery{})
	if err != nil {
		return nil, err
	}
	seen := map[int64]bool{}
	for _, d := range devices {
		seen[d.ID] = true
	}
	return seen, nil
}

func seesAll(seen map[int64]bool, x *fleet.UpgradeSchedule) bool {
	for _, it := range x.Plan {
		if !seen[it.DeviceID] {
			return false
		}
	}
	return true
}

// visibleSchedules: the schedules whose every router the user sees.
func (s *Server) visibleSchedules(r *http.Request, u *auth.User) ([]fleet.UpgradeSchedule, error) {
	all, err := s.Store.UpgradeSchedules(r.Context())
	if err != nil {
		return nil, err
	}
	seen, err := s.seenDevices(r, u)
	if err != nil {
		return nil, err
	}
	out := []fleet.UpgradeSchedule{}
	for i := range all {
		if seesAll(seen, &all[i]) {
			out = append(out, all[i])
		}
	}
	return out, nil
}

// pausedFor: why the schedules are paused ("" = they are not), as the user
// may read it. The pause holds every schedule, so everyone learns of it; its
// reason may name routers, so only who sees every router of the schedule
// that paused them reads it.
func (s *Server) pausedFor(r *http.Request, u *auth.User) (string, error) {
	p, err := s.Store.SchedulesPaused(r.Context())
	if err != nil || p.Reason == "" {
		return "", err
	}
	x, err := s.Store.UpgradeSchedule(r.Context(), p.ScheduleID)
	if err != nil {
		var fe *fleet.Error
		if errors.As(err, &fe) {
			err = nil // gone: nothing to hide
		}
		return p.Reason, err
	}
	seen, err := s.seenDevices(r, u)
	if err != nil {
		return "", err
	}
	if !seesAll(seen, x) {
		return fmt.Sprintf("scheduled upgrade #%d did not go through; its routers are not all visible to you, so the reason is not shown", x.ID), nil
	}
	return p.Reason, nil
}

func (s *Server) listUpgradeSchedules(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if _, ok := query(w, r); !ok {
		return
	}
	list, err := s.visibleSchedules(r, u)
	if err != nil {
		s.internal(w, err)
		return
	}
	paused, err := s.pausedFor(r, u)
	if err != nil {
		s.internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"schedules": list, "paused": paused})
}

func (s *Server) cancelSchedule(w http.ResponseWriter, r *http.Request, u *auth.User) {
	id, ok := pathID(w, r, "id")
	if !ok || !s.commandsAllowed(w, u) {
		return
	}
	list, err := s.visibleSchedules(r, u)
	if err != nil {
		s.internal(w, err)
		return
	}
	i := slices.IndexFunc(list, func(x fleet.UpgradeSchedule) bool { return x.ID == id })
	if i < 0 {
		writeError(w, http.StatusNotFound, "schedule not found")
		return
	}
	planned := make([]int64, 0, len(list[i].Plan))
	for _, x := range list[i].Plan {
		planned = append(planned, x.DeviceID)
	}
	if err := s.Store.CancelUpgradeSchedule(r.Context(), id); err != nil {
		s.fail(w, err)
		return
	}
	s.Store.LogAt(r.Context(), u, s.Store.SitesOfDevices(r.Context(), planned), "upgrade-schedule-cancel", fmt.Sprintf("schedule %d", id), "")
	s.Runner.Nudge()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// resumeSchedules: after a scheduled run stopped, someone looked and lets the
// schedules run again — only who could look: an admin of all sites, or an
// operator+ who sees every router of the schedule that paused them, and
// always with confirm: true (REVIEW R9). A pause whose schedule is unknown or
// gone is lifted by an admin of all sites only.
func (s *Server) resumeSchedules(w http.ResponseWriter, r *http.Request, u *auth.User) {
	var in struct {
		Confirm bool `json:"confirm"`
	}
	if !readJSON(w, r, &in) || !s.commandsAllowed(w, u) {
		return
	}
	if !in.Confirm {
		writeError(w, http.StatusBadRequest, "resuming the schedules needs confirm: true")
		return
	}
	paused, err := s.Store.SchedulesPaused(r.Context())
	if err != nil {
		s.internal(w, err)
		return
	}
	if paused.Reason == "" {
		writeError(w, http.StatusConflict, "schedules are not paused")
		return
	}
	if ok, err := s.mayResume(r, u, paused); err != nil {
		s.internal(w, err)
		return
	} else if !ok {
		writeError(w, http.StatusForbidden, "only an admin of all sites, or who sees every router of the schedule that paused them, may resume the schedules")
		return
	}
	if same, err := s.Store.ResumeSchedules(r.Context(), paused); err != nil {
		s.internal(w, err)
		return
	} else if !same { // another stop came in between: it was not looked at yet (independent audit I12)
		writeError(w, http.StatusConflict, "the schedules were paused again for another reason: look at it first")
		return
	}
	s.Store.Log(r.Context(), u, "upgrade-schedules-resume", "scheduled upgrades", "was: "+paused.Reason)
	s.Runner.Nudge()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// mayResume: see resumeSchedules (REVIEW R9).
func (s *Server) mayResume(r *http.Request, u *auth.User, p fleet.Pause) (bool, error) {
	if u.AtLeast("admin") && u.Unrestricted() {
		return true, nil
	}
	if p.ScheduleID == 0 {
		return false, nil
	}
	x, err := s.Store.UpgradeSchedule(r.Context(), p.ScheduleID)
	if err != nil {
		var fe *fleet.Error
		if errors.As(err, &fe) {
			return false, nil // gone: nobody can tell what it touched
		}
		return false, err
	}
	seen, err := s.seenDevices(r, u)
	if err != nil {
		return false, err
	}
	return len(x.Plan) > 0 && seesAll(seen, x), nil
}
