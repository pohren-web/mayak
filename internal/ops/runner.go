package ops

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"time"

	"mayak/internal/auth"
	"mayak/internal/fleet"
	"mayak/internal/guard"
	"mayak/internal/poller"
)

// Safety: when a run stops by itself (SPEC M6.3).
type Safety struct {
	StopAfter      int  // failures that stop the run; 0 = no limit by count
	StopPercent    int  // failures as % of the run that stop it; 0 = no limit
	CheckReachable bool // a fresh login after each device; no answer stops the run at once
	// Undo takes the command back: each router gets it as an undo timer before
	// the command and keeps the command only once a fresh login confirmed it
	// (ADR-0013); "" = no timer
	Undo      string
	UndoAfter time.Duration
}

// Stopped reports whether failed of total devices trips the safety stop.
func (s Safety) Stopped(failed, total int) bool {
	if failed == 0 {
		return false
	}
	return (s.StopAfter > 0 && failed >= s.StopAfter) || (s.StopPercent > 0 && failed*100 >= s.StopPercent*total)
}

// Limited: the run has a limit by count or by percent — a bulk run never goes
// on whatever fails (REVIEW R7).
func (s Safety) Limited() bool { return s.StopAfter >= 1 || s.StopPercent >= 1 }

// limitFor: the safety of a run of n devices — one of several devices never
// goes on without a limit (REVIEW R7, R20), whatever it was stored with
// (a schedule made before the API refused stopAfter 0): then the first
// failure stops it.
func limitFor(s Safety, n int) Safety {
	if n > 1 && !s.Limited() {
		s.StopAfter = 1
	}
	return s
}

// lostDevice: in a run of more than one device, a router that could not take
// the command (not reached, login refused) or was cut off while it ran stops
// the run at once, whatever the limits and the reachability check (REVIEW
// R7): the same command may cut off the next router too.
func lostDevice(err error, name string, total int) string {
	if err == nil || total < 2 {
		return ""
	}
	var ns *poller.NotSentError
	switch {
	case errors.Is(err, poller.ErrLost):
		return name + " was cut off during the command"
	case errors.As(err, &ns):
		return name + " could not take the command: " + ns.Reason
	}
	return ""
}

const (
	outputCap     = 64 << 10
	deviceTimeout = 2 * time.Minute
)

// Step does one device's work: what to show, whether it failed, and — when
// the device may be cut off — a reason that stops the run at once whatever
// the limits.
type Step func(ctx context.Context, t fleet.Target) (out string, err error, stopNow string)

type stillKey struct{}

// still: a step of several commands asks it before the one that cannot be
// taken back: minutes may have passed since the router's turn began. The
// target as it is now, or why nothing more is sent - the run was stopped, the
// server stops, the account or the device changed (independent audit I3).
func still(ctx context.Context, t fleet.Target) (fleet.Target, string) {
	if f, ok := ctx.Value(stillKey{}).(func(fleet.Target) (fleet.Target, string)); ok {
		return f(t)
	}
	return t, ""
}

// Job is a run of one kind: commands (SPEC M6.2) or an upgrade (M6.7).
type Job struct {
	Kind    string // commands, upgrade
	Command string // what the history and the activity log show
	As      poller.Cred
	Safety  Safety
	Step    Step
	Timeout time.Duration // per device
}

// Runner executes runs, one device after another.
type Runner struct {
	Store *fleet.Store
	Exec  poller.Executor
	Pub   poller.Publisher
	Live  bool // the live provider: what poller.Refusal checks before each device
	// User reads an account again before each device (audit D33); nil: not checked
	User func(ctx context.Context, id int64) (*auth.User, error)

	mu      sync.Mutex
	active  map[int64]*active
	devices map[int64]int64 // device -> the run it is in (0: about to start, claimed: one action): never two writes at once
	users   map[int64]bool  // whose run is being stored: one run a user (writes audit W2)
	closing bool            // the server stops: nothing more is sent (W5)
	wg      sync.WaitGroup
	// runAs: device -> run-as user (lower case) -> until when its logins are
	// Mayak's own (the attack watch, REVIEW R5); zero time: while it runs
	runAs map[int64]map[string]time.Time
}

// runAsGrace: how long after a run its run-as logins still read as its own
// (syslog may come late).
const runAsGrace = 10 * time.Minute

// UsedAs: user is the run-as account of a run going on on this device, or
// of one that ended within runAsGrace (REVIEW R5).
func (r *Runner) UsedAs(device int64, user string) bool {
	if r == nil {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	until, ok := r.runAs[device][strings.ToLower(user)]
	return ok && (until.IsZero() || time.Now().Before(until))
}

// markRunAs: the run's run-as account on its devices — going on (end zero)
// or ended (r.mu held).
func (r *Runner) markRunAs(user string, devices []int64, end time.Time) {
	if user == "" {
		return
	}
	if r.runAs == nil {
		r.runAs = map[int64]map[string]time.Time{}
	}
	for _, d := range devices {
		if r.runAs[d] == nil {
			r.runAs[d] = map[string]time.Time{}
		}
		r.runAs[d][strings.ToLower(user)] = end
		for u, t := range r.runAs[d] { // forget old ones
			if !t.IsZero() && time.Now().After(t) {
				delete(r.runAs[d], u)
			}
		}
	}
}

type active struct {
	userID  int64
	devices []int64
	stop    chan struct{} // closed: hold the rest
	by      string
	once    sync.Once
}

// DevicesBusyError: devices already in a run (another person's, too).
type DevicesBusyError struct{ Names []string }

func (e *DevicesBusyError) Error() string {
	return "in another run right now: " + strings.Join(e.Names, ", ")
}

// ErrUserBusy: a run of this user is still going.
var ErrUserBusy = errors.New("a run of yours is still going: wait for it or stop it")

// ErrClosing: the server is stopping.
var ErrClosing = errors.New("Mayak is stopping: nothing is sent to routers any more")

// claimed: a device held by one action or block, not by a run.
const claimed = -1

// Claim holds a device for one write outside a run - an action of the
// device's page, a block of the login watch - from its checks to its end:
// no run, no other action and no block touches the router meanwhile (writes
// audit W1; a mere look at InRun left a gap between the check and the
// write). False: it is taken. The release may be called twice.
func (r *Runner) Claim(device int64) (release func(), ok bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, taken := r.devices[device]; taken || r.closing {
		return func() {}, false
	}
	if r.devices == nil {
		r.devices = map[int64]int64{}
	}
	r.devices[device] = claimed
	return sync.OnceFunc(func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		delete(r.devices, device)
	}), true
}

// Close: the server stops. No run starts and no run goes on to its next
// router; the one being written to is cut off with the process and is told
// as "result unknown" at the next start (InterruptRuns).
func (r *Runner) Close() {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closing = true
}

func (r *Runner) isClosing() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.closing
}

// Start stores a command run and starts it in the background.
func (r *Runner) Start(ctx context.Context, u *auth.User, command string, as poller.Cred, safety Safety, targets []fleet.Target) (int64, error) {
	return r.StartJob(ctx, u, Job{Kind: "commands", Command: command, As: as, Safety: safety, Step: r.commandStep(command, as, safety, len(targets)), Timeout: commandTimeout(safety)}, targets)
}

func commandTimeout(s Safety) time.Duration {
	if s.Undo != "" {
		return UndoTimeout(s.UndoAfter)
	}
	return deviceTimeout
}

// guardedStep: the command under an undo timer. A router that went back
// because it was not reached, or of which nothing is known, stops a run of
// several: the same command may cut off the next one too.
func (r *Runner) guardedStep(command string, as poller.Cred, safety Safety, total int) Step {
	return func(ctx context.Context, t fleet.Target) (string, error, string) {
		out, err := Guarded(ctx, r.Exec, t, as, Change{Do: command, Undo: safety.Undo, After: safety.UndoAfter})
		var back *TakenBackError
		var unsure *UnsureError
		switch {
		case errors.As(err, &unsure):
			return out, err, t.Name + ": it is not known what the router has now"
		case errors.As(err, &back) && total > 1 && !isCommandError(err):
			return out, err, t.Name + " did not confirm the change and took it back"
		}
		return out, err, lostDevice(err, t.Name, total)
	}
}

// commandStep: the command, then — if asked — a fresh login. In a run of
// several devices a router lost or not reached stops the run (REVIEW R7).
func (r *Runner) commandStep(command string, as poller.Cred, safety Safety, total int) Step {
	if safety.Undo != "" {
		return r.guardedStep(command, as, safety, total)
	}
	return func(ctx context.Context, t fleet.Target) (string, error, string) {
		out, err := r.Exec.Exec(ctx, t, as, command)
		if err != nil {
			return out, err, lostDevice(err, t.Name, total)
		}
		if !safety.CheckReachable {
			return out, nil, ""
		}
		cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		if rerr := poller.Reachable(cctx, r.Exec, t, as); rerr != nil {
			return out, fmt.Errorf("no answer after the command: %w", rerr), t.Name + " did not answer after the command"
		}
		return out, nil, ""
	}
}

// StartJob stores a run and starts it in the background. A device already in
// a run — anybody's — is refused: two runs never touch one router at once.
func (r *Runner) StartJob(ctx context.Context, u *auth.User, job Job, targets []fleet.Target) (int64, error) {
	job.Safety = limitFor(job.Safety, len(targets))
	r.mu.Lock()
	if r.active == nil {
		r.active, r.users = map[int64]*active{}, map[int64]bool{}
	}
	if r.devices == nil {
		r.devices = map[int64]int64{}
	}
	if r.closing {
		r.mu.Unlock()
		return 0, ErrClosing
	}
	if r.userBusy(u.ID) {
		r.mu.Unlock()
		return 0, ErrUserBusy
	}
	var busy []string
	for _, t := range targets {
		if _, in := r.devices[t.ID]; in {
			busy = append(busy, t.Name)
		}
	}
	if len(busy) > 0 {
		r.mu.Unlock()
		sort.Strings(busy)
		return 0, &DevicesBusyError{Names: busy}
	}
	a := &active{userID: u.ID, stop: make(chan struct{})}
	for _, t := range targets {
		r.devices[t.ID] = 0 // reserved while the run is stored
		a.devices = append(a.devices, t.ID)
	}
	r.users[u.ID] = true
	r.mu.Unlock()

	id, err := r.Store.CreateRun(ctx, fleet.RunSpec{Kind: job.Kind, UserID: u.ID, Username: u.Username, Command: job.Command, RunAs: job.As.Username,
		StopAfter: job.Safety.StopAfter, StopPercent: job.Safety.StopPercent, CheckReachable: job.Safety.CheckReachable,
		Undo: job.Safety.Undo, UndoAfter: int(job.Safety.UndoAfter / time.Second)}, targets)
	if err == nil { // no entry in the activity log, no write (independent audit I6, write-path audit A2)
		action := "command-run"
		if job.Kind == "upgrade" {
			action = "upgrade-run"
		}
		err = r.Store.LogFirst(ctx, u, r.Store.SitesOfDevices(ctx, a.devices), action, fmt.Sprintf("run %d: %d device(s)", id, len(targets)), logDetail(job))
		if err != nil {
			err = fmt.Errorf("nothing was sent: the activity log could not be written: %w", err)
			if e := r.Store.EndRun(context.WithoutCancel(ctx), id, "stopped", "nothing was sent: the activity log could not be written"); e != nil {
				slog.Warn("runs: run end not stored", "run", id, "err", e)
			}
		}
	}
	r.mu.Lock()
	delete(r.users, u.ID)
	if err != nil {
		for _, d := range a.devices {
			delete(r.devices, d)
		}
		r.mu.Unlock()
		return 0, err
	}
	for _, d := range a.devices {
		r.devices[d] = id
	}
	r.markRunAs(job.As.Username, a.devices, time.Time{})
	r.active[id] = a
	r.mu.Unlock()
	r.Nudge()
	r.wg.Add(1)
	guard.Go("command run", func() { r.run(u, id, job, targets, a) })
	return id, nil
}

// Stop holds the devices not yet reached; the one running finishes.
func (r *Runner) Stop(userID, runID int64, by string) bool {
	r.mu.Lock()
	a, ok := r.active[runID]
	r.mu.Unlock()
	if !ok || a.userID != userID {
		return false
	}
	a.once.Do(func() { a.by = by; close(a.stop) })
	return true
}

// Halt is the emergency stop of any run, whoever started it (REVIEW R6): the
// API lets only a superadmin or an admin who sees every device of the run.
func (r *Runner) Halt(runID int64, by string) bool {
	r.mu.Lock()
	a, ok := r.active[runID]
	r.mu.Unlock()
	if !ok {
		return false
	}
	a.once.Do(func() { a.by = by; close(a.stop) })
	return true
}

// Busy: a run of this user is still going.
func (r *Runner) Busy(userID int64) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.userBusy(userID)
}

func (r *Runner) userBusy(userID int64) bool { // r.mu held
	if r.users[userID] {
		return true
	}
	for _, a := range r.active {
		if a.userID == userID {
			return true
		}
	}
	return false
}

// InRun: something is written to the device right now, or is about to be.
func (r *Runner) InRun(deviceID int64) bool {
	if r == nil {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	_, in := r.devices[deviceID]
	return in
}

// Wait for the runs in progress (server shutdown, tests).
func (r *Runner) Wait() { r.wg.Wait() }

// Nudge: the active tasks changed (the tray of every signed-in user, SPEC M6.10).
func (r *Runner) Nudge() {
	if r != nil && r.Pub != nil {
		poller.Nudge(r.Pub)
	}
}

func (r *Runner) publish(userID int64, payload map[string]any) {
	if r.Pub != nil {
		r.Pub.Publish(poller.Event{UserID: userID, Payload: payload})
	}
}

func (r *Runner) run(u *auth.User, id int64, job Job, targets []fleet.Target, a *active) {
	defer r.wg.Done()
	ctx := context.Background() // a run outlives the request that started it
	failed, ok := 0, 0
	status, reason := "done", ""
	// goesOn: why the run ends here, "" when it goes on
	goesOn := func() (string, string) {
		select {
		case <-a.stop:
			return "stopped", "stopped by " + a.by
		default:
		}
		if r.isClosing() {
			return "interrupted", "the server stopped during the run"
		}
		cur, why := r.account(ctx, u)
		if why != "" {
			return "stopped", why
		}
		u = cur
		return "done", ""
	}
	for seq, t := range targets {
		if status == "done" {
			status, reason = goesOn()
		}
		if status != "done" {
			break
		}
		if err := r.Store.StartResult(ctx, id, seq); err != nil { // no record, no write (independent audit I5)
			slog.Error("runs: a start not stored, nothing sent", "run", id, "device", t.Name, "err", err)
			status, reason = "stopped", "the database took no record of "+t.Name+": nothing is sent without one"
			break
		}
		r.publish(u.ID, map[string]any{"type": "command-result", "runId": id, "seq": seq, "deviceId": t.ID, "deviceName": t.Name, "status": "running"})
		r.Nudge()

		var out, stopNow string
		var err error
		if cur, why := r.current(ctx, u, t); why != "" {
			err = fmt.Errorf("not sent: %s (changed during the run)", why)
		} else {
			t = cur
			dctx, cancel := context.WithTimeout(context.WithValue(ctx, stillKey{}, func(t fleet.Target) (fleet.Target, string) {
				if _, why := goesOn(); why != "" {
					return t, why
				}
				now, why := r.current(ctx, u, t)
				if why == "" && !sameRouter(now, t) {
					why = "its address, method or identity was changed meanwhile"
				}
				return now, why
			}), job.Timeout)
			// an error of the program in the middle of a write: what reached the
			// router is not known, so the run ends here (audit D6)
			if perr := guard.Do("command run", func() { out, err, stopNow = job.Step(dctx, t) }); perr != nil {
				err, stopNow = errors.New("an error of Mayak itself during the command (the server log has the details): check this router"), "an error of Mayak itself on "+t.Name
			}
			cancel()
		}
		res, msg := "ok", ""
		if err != nil {
			res, msg = "failed", err.Error()
		}
		if len(out) > outputCap {
			out = out[:outputCap] + "\n… (output cut at 64 KB)"
		}
		if err := r.Store.FinishResult(ctx, id, seq, res, out, msg); err != nil {
			slog.Error("runs: result not stored", "run", id, "device", t.Name, "err", err)
			// it ran, and the history cannot say how: the run ends (independent audit I5)
			res, msg = "failed", "it ran, but the database did not take its result: check this router"
			if stopNow == "" {
				stopNow = "the database did not take the result of " + t.Name
			}
		}
		if res == "ok" {
			ok++
		} else {
			failed++
		}
		r.publish(u.ID, map[string]any{"type": "command-result", "runId": id, "seq": seq, "deviceId": t.ID, "deviceName": t.Name,
			"status": res, "output": out, "error": msg})
		switch {
		case stopNow != "":
			status, reason = "stopped", stopNow
		case job.Safety.Stopped(failed, len(targets)) && seq < len(targets)-1:
			status, reason = "stopped", fmt.Sprintf("safety stop after %d failure(s)", failed)
		}
	}
	if status == "done" {
		select {
		case <-a.stop: // too late to hold anything, but it was asked for
			reason = a.by + " stopped the run when its last router had been written to"
		default:
		}
	}
	// no longer "a run of yours is still going" by the time the run reads as
	// finished: a new run may start as soon as the history says this one ended
	r.mu.Lock()
	delete(r.active, id)
	for _, d := range a.devices {
		delete(r.devices, d)
	}
	r.markRunAs(job.As.Username, a.devices, time.Now().Add(runAsGrace))
	r.mu.Unlock()
	if err := r.Store.EndRun(ctx, id, status, reason); err != nil {
		slog.Warn("runs: run end not stored", "run", id, "err", err)
	}
	held := len(targets) - ok - failed
	detail := fmt.Sprintf("%s: %d ok, %d failed, %d held", status, ok, failed, held)
	if reason != "" {
		detail += " — " + reason
	}
	action := "command-run-end"
	if job.Kind == "upgrade" {
		action = "upgrade-run-end"
	}
	r.Store.LogAt(ctx, u, r.Store.SitesOfDevices(ctx, a.devices), action, fmt.Sprintf("run %d", id), detail)
	r.publish(u.ID, map[string]any{"type": "command-run", "runId": id, "kind": job.Kind, "by": u.Username, "status": status, "reason": reason, "ok": ok, "failed": failed, "held": held})
	r.Nudge()
}

// sameRouter: now is reached and recognised as then. A key seen for the first
// time meanwhile is no change: the backup of a REST router is its first SSH
// login.
func sameRouter(now, then fleet.Target) bool {
	pin := func(now, then string) bool { return then == "" || now == then }
	return now.Host == then.Host && now.Method == then.Method && now.SSHPort == then.SSHPort && now.APIPort == then.APIPort &&
		pin(now.SSHHostKey, then.SSHHostKey) && pin(now.TLSCert, then.TLSCert)
}

// account: the user of the run as stored now, with the role and sites of now.
// Deleted, or no longer allowed to run commands: why the run ends here. So
// does an account that cannot be read: nothing more is sent on a guess.
func (r *Runner) account(ctx context.Context, u *auth.User) (*auth.User, string) {
	if r.User == nil {
		return u, ""
	}
	cur, err := r.User(ctx, u.ID)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return u, "the account " + u.Username + " was deleted during the run"
	case err != nil:
		return u, "the account " + u.Username + " could not be read again: " + err.Error()
	case !cur.AtLeast("operator"):
		return u, u.Username + " may no longer run commands"
	}
	return cur, ""
}

// current: the device as stored now, read again just before its turn
// (REVIEW R11) — the targets of a run are only what was confirmed at its
// start. Paused, disabled, deleted, no longer visible to the user, its
// identity in question, or not readable at all: why nothing goes to it.
// Otherwise the target with its address and accounts as they are now.
func (r *Runner) current(ctx context.Context, u *auth.User, t fleet.Target) (fleet.Target, string) {
	d, err := r.Store.GetDevice(ctx, u, t.ID)
	if err != nil {
		var fe *fleet.Error
		if errors.As(err, &fe) {
			return t, "the device was deleted, or is no longer visible to " + u.Username
		}
		return t, "the device could not be read again: " + err.Error()
	}
	if why := poller.Refusal(d, r.Live); why != "" {
		return t, why
	}
	return fleet.TargetOf(d), ""
}

// logDetail: what the activity log says about a run. Every admin reads the
// log, scoped or not, so a command's text never goes there — it may carry a
// password (/user set … password=…) and its output is private to the one who
// ran it (ADR-0005 §7, REVIEW R12): the text stays in the run's history. An
// upgrade's first line is Mayak's own words.
func logDetail(job Job) string {
	if job.Kind == "upgrade" {
		return firstLine(job.Command) + asNote(job.As)
	}
	lines := strings.Count(strings.TrimSpace(job.Command), "\n") + 1
	return fmt.Sprintf("a command of %d line(s), kept with the run only", lines) + asNote(job.As)
}

func firstLine(s string) string {
	for i, c := range s {
		if c == '\n' || c == '\r' {
			return s[:i] + " …"
		}
	}
	if len(s) > 200 {
		return s[:200] + "…"
	}
	return s
}

func asNote(c poller.Cred) string {
	if c.Username == "" {
		return ""
	}
	return " (as " + c.Username + ")"
}

// ErrNotAllowed lists the devices a run was refused for.
var ErrNotAllowed = errors.New("some devices cannot take commands")
