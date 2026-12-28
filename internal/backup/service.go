package backup

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"mayak/internal/fleet"
	"mayak/internal/guard"
	"mayak/internal/logrules"
	"mayak/internal/poller"
)

// Service runs scheduled and on-demand backups.
type Service struct {
	Store     *fleet.Store
	Exporter  poller.Exporter
	Live      bool
	MirrorDir string      // DATA_DIR/exports
	Mirror    func() bool // Settings page: keep a copy of every latest export as a file (M7.8)
	Timeout   time.Duration
	// OnResult hears how each backup went (webhooks, SPEC M10); not a busy device
	OnResult func(deviceID int64, trigger string, stored, complete bool, problem string, err error)

	// OnChange hears of a stored complete backup that differs from the
	// complete one before (webhook backup.changed, queue 53)
	OnChange func(deviceID int64, trigger string, c Change)

	running sync.Map // device id -> struct{}: one export at a time per device
	sem     chan struct{}
	once    sync.Once
}

const concurrent = 2 // exports at a time: gentle on routers and links

// ErrBusy: a backup of this device is already running.
var ErrBusy = errors.New("a backup of this device is already running")

func (s *Service) init() {
	s.once.Do(func() {
		s.sem = make(chan struct{}, concurrent)
		if s.Timeout == 0 {
			s.Timeout = 3 * time.Minute
		}
	})
}

// LastSlot: the latest scheduled time at or before now. Slots are
// start_minute after 00:00 UTC plus whole intervals (daily at the same time
// for 24 h; every 12 h from the start time; ...).
func LastSlot(now time.Time, sc fleet.Schedule) time.Time {
	iv := time.Duration(sc.IntervalHours) * time.Hour
	anchor := time.Unix(0, 0).UTC().Add(time.Duration(sc.StartMinute) * time.Minute)
	return anchor.Add(now.Sub(anchor) / iv * iv)
}

// retryAfter: a scheduled backup that failed is tried again this long after
// its slot, three times at most, so that a router that was away for an hour is
// not without a copy for a whole day (audit D37).
var retryAfter = []time.Duration{30 * time.Minute, 2 * time.Hour, 6 * time.Hour}

// afterReturn: and this long after a router that had not answered answers
// again (queue 89), whatever became of the tries above: a site that is
// switched off for the night is away at every one of them. The later two are
// for a router that polls well before it lets anybody export.
var afterReturn = []time.Duration{0, 10 * time.Minute, time.Hour}

// between: a router that comes and goes gets no more tries than one in this time.
const between = 10 * time.Minute

// due: is it time for a backup, given the latest attempt (seen: there was
// one) and when the router last came back (0: it did not, or is away now)?
// retry: the slot was tried and failed, this is another try.
func due(now time.Time, sc fleet.Schedule, last fleet.BackupAttempt, seen bool, back int64) (run, retry bool) {
	slot := LastSlot(now, sc)
	if !seen || last.At < slot.UnixMilli() {
		return true, false
	}
	if !last.Failed {
		return false, false
	}
	passed := func(from time.Time, steps []time.Duration) bool { // since the last try
		for _, d := range steps {
			if at := from.Add(d); last.At < at.UnixMilli() && !now.Before(at) {
				return true
			}
		}
		return false
	}
	if passed(slot, retryAfter) {
		return true, true
	}
	if back > 0 && now.Sub(time.UnixMilli(last.At)) >= between && passed(time.UnixMilli(back), afterReturn) {
		return true, true
	}
	return false, false
}

// triggerRetry: another try of a failed scheduled backup; stored as "schedule".
const triggerRetry = "retry"

// Health of one device (M7.5): excluded (disabled or SNMP only), none (no
// complete backup), incomplete (the latest is), unscheduled, overdue (two
// slots missed), ok.
func Health(r fleet.BackupRow, sc fleet.Schedule, scheduled bool, now time.Time) string {
	switch {
	case !r.Enabled || r.Method == "snmp":
		return "excluded"
	case r.LastGood == nil:
		return "none"
	case r.Latest != nil && !r.Latest.Complete:
		return "incomplete"
	case !scheduled || sc.IntervalHours == 0:
		return "unscheduled"
	case *r.LastGood < LastSlot(now, sc).Add(-time.Duration(sc.IntervalHours)*time.Hour).UnixMilli():
		return "overdue"
	}
	return "ok"
}

// Run starts due backups every minute until ctx ends.
func (s *Service) Run(ctx context.Context) {
	s.init()
	var wg sync.WaitGroup
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		guard.Do("backups: schedule", func() { s.startDue(ctx, &wg) })
		select {
		case <-ctx.Done():
			wg.Wait()
			return
		case <-tick.C:
		}
	}
}

func (s *Service) startDue(ctx context.Context, wg *sync.WaitGroup) {
	targets, err := s.Store.PollTargets(ctx) // enabled devices
	if err != nil {
		slog.Warn("backups: devices not read", "err", err)
		return
	}
	set, err := s.Store.ScheduleSet(ctx)
	if err != nil {
		slog.Warn("backups: schedules not read", "err", err)
		return
	}
	attempts, err := s.Store.BackupAttempts(ctx)
	if err != nil {
		slog.Warn("backups: state not read", "err", err)
		return
	}
	back, err := s.cameBack(ctx, attempts)
	if err != nil { // the other tries go on without it
		slog.Warn("backups: outages not read", "err", err)
	}
	now := time.Now()
	for _, t := range targets {
		if t.Method == "snmp" || (s.Live && poller.IsDemo(t)) {
			continue
		}
		sc, ok := set.For(t.ID, t.SiteID)
		if !ok || sc.IntervalHours <= 0 {
			continue
		}
		last, seen := attempts[t.ID]
		returned := back[t.ID]
		if t.Status != "online" {
			returned = 0
		}
		run, retry := due(now, sc, last, seen, returned)
		if !run {
			continue
		}
		trigger := "schedule"
		if retry {
			trigger = triggerRetry
		}
		if _, busy := s.running.Load(t.ID); busy {
			continue
		}
		wg.Add(1)
		guard.Go("backup", func() {
			defer wg.Done()
			if _, err := s.backup(ctx, t, trigger, &sc); err != nil && !errors.Is(err, ErrBusy) {
				slog.Info("backup failed", "device", t.Name, "err", err)
			}
		})
	}
}

// cameBack: device id -> when it last came back, for the routers whose latest
// attempt failed; nothing is read when there is none.
func (s *Service) cameBack(ctx context.Context, attempts map[int64]fleet.BackupAttempt) (map[int64]int64, error) {
	oldest := int64(0)
	for _, a := range attempts {
		if a.Failed && (oldest == 0 || a.At < oldest) {
			oldest = a.At
		}
	}
	if oldest == 0 {
		return nil, nil
	}
	return s.Store.CameBack(ctx, oldest-afterReturn[len(afterReturn)-1].Milliseconds())
}

// Result of one backup.
type Result struct {
	BackupID int64  `json:"backupId"`
	Stored   bool   `json:"stored"` // false: identical to the latest, only its time refreshed
	Complete bool   `json:"complete"`
	Problem  string `json:"problem,omitempty"`
}

// BeforeUpgrade takes the backup an upgrade starts from (SPEC M6.7): a
// short summary when it is complete, else an error — no backup, no upgrade.
func (s *Service) BeforeUpgrade(ctx context.Context, t fleet.Target) (string, error) {
	s.init()
	set, err := s.Store.ScheduleSet(ctx)
	if err != nil {
		return "", err
	}
	var sc *fleet.Schedule
	if x, ok := set.For(t.ID, t.SiteID); ok && x.IntervalHours > 0 {
		sc = &x
	}
	res, err := s.backup(ctx, t, "upgrade", sc)
	switch {
	case err != nil:
		return "", err
	case !res.Complete:
		return "", fmt.Errorf("the export is incomplete: %s", res.Problem)
	case !res.Stored:
		return fmt.Sprintf("backup %d (complete; the configuration is unchanged since it)", res.BackupID), nil
	}
	return fmt.Sprintf("backup %d (complete)", res.BackupID), nil
}

// Now takes a backup of one device at once (Backups page, device page).
func (s *Service) Now(ctx context.Context, t fleet.Target) (Result, error) {
	s.init()
	set, err := s.Store.ScheduleSet(ctx)
	if err != nil {
		return Result{}, err
	}
	var sc *fleet.Schedule
	if x, ok := set.For(t.ID, t.SiteID); ok && x.IntervalHours > 0 {
		sc = &x
	}
	return s.backup(ctx, t, "manual", sc)
}

func (s *Service) backup(ctx context.Context, t fleet.Target, trigger string, sc *fleet.Schedule) (Result, error) {
	s.init()
	if _, busy := s.running.LoadOrStore(t.ID, struct{}{}); busy {
		return Result{}, ErrBusy
	}
	defer s.running.Delete(t.ID)
	select {
	case s.sem <- struct{}{}:
	case <-ctx.Done():
		return Result{}, ctx.Err()
	}
	defer func() { <-s.sem }()

	retry := trigger == triggerRetry
	if retry {
		trigger = "schedule"
	}
	var res Result
	err := guard.Err(fmt.Sprintf("backup of device %d", t.ID), func() (err error) {
		res, err = s.export(ctx, t, trigger, sc)
		return err
	})
	if p := (*guard.Panic)(nil); errors.As(err, &p) { // an attempt like any other: shown, and tried again at the next slot
		s.Store.SetBackupAttempt(ctx, t.ID, time.Now(), err.Error())
	}
	// a retry that fails too is no news: the first failure was told
	if s.OnResult != nil && ctx.Err() == nil && !(retry && err != nil) {
		s.OnResult(t.ID, trigger, res.Stored, res.Complete, res.Problem, err)
	}
	return res, err
}

func (s *Service) export(ctx context.Context, t fleet.Target, trigger string, sc *fleet.Schedule) (Result, error) {
	started := time.Now()
	ectx, cancel := context.WithTimeout(ctx, s.Timeout)
	text, err := s.Exporter.Export(ectx, t)
	cancel()
	if err != nil {
		s.Store.SetBackupAttempt(ctx, t.ID, started, err.Error())
		return Result{}, err
	}
	info := Analyze(text)
	id, stored, err := s.Store.SaveBackup(ctx, fleet.NewBackup{DeviceID: t.ID, Text: text, RouterOS: info.RouterOS, Problem: info.Problem,
		SHA256: info.SHA256, Size: info.Size, Complete: info.Complete, Trigger: trigger, At: started})
	if err != nil {
		s.Store.SetBackupAttempt(ctx, t.ID, started, "not stored: "+err.Error())
		return Result{}, err
	}
	msg := ""
	if !info.Complete {
		msg = "incomplete export: " + info.Problem
	}
	s.Store.SetBackupAttempt(ctx, t.ID, started, msg)
	if stored && info.Complete && s.OnChange != nil { // before the retention, which may remove the one before
		guard.Do("backups: comparison", func() { s.compare(ctx, t.ID, id, trigger, text, started) })
	}
	if sc != nil { // retention: never for unscheduled devices (M7.4)
		if _, err := s.Store.PruneBackups(ctx, t.ID, sc.KeepCount, sc.KeepDays, time.Now()); err != nil {
			slog.Warn("backups: pruning failed", "device", t.Name, "err", err)
		}
	}
	if info.Complete && s.Mirror != nil && s.Mirror() {
		s.mirror(ctx, t, text)
	}
	return Result{BackupID: id, Stored: stored, Complete: info.Complete, Problem: info.Problem}, nil
}

// Change: how a backup differs from the complete one before it; lines that
// are comments of the export (the version, the model) are not counted.
type Change struct {
	Added, Removed       int
	BackupID, PreviousID int64
	Since                time.Time          // when the router last had the configuration before
	By                   []logrules.Changer // who, by the router's own log (queue 60)
	Logged               bool               // whether the router sent any log in that time
	Notable              []Notable          // what of it matters for the protection (queue 165)
}

func (s *Service) compare(ctx context.Context, deviceID, id int64, trigger, text string, at time.Time) {
	prev, before, err := s.Store.CompleteBefore(ctx, deviceID, id)
	if err != nil {
		slog.Warn("backups: the backup before was not read", "err", err)
		return
	}
	if prev == nil {
		return // the first one
	}
	c := Change{BackupID: id, PreviousID: prev.ID, Since: time.UnixMilli(prev.CheckedAt)}
	for _, l := range Diff(before, text) {
		if strings.HasPrefix(l.Text, "#") {
			continue
		}
		switch l.Op {
		case "+":
			c.Added++
		case "-":
			c.Removed++
		}
	}
	if c.Added+c.Removed > 0 {
		if c.By, c.Logged, err = s.Store.ChangedBy(ctx, deviceID, c.Since, at); err != nil {
			slog.Warn("backups: the log of the router was not read", "err", err)
		}
		c.Notable = NotableChanges(before, text)
		if err := s.Store.AddNotable(ctx, deviceID, id, prev.ID, c.Notable); err != nil {
			slog.Warn("backups: important changes were not stored", "err", err)
		}
		s.OnChange(deviceID, trigger, c)
	}
}

// SafeFile keeps a site or device name usable as a file name on every OS.
func SafeFile(s string) string { return safeName(s) }

func safeName(s string) string {
	s = strings.Map(func(r rune) rune {
		if strings.ContainsRune(`<>:"/\|?*`, r) || r < 32 {
			return '_'
		}
		return r
	}, strings.TrimSpace(s))
	s = strings.Trim(s, ". ")
	if s == "" {
		return "_"
	}
	return s
}

// SiteFolder: the folder of a device in the mirror and the ZIP (M7.7, M7.8).
func SiteFolder(site *string) string {
	if site == nil {
		return "_unassigned"
	}
	return safeName(*site)
}

// FileNames: "<site>/<device>" of each device, for the mirror and the ZIP.
// Devices whose names come to the same file - the same name twice on a site,
// or names that differ only in case or in characters a file cannot have - all
// get their number: "<site>/<device>_id12". Else one's backup would take the
// place of the other's (audit D14).
func FileNames(list []fleet.DeviceName) map[int64]string {
	name := func(d fleet.DeviceName) string { return SiteFolder(d.Site) + "/" + safeName(d.Name) }
	count := map[string]int{}
	for _, d := range list {
		count[strings.ToLower(name(d))]++
	}
	out := make(map[int64]string, len(list))
	for _, d := range list {
		n := name(d)
		if count[strings.ToLower(n)] > 1 {
			for count[strings.ToLower(n)] > 0 { // nor the name of a third device
				n += fmt.Sprintf("_id%d", d.ID)
			}
		}
		out[d.ID] = n
	}
	return out
}

// mirror writes data/exports/<site>/<device>.rsc (git-friendly: the same
// file overwritten); a failure only logs, and nothing is ever deleted.
func (s *Service) mirror(ctx context.Context, t fleet.Target, text string) {
	names, err := s.Store.DeviceNames(ctx)
	if err != nil {
		slog.Warn("backups: mirror file name", "err", err)
		return
	}
	name, ok := FileNames(names)[t.ID]
	if !ok {
		return // deleted meanwhile
	}
	path := filepath.Join(s.MirrorDir, filepath.FromSlash(name)+".rsc")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		slog.Warn("backups: mirror folder", "err", err)
		return
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(text), 0o600); err != nil {
		slog.Warn("backups: mirror file", "err", err)
		return
	}
	if err := os.Rename(tmp, path); err != nil {
		slog.Warn("backups: mirror file", "err", err)
	}
}

// Recheck re-runs the completeness check over every stored backup once per
// program version (M7.2: "existing backups re-checked on upgrade").
func (s *Service) Recheck(ctx context.Context, version string) {
	const key = "backups.checked_version"
	if s.Store.Setting(ctx, key) == version {
		return
	}
	n, err := s.Store.RecheckBackups(ctx, func(text string) (bool, string, string) {
		i := Analyze(text)
		return i.Complete, i.Problem, i.RouterOS
	})
	if err != nil {
		slog.Warn("backups: re-check failed", "err", err)
		return
	}
	if n > 0 {
		slog.Info("backups re-checked for this version", "backups", n, "version", version)
	}
	s.Store.SetSetting(ctx, key, version)
}
