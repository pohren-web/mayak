package ops

// RouterOS upgrades (SPEC M6.7, M6.11, ADR-0005): one router after another,
// to the latest version of its channel, never down. For each router: a
// configuration backup first (no backup, no upgrade); device-mode must allow
// the version; the router itself must name the same latest version and still
// run the version the plan starts from; then install (the router downloads
// the packages and reboots); then it must come back running the new version
// — a router that does not come back stops the whole run at once.

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"mayak/internal/fleet"
	"mayak/internal/poller"
	"mayak/internal/routeros"
)

// UpgradePlan of one router: from the installed version to the latest of
// its channel, as known when the run was confirmed.
type UpgradePlan struct {
	From, To, Channel string
}

// UpgradeTiming: how the return after the reboot is awaited.
type UpgradeTiming struct {
	First time.Duration // before the first look (download and reboot take a while)
	Every time.Duration // between looks
	Max   time.Duration // no new version by then: the run stops
}

// Upgrader makes the step of an upgrade run.
type Upgrader struct {
	Exec   poller.Executor
	Backup func(ctx context.Context, t fleet.Target) (string, error) // a complete backup, or why not
	Timing UpgradeTiming
}

// installCommand: over REST the install is handed to the router as a job of
// its own. RouterOS answers a REST request for 60 seconds at most, and since
// 7.25 it ends the command then: a download over a slow line would never be
// finished (queue 78). Five seconds later the router says how it goes.
func installCommand(method string) string {
	if method != "rest" {
		return "/system package update install"
	}
	return ":execute \"/system package update install\"\n:delay 5s\n/system package update print"
}

// Step for these plans (device id -> plan), run as `as`.
func (u Upgrader) Step(as poller.Cred, plans map[int64]UpgradePlan) Step {
	return func(ctx context.Context, t fleet.Target) (string, error, string) {
		p, ok := plans[t.ID]
		if !ok {
			return "", errors.New("no upgrade plan for this device"), ""
		}
		var log strings.Builder
		say := func(format string, a ...any) { fmt.Fprintf(&log, format+"\n", a...) }
		say("RouterOS %s → %s (%s)", p.From, p.To, p.Channel)
		if routeros.CompareVersions(p.To, p.From) <= 0 { // checked when the run was made; never down, whatever happens
			return log.String(), fmt.Errorf("%s is not newer than %s: never a downgrade", p.To, p.From), ""
		}

		// 1. a backup to go back to
		summary, err := u.Backup(ctx, t)
		if err != nil {
			return log.String(), fmt.Errorf("no backup, so no upgrade: %w", err), ""
		}
		say("backup: %s", summary)

		// 2. device-mode must allow the version (RouterOS 7.17+ refuses otherwise)
		if out, err := u.Exec.Exec(ctx, t, as, ":put [/system device-mode get allowed-versions]"); err == nil {
			allowed := strings.TrimSpace(out)
			if !routeros.Allowed(allowed, p.To) {
				return log.String(), fmt.Errorf("device-mode allows %s only: not %s", allowed, p.To), ""
			}
			if allowed != "" {
				say("device-mode allows %s", allowed)
			}
		} else if !isCommandError(err) {
			return log.String(), err, ""
		} // an older RouterOS without the setting: nothing to respect

		// 3. the router's own view must match the plan
		out, err := u.Exec.Exec(ctx, t, as, "/system package update check-for-updates")
		if err != nil {
			return log.String(), fmt.Errorf("update check: %w", err), ""
		}
		chk := routeros.UpdateCheckFromText(out)
		switch {
		case chk.Installed != p.From:
			return log.String(), fmt.Errorf("the router runs %s now, not %s: check the upgrades page again", chk.Installed, p.From), ""
		case chk.Latest != p.To:
			return log.String(), fmt.Errorf("the router's %s channel offers %q, not %s: check for new versions again", chk.Channel, chk.Latest, p.To), ""
		}
		say("the router offers %s (%s): %s", chk.Latest, chk.Channel, chk.Status)

		// 4. install: the router downloads the packages and reboots. The
		// backup and the checks took their time: is it still wanted?
		t, why := still(ctx, t)
		if why != "" {
			return log.String(), fmt.Errorf("not installed: %s", why), why
		}
		out, err = u.Exec.Exec(ctx, t, as, installCommand(t.Method))
		switch {
		case errors.Is(err, poller.ErrLost):
			say("install: the connection closed — downloading and rebooting")
		case err != nil:
			return log.String(), fmt.Errorf("install: %w", err), ""
		default:
			// the command ended without the reboot closing the connection: the
			// status says whether it is on its way or gave up (no download)
			s := routeros.UpdateCheckFromText(out).Status
			if strings.HasPrefix(strings.ToUpper(s), "ERROR") || strings.Contains(s, "up to date") {
				return log.String(), fmt.Errorf("install: %s", s), ""
			}
			if s != "" {
				say("install: %s", s)
			}
		}
		started := time.Now()

		// 5. back, running the new version
		wait := u.Timing.First
		last := ""
		for {
			select {
			case <-ctx.Done():
				return log.String(), fmt.Errorf("no answer with %s in time (%s)", p.To, lastSeen(last)), t.Name + " did not come back with the new version"
			case <-time.After(wait):
			}
			wait = u.Timing.Every
			out, err := u.Exec.Exec(ctx, t, as, `:put [/system resource get version]`)
			if ns := (*poller.NotSentError)(nil); errors.As(err, &ns) && ns.Reason == poller.NotMarked { // the mark taken off meanwhile (queue 138)
				return log.String(), fmt.Errorf("the install was sent, its result was not read: %s", ns.Reason), "writing to " + t.Name + " was forbidden during its upgrade"
			}
			if err == nil {
				v, _ := routeros.SplitVersion(strings.TrimSpace(out))
				last = v
				if v == p.From && t.Method == "rest" { // the job is on its own: only its status says that it gave up
					if out, err := u.Exec.Exec(ctx, t, as, "/system package update print"); err == nil {
						if s := routeros.UpdateCheckFromText(out).Status; strings.HasPrefix(strings.ToUpper(s), "ERROR") {
							return log.String(), fmt.Errorf("install: %s", s), ""
						}
					}
				}
				if v == p.To {
					say("back after %s, running %s", time.Since(started).Round(time.Second), v)
					return log.String(), nil, ""
				}
			}
			if time.Since(started) > u.Timing.Max {
				return log.String(), fmt.Errorf("not running %s %s after the install (%s)", p.To, u.Timing.Max, lastSeen(last)),
					t.Name + " did not come back with the new version"
			}
		}
	}
}

func lastSeen(v string) string {
	if v == "" {
		return "no answer"
	}
	return "it answers with " + v
}

func isCommandError(err error) bool {
	var ce *poller.CommandError
	return errors.As(err, &ce)
}
