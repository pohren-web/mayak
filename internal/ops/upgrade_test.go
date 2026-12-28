package ops

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"mayak/internal/fleet"
	"mayak/internal/poller"
)

// fakeRouter answers the commands of an upgrade like RouterOS 7.24 does.
type fakeRouter struct {
	allowed    string // device-mode allowed-versions
	installed  string
	latest     string
	installErr error
	installOut string   // the install ended without the reboot closing the connection
	versions   []string // answers to the version poll after the install, one per look
	calls      []string
}

func (f *fakeRouter) Exec(_ context.Context, _ fleet.Target, _ poller.Cred, cmd string) (string, error) {
	f.calls = append(f.calls, cmd)
	switch {
	case strings.Contains(cmd, "device-mode"):
		return f.allowed + "\r\n", nil
	case strings.Contains(cmd, "check-for-updates"):
		return "            channel: stable\r\n  installed-version: " + f.installed + "\r\n     latest-version: " + f.latest + "\r\n             status: New version is available\r\n", nil
	case strings.Contains(cmd, "update install"):
		if f.installErr != nil {
			return "", f.installErr
		}
		if f.installOut != "" {
			return f.installOut, nil
		}
		return "", poller.ErrLost
	case strings.Contains(cmd, "resource get version"):
		if len(f.versions) == 0 {
			return "", &poller.NotSentError{Reason: "timeout"}
		}
		v := f.versions[0]
		f.versions = f.versions[1:]
		if v == "" {
			return "", &poller.NotSentError{Reason: "timeout"}
		}
		return v + " (stable)\r\n", nil
	}
	return "", errors.New("unexpected command " + cmd)
}

func (f *fakeRouter) installCalled() bool {
	for _, c := range f.calls {
		if strings.Contains(c, "update install") {
			return true
		}
	}
	return false
}

var fast = UpgradeTiming{First: time.Millisecond, Every: time.Millisecond, Max: 200 * time.Millisecond}

func upgradeOnce(t *testing.T, f *fakeRouter, plan UpgradePlan, backupErr error) (string, error, string) {
	t.Helper()
	u := Upgrader{Exec: f, Timing: fast, Backup: func(context.Context, fleet.Target) (string, error) {
		if backupErr != nil {
			return "", backupErr
		}
		return "backup 7 (complete)", nil
	}}
	return u.Step(poller.Cred{}, map[int64]UpgradePlan{1: plan})(context.Background(), fleet.Target{ID: 1, Name: "r1"})
}

var plan = UpgradePlan{From: "7.23.5", To: "7.24.4", Channel: "stable"}

func TestUpgradeStepSucceeds(t *testing.T) {
	f := &fakeRouter{allowed: "7.13+,6.49.8+", installed: "7.23.5", latest: "7.24.4", versions: []string{"", "7.23.5", "", "7.24.4"}}
	out, err, stop := upgradeOnce(t, f, plan, nil)
	if err != nil || stop != "" {
		t.Fatalf("%v %q\n%s", err, stop, out)
	}
	for _, want := range []string{"backup 7 (complete)", "device-mode allows 7.13+,6.49.8+", "the router offers 7.24.4", "running 7.24.4"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestUpgradeStepRefuses(t *testing.T) {
	for name, c := range map[string]struct {
		f      *fakeRouter
		plan   UpgradePlan
		backup error
		want   string
	}{
		"never down":         {&fakeRouter{installed: "7.24.4", latest: "7.23.7"}, UpgradePlan{From: "7.24.4", To: "7.23.7"}, nil, "never a downgrade"},
		"same version":       {&fakeRouter{installed: "7.24.4", latest: "7.24.4"}, UpgradePlan{From: "7.24.4", To: "7.24.4"}, nil, "never a downgrade"},
		"no backup":          {&fakeRouter{installed: "7.23.5", latest: "7.24.4"}, plan, errors.New("incomplete export"), "no backup, so no upgrade"},
		"device-mode":        {&fakeRouter{allowed: "7.25+", installed: "7.23.5", latest: "7.24.4"}, plan, nil, "device-mode allows 7.25+ only"},
		"router offers else": {&fakeRouter{installed: "7.23.5", latest: "7.24.5"}, plan, nil, `offers "7.24.5", not 7.24.4`},
		"installed changed":  {&fakeRouter{installed: "7.24.1", latest: "7.24.4"}, plan, nil, "runs 7.24.1 now, not 7.23.5"},
		"no download": {&fakeRouter{installed: "7.23.5", latest: "7.24.4",
			installOut: "  installed-version: 7.23.5\r\n     latest-version: 7.24.4\r\n             status: ERROR: could not download the packages\r\n"}, plan, nil, "install: ERROR: could not download"},
		"no permission": {&fakeRouter{installed: "7.23.5", latest: "7.24.4",
			installErr: &poller.CommandError{Line: "not enough permissions (9) (/system/package/update/install; line 1)"}}, plan, nil, "not enough permissions"},
	} {
		out, err, stop := upgradeOnce(t, c.f, c.plan, c.backup)
		if err == nil || !strings.Contains(err.Error(), c.want) || stop != "" {
			t.Errorf("%s: %v %q\n%s", name, err, stop, out)
		}
		if name != "no permission" && name != "no download" && c.f.installCalled() {
			t.Errorf("%s: installed anyway", name)
		}
	}
}

func TestUpgradeStepStopsTheRunWhenTheRouterDoesNotComeBack(t *testing.T) {
	f := &fakeRouter{installed: "7.23.5", latest: "7.24.4"} // no answer ever after the install
	_, err, stop := upgradeOnce(t, f, plan, nil)
	if err == nil || !strings.Contains(err.Error(), "no answer") || stop != "r1 did not come back with the new version" {
		t.Fatalf("%v %q", err, stop)
	}
	f = &fakeRouter{installed: "7.23.5", latest: "7.24.4", versions: []string{"7.23.5", "7.23.5", "7.23.5", "7.23.5", "7.23.5", "7.23.5", "7.23.5", "7.23.5"}}
	for i := 0; i < 500; i++ {
		f.versions = append(f.versions, "7.23.5")
	}
	_, err, stop = upgradeOnce(t, f, plan, nil)
	if err == nil || !strings.Contains(err.Error(), "it answers with 7.23.5") || stop == "" {
		t.Fatalf("still the old version: %v %q", err, stop)
	}
}

// Queue 138: the mark for writing taken off after the install was sent: the
// run ends there and says so, instead of asking for a quarter of an hour.
func TestUpgradeStepWritingForbiddenMeanwhile(t *testing.T) {
	f := &fakeRouter{installed: "7.23.5", latest: "7.24.4", versions: []string{"7.24.4"}}
	u := Upgrader{Timing: fast, Backup: func(context.Context, fleet.Target) (string, error) { return "backup 7 (complete)", nil },
		Exec: poller.Gate{Executor: f, Allowed: func(context.Context, int64) (bool, error) { return !f.installCalled(), nil }}}
	_, err, stop := u.Step(poller.Cred{}, map[int64]UpgradePlan{1: plan})(context.Background(), fleet.Target{ID: 1, Name: "r1"})
	if err == nil || !strings.Contains(err.Error(), "the install was sent, its result was not read") || !strings.Contains(stop, "forbidden") || len(f.versions) != 1 {
		t.Fatalf("%v %q, versions left %d", err, stop, len(f.versions))
	}
}
