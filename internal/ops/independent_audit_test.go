package ops

// The findings of the independent audit of the router writes
// (the review of 2026-12-22): each test failed on 0.7.50.

import (
	"context"
	"strings"
	"testing"
	"time"

	"mayak/internal/fleet"
	"mayak/internal/poller"
)

// Something happens while the backup before an upgrade is taken (minutes on a
// real router): the install must not follow.
func TestAuditUpgradeGoesOnAfter(t *testing.T) {
	ctx := context.Background()
	for name, act := range map[string]func(r *Runner, st *fleet.Store, run, dev int64){
		"emergency stop":  func(r *Runner, _ *fleet.Store, run, _ int64) { r.Halt(run, "root") },
		"server stopping": func(r *Runner, _ *fleet.Store, _, _ int64) { r.Close() },
		"device disabled": func(_ *Runner, st *fleet.Store, _, dev int64) {
			st.DB.Exec("UPDATE devices SET enabled=0 WHERE id=?", dev)
		},
		"account deleted": func(_ *Runner, st *fleet.Store, _, _ int64) { st.DB.Exec("DELETE FROM users") },
		"role taken away": func(_ *Runner, st *fleet.Store, _, _ int64) { st.DB.Exec("UPDATE users SET role='viewer'") },
	} {
		t.Run(name, func(t *testing.T) {
			st, a, u, targets := opsFixture(t)
			f := &fakeRouter{installed: "7.23.5", latest: "7.24.4", versions: []string{"7.24.4"}}
			r := &Runner{Store: st, User: a.UserByID, Exec: f}
			started := make(chan int64, 1)
			up := Upgrader{Exec: f, Timing: fast, Backup: func(context.Context, fleet.Target) (string, error) {
				act(r, st, <-started, targets[0].ID)
				return "backup 7 (complete)", nil
			}}
			id, err := r.StartJob(ctx, u, Job{Kind: "upgrade", Command: "x", Safety: Safety{StopAfter: 1}, Timeout: time.Minute,
				Step: up.Step(poller.Cred{}, map[int64]UpgradePlan{targets[0].ID: plan})}, targets[:1])
			if err != nil {
				t.Fatal(err)
			}
			started <- id
			r.Wait()
			if f.installCalled() {
				run, _ := st.RunByID(ctx, id)
				t.Errorf("the install was sent after it; the run: %s, ok %d", run.Status, run.OK)
			}
		})
	}
}

// The command ran on the router; its result cannot be stored (a full disk, a
// locked database). The history must not say it was never sent.
func TestAuditSentIsNotHeld(t *testing.T) {
	ctx := context.Background()
	st, a, u, targets := opsFixture(t)
	if _, err := st.DB.Exec(`CREATE TRIGGER broken BEFORE UPDATE ON command_results WHEN NEW.status IN ('ok','failed') AND NEW.seq=0
		BEGIN SELECT RAISE(ABORT, 'disk is full'); END`); err != nil {
		t.Fatal(err)
	}
	var sent []string
	r := &Runner{Store: st, User: a.UserByID, Exec: execFunc(func(n string) { sent = append(sent, n) })}
	id, err := r.Start(ctx, u, "/system identity set name=x", poller.Cred{}, Safety{StopAfter: 1}, targets)
	if err != nil {
		t.Fatal(err)
	}
	r.Wait()
	run, results, err := st.RunOf(ctx, u.ID, id)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range results {
		t.Logf("%s: %s", x.DeviceName, x.Status)
	}
	if results[0].Status == "held" {
		t.Errorf("sent to %v, but %s reads as held (= never sent); run %s: ok %d, failed %d, held %d", sent, results[0].DeviceName, run.Status, run.OK, run.Failed, run.Held)
	}
}

// A run cut by a crash: the counts of the run add up, and the activity log
// tells how it ended.
func TestAuditInterruptedRun(t *testing.T) {
	ctx := context.Background()
	st, _, u, targets := opsFixture(t)
	id, err := st.CreateRun(ctx, fleet.RunSpec{Kind: "commands", UserID: u.ID, Username: "ops", Command: "x", StopAfter: 1}, targets)
	if err != nil {
		t.Fatal(err)
	}
	st.StartResult(ctx, id, 0)
	st.FinishResult(ctx, id, 0, "ok", "", "")
	st.StartResult(ctx, id, 1) // … and the process ends here
	if _, err := st.InterruptRuns(ctx); err != nil {
		t.Fatal(err)
	}
	run, _ := st.RunByID(ctx, id)
	if run.OK+run.Failed+run.Held != run.Total {
		t.Errorf("total %d, but ok %d + failed %d + held %d", run.Total, run.OK, run.Failed, run.Held)
	}
	var n int
	st.DB.QueryRow("SELECT COUNT(*) FROM activity WHERE action LIKE 'command-run%'").Scan(&n)
	if n == 0 {
		t.Error("nothing in the activity log about the interrupted run")
	}
}

// The hint about dangerous commands knows the usual ways to write them.
func TestAuditWarnings(t *testing.T) {
	for _, c := range []string{
		`/ip service set [find] disabled=yes`,
		`/ip/service/disable [find name~"s"]`,
		`/system/shutdown`,
		`/system reset-configuration no-defaults=yes`,
		`/user remove [find name=mayak]`,
		`/user disable mayak`,
		`/interface disable ether1`,
		`/ip firewall filter add chain=input action=drop`,
		`/ip firewall raw add chain=prerouting action=drop`,
		`/ip address remove [find]`,
		`/ip route remove [find]`,
		`/import x.rsc`,
		`/tool fetch url=http://192.0.2.1/x`,
	} {
		if len(Warnings(c)) == 0 {
			t.Errorf("no warning for %s", c)
		}
	}
}

// Over REST the install is a job of the router's own: a request is cut after
// 60 seconds, and RouterOS 7.25 ends its command with it.
func TestInstallOverRESTIsAJob(t *testing.T) {
	if c := installCommand("ssh"); c != "/system package update install" {
		t.Errorf("ssh: %q", c)
	}
	if c := installCommand("rest"); !strings.HasPrefix(c, `:execute "/system package update install"`) {
		t.Errorf("rest: %q", c)
	}
}

// Before the install the router is read again: another address or key ends
// the upgrade, a key learned meanwhile (the backup of a REST router is its
// first SSH login) does not.
func TestSameRouter(t *testing.T) {
	then := fleet.Target{Host: "192.0.2.1", Method: "rest", TLSCert: "a"}
	learned, moved, other := then, then, then
	learned.SSHHostKey, moved.Host, other.TLSCert = "k", "192.0.2.2", "b"
	if !sameRouter(then, then) || !sameRouter(learned, then) {
		t.Error("the same router is refused")
	}
	if sameRouter(moved, then) || sameRouter(other, then) || sameRouter(then, learned) {
		t.Error("another router is taken for the same")
	}
}
