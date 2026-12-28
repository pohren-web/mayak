package ops

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"mayak/internal/auth"
	"mayak/internal/fleet"
	"mayak/internal/poller"
	"mayak/internal/secret"
	"mayak/internal/store"
)

type execFunc func(name string)

func (f execFunc) Exec(_ context.Context, t fleet.Target, _ poller.Cred, _ string) (string, error) {
	f(t.Name)
	return "done", nil
}

func opsFixture(t *testing.T) (*fleet.Store, *auth.Service, *auth.User, []fleet.Target) {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "mayak.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	box, _ := secret.New(make([]byte, 32))
	st := &fleet.Store{DB: db, Box: box, DefaultSSHPort: 22, DefaultAPIPort: 443}
	res, err := db.Exec("INSERT INTO users (username, password_hash, role, scope_mode) VALUES ('ops', 'x', 'operator', 'all')")
	if err != nil {
		t.Fatal(err)
	}
	uid, _ := res.LastInsertId()
	a := &auth.Service{DB: db}
	u, err := a.UserByID(context.Background(), uid)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO sites (id, name) VALUES (1, 'a')"); err != nil {
		t.Fatal(err)
	}
	var targets []fleet.Target
	for _, name := range []string{"gw-a", "gw-b", "gw-c"} {
		host, user, pw := "198.18.0.1", "ops", "x"
		id, err := st.CreateDevice(context.Background(), fleet.DeviceInput{Name: &name, Host: &host, Username: &user, Password: &pw})
		if err != nil {
			t.Fatal(err)
		}
		db.Exec("UPDATE devices SET site_id=1, write_allowed=1 WHERE id=?", id)
		d, err := st.GetDevice(context.Background(), nil, id)
		if err != nil {
			t.Fatal(err)
		}
		targets = append(targets, fleet.TargetOf(d))
	}
	return st, a, u, targets
}

// Audit D33: the account is deleted, or loses its role, while its run goes on:
// the routers not reached yet get nothing.
func TestRunEndsWithItsAccount(t *testing.T) {
	for change, why := range map[string]string{
		"DELETE FROM users WHERE username='ops'":               "was deleted",
		"UPDATE users SET role='viewer' WHERE username='ops'":  "may no longer run commands",
		"UPDATE users SET role='operator' WHERE username='no'": "",
	} {
		st, a, u, targets := opsFixture(t)
		var sent []string
		r := &Runner{Store: st, User: a.UserByID, Exec: execFunc(func(name string) {
			sent = append(sent, name)
			if _, err := st.DB.Exec(change); err != nil {
				t.Error(err)
			}
		})}
		id, err := r.Start(context.Background(), u, ":put ok", poller.Cred{}, Safety{StopAfter: 3}, targets)
		if err != nil {
			t.Fatal(err)
		}
		r.Wait()
		run, err := st.RunByID(context.Background(), id)
		if err != nil {
			t.Fatal(err)
		}
		if why == "" {
			if run.Status != "done" || len(sent) != 3 {
				t.Errorf("nothing changed: %+v %v", run, sent)
			}
			continue
		}
		if run.Status != "stopped" || run.StopReason == nil || !strings.Contains(*run.StopReason, why) || len(sent) != 1 || run.Held != 2 {
			t.Errorf("%s: %+v, sent %v", why, run, sent)
		}
	}
}

// Audit D34, D35: a schedule whose author is deleted ends with its run; an
// error of the database is not "the user no longer exists".
func TestScheduleWithoutItsAuthor(t *testing.T) {
	st, a, u, targets := opsFixture(t)
	ctx := context.Background()
	r := &Runner{Store: st, User: a.UserByID, Exec: execFunc(func(string) {})}
	broken := errors.New("database is locked")
	s := &Scheduler{Store: st, Runner: r, User: func(context.Context, int64) (*auth.User, error) { return nil, broken }}
	add := func() int64 {
		id, err := st.CreateUpgradeSchedule(ctx, fleet.UpgradeSchedule{UserID: &u.ID, Username: "ops", RunAt: 1, Plan: []fleet.ScheduleItem{{DeviceID: targets[0].ID}}})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	status := func(id int64) (v string) {
		st.DB.QueryRow("SELECT status FROM upgrade_schedules WHERE id=?", id).Scan(&v)
		return v
	}
	id := add()
	s.Tick(ctx)
	if got := status(id); got != "pending" {
		t.Errorf("after an error of the database: %s", got)
	}
	run, err := st.CreateRun(ctx, fleet.RunSpec{Kind: "upgrade", UserID: u.ID, Username: "ops", Command: "x", StopAfter: 1}, targets[:1])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB.Exec("UPDATE upgrade_schedules SET status='running', run_id=? WHERE id=?", run, id); err != nil {
		t.Fatal(err)
	}
	if _, err := a.DB.Exec("DELETE FROM users WHERE id=?", u.ID); err != nil {
		t.Fatal(err)
	}
	s.User = func(context.Context, int64) (*auth.User, error) { return nil, sql.ErrNoRows }
	s.Tick(ctx)
	if got := status(id); got != "running" {
		t.Errorf("while its run goes on: %s", got)
	}
	st.EndRun(ctx, run, "stopped", "the account ops was deleted during the run")
	s.Tick(ctx)
	if got := status(id); got != "stopped" {
		t.Errorf("after its run: %s", got)
	}
	if p, err := st.SchedulesPaused(ctx); err != nil || p.Reason == "" {
		t.Errorf("the others are not paused: %+v %v", p, err)
	}
}
