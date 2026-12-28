package ops

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"mayak/internal/auth"
	"mayak/internal/fleet"
	"mayak/internal/poller"
	"mayak/internal/secret"
	"mayak/internal/store"
)

type brokenExec struct{ sent []string }

func (b *brokenExec) Exec(_ context.Context, t fleet.Target, _ poller.Cred, _ string) (string, error) {
	b.sent = append(b.sent, t.Name)
	if t.Name == "gw-b" {
		var lines []string
		return lines[len(b.sent)], nil // an answer Mayak did not expect
	}
	return "done", nil
}

// Audit D6: an error of the program in the middle of a run leaves no run that
// goes on for ever and no router locked. What reached the router is not
// known, so nothing is sent to the ones after it.
func TestPanicInARun(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "mayak.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	box, _ := secret.New(make([]byte, 32))
	st := &fleet.Store{DB: db, Box: box, DefaultSSHPort: 22, DefaultAPIPort: 443}
	res, err := db.Exec("INSERT INTO users (username, password_hash, role, scope_mode) VALUES ('root', 'x', 'superadmin', 'all')")
	if err != nil {
		t.Fatal(err)
	}
	uid, _ := res.LastInsertId()
	u := &auth.User{ID: uid, Username: "root", Role: "superadmin", AllSites: true}
	ctx := context.Background()
	var targets []fleet.Target
	for _, name := range []string{"gw-a", "gw-b", "gw-c"} {
		host, user, pw := "198.18.0.1", "ops", "x"
		id, err := st.CreateDevice(ctx, fleet.DeviceInput{Name: &name, Host: &host, Username: &user, Password: &pw})
		if err != nil {
			t.Fatal(err)
		}
		st.SetWriteAllowed(ctx, []int64{id}, true)
		d, err := st.GetDevice(ctx, nil, id)
		if err != nil {
			t.Fatal(err)
		}
		targets = append(targets, fleet.TargetOf(d))
	}
	ex := &brokenExec{}
	r := &Runner{Store: st, Exec: ex}
	id, err := r.Start(ctx, u, ":put ok", poller.Cred{}, Safety{StopAfter: 3}, targets)
	if err != nil {
		t.Fatal(err)
	}
	r.Wait()
	run, results, err := st.RunOf(ctx, uid, id)
	if err != nil {
		t.Fatal(err)
	}
	if run.Status != "stopped" || run.StopReason == nil || !strings.Contains(*run.StopReason, "error of Mayak itself on gw-b") {
		t.Errorf("the run: %+v", run)
	}
	var got []string
	for _, x := range results {
		got = append(got, x.DeviceName+"="+x.Status)
	}
	if s := strings.Join(got, " "); s != "gw-a=ok gw-b=failed gw-c=held" {
		t.Errorf("results: %s", s)
	}
	if len(ex.sent) != 2 {
		t.Errorf("sent to %v", ex.sent)
	}
	if r.Busy(uid) || r.InRun(targets[1].ID) {
		t.Error("the run still holds its devices")
	}
}
