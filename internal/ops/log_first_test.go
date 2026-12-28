package ops

import (
	"context"
	"testing"

	"mayak/internal/poller"
)

// Write-path audit A2: the activity log takes no entry (a full disk): a run
// must not begin, as an action of the device's page does not (I6). Its routers
// and its user are free again, and the history does not show it as going on.
func TestNoRunWithoutItsLogEntry(t *testing.T) {
	ctx := context.Background()
	st, a, u, targets := opsFixture(t)
	if _, err := st.DB.Exec("CREATE TRIGGER broken BEFORE INSERT ON activity BEGIN SELECT RAISE(ABORT, 'disk is full'); END"); err != nil {
		t.Fatal(err)
	}
	var sent []string
	r := &Runner{Store: st, User: a.UserByID, Exec: execFunc(func(n string) { sent = append(sent, n) })}
	id, err := r.Start(ctx, u, "/system identity set name=x", poller.Cred{}, Safety{StopAfter: 1}, targets)
	r.Wait()
	if err == nil || len(sent) != 0 {
		t.Fatalf("run %d, %v: sent to %v without an entry in the activity log", id, err, sent)
	}
	if r.Busy(u.ID) || r.InRun(targets[0].ID) {
		t.Fatal("the routers or the user are still held")
	}
	var going int
	if err := st.DB.QueryRow("SELECT COUNT(*) FROM command_runs WHERE status='running'").Scan(&going); err != nil || going != 0 {
		t.Fatalf("%d runs read as going on, %v", going, err)
	}
	if _, err := st.DB.Exec("DROP TRIGGER broken"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Start(ctx, u, ":put ok", poller.Cred{}, Safety{StopAfter: 1}, targets[:1]); err != nil {
		t.Fatal(err)
	}
	r.Wait()
	if len(sent) != 1 {
		t.Fatalf("sent %v", sent)
	}
}
