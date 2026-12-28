package ops

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"

	"mayak/internal/fleet"
	"mayak/internal/poller"
)

// Writes audit W6 (queue 75): the ways RouterOS 7 lets the same command be
// written are all warned about, and reads are not.
func TestWarningsEveryWayOfWriting(t *testing.T) {
	for cmd, want := range map[string]string{
		"/system/reboot":                                "line 1 reboots",
		"{/system; reboot}":                             "line 1 reboots",
		"/system\nreboot":                               "line 2 reboots",
		"/ip/service/set telnet port=99":                "line 1 changes how the router is reached",
		"/ip service\nset www port=81":                  "line 2 changes how the router is reached",
		"/ip/service\nset www port=81":                  "line 2 changes how the router is reached",
		"/user/set admin group=read":                    "line 1 changes accounts",
		"/user\nset 0 group=read":                       "line 2 changes accounts",
		"/ip/address/remove 0":                          "line 1 removes items",
		"/ip/route/set 0 gateway=192.0.2.1":             "line 1 changes addressing",
		"/interface/disable ether1":                     "line 1 disables something",
		"/interface/bridge/set b vlan-filtering=yes":    "line 1 changes addressing",
		"/interface/bridge/port/add bridge=b":           "line 1 changes addressing",
		"/system/package/downgrade":                     "line 1 changes installed software",
		"/system/routerboard/upgrade":                   "line 1 changes installed software",
		"/system/backup/load name=x":                    "line 1 replaces the whole configuration",
		"/import file-name=x.rsc":                       "line 1 runs every command of a file",
		"/system/device-mode/update mode=home":          "line 1 changes the device mode",
		":if (true) do={ /system/reset-configuration }": "line 1 resets the whole configuration",
		":execute \"/system/reboot\"":                   "line 1 reboots",
	} {
		if got := strings.Join(Warnings(cmd), "\n"); !strings.Contains(got, want) {
			t.Errorf("%q: %q, want %q", cmd, got, want)
		}
	}
	for _, cmd := range []string{"/ip/service/print", "/ip service\nprint", "/user/print", "/ip/address\nprint", "/export file=/flash/remove/x", ":put [/system/identity/get name]",
		"/ip service\n/ip dns set servers=192.0.2.1", "/ip dns set servers=192.0.2.1"} {
		if got := Warnings(cmd); len(got) != 0 {
			t.Errorf("%q warned: %v", cmd, got)
		}
	}
}

// slowExec answers only when let go; it counts what is on one router at once.
type slowExec struct {
	started chan string
	let     chan struct{}
}

func (s slowExec) Exec(_ context.Context, t fleet.Target, _ poller.Cred, _ string) (string, error) {
	s.started <- t.Name
	<-s.let
	return "done", nil
}

// Writes audit W1: an action holds its router from its checks to its end; a
// run does not start on it meanwhile, nor an action on a router in a run.
func TestClaimAndRunsKeepApart(t *testing.T) {
	st, a, u, targets := opsFixture(t)
	x := slowExec{started: make(chan string, 9), let: make(chan struct{})}
	r := &Runner{Store: st, User: a.UserByID, Exec: x}
	done, ok := r.Claim(targets[1].ID)
	if !ok {
		t.Fatal("a free router not given")
	}
	if _, again := r.Claim(targets[1].ID); again {
		t.Fatal("one router given to two actions")
	}
	var busy *DevicesBusyError
	if _, err := r.Start(context.Background(), u, ":put ok", poller.Cred{}, Safety{StopAfter: 1}, targets); !errors.As(err, &busy) || busy.Names[0] != "gw-b" {
		t.Fatalf("a run on a router held by an action: %v", err)
	}
	if _, ok := r.Claim(targets[0].ID); !ok {
		t.Fatal("the refused run kept gw-a")
	} else {
		r.mu.Lock()
		delete(r.devices, targets[0].ID)
		r.mu.Unlock()
	}
	done()
	if _, err := r.Start(context.Background(), u, ":put ok", poller.Cred{}, Safety{StopAfter: 1}, targets); err != nil {
		t.Fatal(err)
	}
	<-x.started
	done() // a second release frees nothing of the run
	if _, ok := r.Claim(targets[1].ID); ok {
		t.Fatal("an action got a router of a run")
	}
	close(x.let)
	r.Wait()
	if _, ok := r.Claim(targets[1].ID); !ok {
		t.Fatal("the run is over, its router still held")
	}
}

// Writes audit W2: two requests at once start one run of a user.
func TestOneRunAUser(t *testing.T) {
	st, a, u, targets := opsFixture(t)
	x := slowExec{started: make(chan string, 9), let: make(chan struct{})}
	r := &Runner{Store: st, User: a.UserByID, Exec: x}
	errs := make([]error, len(targets))
	var wg sync.WaitGroup
	for i := range targets {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, errs[i] = r.Start(context.Background(), u, ":put ok", poller.Cred{}, Safety{StopAfter: 1}, targets[i:i+1])
		}()
	}
	wg.Wait()
	started := 0
	for _, err := range errs {
		if err == nil {
			started++
		} else if !errors.Is(err, ErrUserBusy) {
			t.Error(err)
		}
	}
	close(x.let)
	r.Wait()
	if started != 1 {
		t.Errorf("%d runs of one user started at once", started)
	}
}

// Writes audit W5: while the server stops, a run sends nothing to its next
// router, and nothing new starts.
func TestCloseHoldsTheRest(t *testing.T) {
	st, a, u, targets := opsFixture(t)
	x := slowExec{started: make(chan string, 9), let: make(chan struct{})}
	r := &Runner{Store: st, User: a.UserByID, Exec: x}
	id, err := r.Start(context.Background(), u, ":put ok", poller.Cred{}, Safety{StopAfter: 1}, targets)
	if err != nil {
		t.Fatal(err)
	}
	<-x.started
	r.Close()
	close(x.let)
	r.Wait()
	run, results, err := st.RunOf(context.Background(), u.ID, id)
	if err != nil {
		t.Fatal(err)
	}
	if run.Status != "interrupted" || run.OK != 1 || run.Held != 2 || results[1].Status != "held" || len(x.started) != 0 {
		t.Errorf("%+v %+v", run, results)
	}
	if _, err := r.Start(context.Background(), u, ":put ok", poller.Cred{}, Safety{StopAfter: 1}, targets); !errors.Is(err, ErrClosing) {
		t.Errorf("a run started while stopping: %v", err)
	}
	if _, ok := r.Claim(targets[0].ID); ok {
		t.Error("an action started while stopping")
	}
}
