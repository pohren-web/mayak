//go:build lab

package vlan

// VLAN plans on the throw-away CHR only (queue 130, ADR-0014): the port Mayak
// comes in by is put into a bridge, and then VLANs of that bridge are changed:
// a plan that is right stays, one that would cut Mayak off is refused, and when
// it is run all the same, the link is lost and the router comes back alone.
//
//	CHR_GO_RUN=LabVLAN CHR_TESTS=none bash scripts/chr/native-chr.sh

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"mayak/internal/fleet"
	"mayak/internal/ops"
	"mayak/internal/poller"
	"mayak/internal/routeros"
)

// labExec logs in anew for each script, like poller.Live.
type labExec struct{ addr, user, password string }

func (l labExec) Exec(ctx context.Context, _ fleet.Target, _ poller.Cred, script string) (string, error) {
	c := routeros.New(routeros.Config{Addr: l.addr, User: l.user, Password: l.password, DialTimeout: 5 * time.Second})
	defer c.Close()
	if _, err := c.Run(ctx, ":put ok"); err != nil {
		return "", &poller.NotSentError{Reason: err.Error()}
	}
	out, err := c.Run(ctx, routeros.AsScript(script))
	if line, bad := routeros.CommandFailed(out); bad {
		return out, &poller.CommandError{Line: line}
	}
	if err != nil {
		return out, poller.ErrLost
	}
	return out, nil
}

func TestLabVLAN(t *testing.T) {
	base := strings.TrimRight(os.Getenv("MAYAK_LAB_CHR_ADMIN"), "/")
	x := labExec{addr: os.Getenv("MAYAK_LAB_ADDR"), user: os.Getenv("MAYAK_LAB_SECOND_USER"), password: os.Getenv("MAYAK_LAB_PASSWORD")}
	if base == "" || x.user == "" {
		t.Skip("MAYAK_LAB_CHR_ADMIN, MAYAK_LAB_SECOND_USER not set: the throw-away CHR only")
	}
	if u, err := url.Parse(base); err != nil || !net.ParseIP(u.Hostname()).IsLoopback() {
		t.Fatalf("MAYAK_LAB_CHR_ADMIN %q: a CHR on a loopback address only", base)
	}
	admin := func(script string) string {
		b, _ := json.Marshal(map[string]string{"script": script, "as-string": ""})
		req, _ := http.NewRequest("POST", base+"/execute", bytes.NewReader(b))
		req.SetBasicAuth("admin", "")
		req.Header.Set("Content-Type", "application/json")
		res, err := (&http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}).Do(req)
		if err != nil {
			return "no answer"
		}
		defer res.Body.Close()
		var a struct{ Ret string }
		body, _ := io.ReadAll(res.Body)
		json.Unmarshal(body, &a)
		return strings.TrimSpace(strings.ReplaceAll(a.Ret, "\r", ""))
	}
	answers := func(max time.Duration) {
		t.Helper()
		for end := time.Now().Add(max); admin(":put ok") != "ok"; time.Sleep(500 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("the CHR does not answer within %s", max)
			}
		}
	}
	// QEMU sends to 10.0.2.15 whoever has it: a fixed address moves with the
	// interface, a DHCP client on a bridge (another MAC) would be given another.
	// As one job of the router: the link goes in the middle of it
	setup := func(script string) {
		t.Helper()
		admin(":execute " + routeros.Quote(script))
		time.Sleep(3 * time.Second)
		answers(30 * time.Second)
	}
	const home = `/interface vlan remove [find]; /interface bridge vlan remove [find where !dynamic]; /interface bridge port remove [find where bridge="br lab"]; /interface bridge remove [find where name="br lab"]; /ip address remove [find where !dynamic and address="10.0.2.15/24"]; /ip dhcp-client remove [find]; /ip dhcp-client add interface=ether1; /system scheduler remove [find]`
	defer func() { setup(home) }()
	setup(home + `; /interface bridge add name="br lab" protocol-mode=none; /interface bridge port add bridge="br lab" interface=ether2; /interface bridge port add bridge="br lab" interface=ether3` +
		`; /interface bridge vlan add bridge="br lab" vlan-ids=30-32 tagged=("br lab","ether3"); /ip dhcp-client remove [find]; /ip address add address=10.0.2.15/24 interface="br lab"; /interface bridge port add bridge="br lab" interface=ether1`)

	backups := 0
	e := Editor{Exec: x, Backup: func(context.Context, fleet.Target) (string, error) { backups++; return "a backup", nil }}
	dev := fleet.Target{Name: "chr", Method: "ssh"}
	read := func() *State {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
		defer cancel()
		s, err := e.Read(ctx, dev, poller.Cred{})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	set := func(s *State) *State { // what a person set: not who is connected just now
		return &State{Bridges: s.Bridges, Ports: s.Ports, Rows: s.Rows, Ifaces: s.Ifaces}
	}
	plan := func(s *State, f func(*Want)) (Want, *Plan) {
		t.Helper()
		w, err := s.Current("br lab")
		if err != nil {
			t.Fatal(err)
		}
		f(&w)
		p, err := s.PlanFor(w)
		if err != nil {
			t.Fatal(err)
		}
		return w, p
	}
	apply := func(w Want, p *Plan) error {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
		defer cancel()
		return e.Apply(ctx, dev, poller.Cred{}, w, p.Do, time.Minute)
	}

	// how Mayak comes in is found: over the bridge itself, by ether1, untagged
	s := read()
	ways, unsure := s.Ways()
	t.Logf("ways %+v, unsure %v", ways, unsure)
	if len(unsure) != 0 || len(ways) != 1 || ways[0].Port != "ether1" || ways[0].Tagged || ways[0].Iface != "" {
		t.Fatalf("the way of Mayak: %+v, unsure %v; %+v", ways, unsure, s)
	}

	// 1. filtering on, VLANs moved about, the row of three split: it stays
	w, p := plan(s, func(w *Want) {
		w.Filtering = true
		w.Tagged = []int{30, 40}
		w.Ports["ether2"] = PortWant{PVID: 31}
		w.Ports["ether3"] = PortWant{Tagged: []int{30, 31, 32, 40}}
	})
	t.Logf("plan:\n%s\nback:\n%s", Script(p.Do), Script(p.Undo))
	if len(p.Refused) != 0 {
		t.Fatalf("refused: %v", p.Refused)
	}
	var refused *RefusedError
	if err := e.Apply(t.Context(), dev, poller.Cred{}, w, p.Do[1:], time.Minute); !errors.As(err, &refused) || backups != 0 {
		t.Errorf("another plan than the confirmed one: %v, %d backups", err, backups)
	}
	at := time.Now()
	if err := apply(w, p); err != nil {
		t.Fatalf("a right plan: %v", err)
	}
	t.Logf("made and confirmed in %s", time.Since(at).Round(time.Second))
	s = read()
	if _, again := plan(s, func(now *Want) { *now = w }); len(again.Do) != 0 || backups != 1 {
		t.Errorf("left to do: %v; %d backups", again.Do, backups)
	}
	if left := admin(":put [:len [/system scheduler find]]"); left != "0" {
		t.Errorf("%s timers left", left)
	}

	// 2. what would cut Mayak off is refused, and nothing is sent
	before := set(s)
	bad, cut := plan(s, func(w *Want) { w.Ports["ether1"] = PortWant{PVID: 30} })
	t.Logf("refused: %v", cut.Refused)
	if len(cut.Refused) == 0 {
		t.Fatal("a plan that cuts Mayak off is not refused")
	}
	if err := apply(bad, cut); !errors.As(err, &refused) || backups != 1 {
		t.Errorf("applied all the same: %v", err)
	}
	if now := set(read()); !reflect.DeepEqual(now, before) {
		t.Errorf("a refused plan changed something:\n%+v\n%+v", now, before)
	}

	// 3. run all the same: the link is lost, the router goes back by itself
	at = time.Now()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
	err := e.run(ctx, dev, poller.Cred{}, cut, bad, time.Minute)
	var back *ops.TakenBackError
	t.Logf("after %s: %v", time.Since(at).Round(time.Second), err)
	if !errors.As(err, &back) || !strings.Contains(err.Error(), "did not answer after the change") {
		t.Errorf("the link was to be lost and the router to come back: %v", err)
	}
	if now := set(read()); !reflect.DeepEqual(now, before) {
		t.Errorf("not as before:\n%+v\nbefore:\n%+v", now, before)
	}

	// 4. Mayak comes over a VLAN interface now: the address moves to VLAN 99, which
	// is untagged on ether1
	setup(`/interface vlan add name=mgmt interface="br lab" vlan-id=99; /interface bridge vlan add bridge="br lab" vlan-ids=99 tagged="br lab"; /ip address set [find where address="10.0.2.15/24"] interface=mgmt; /interface bridge port set [find where interface=ether1] pvid=99`)
	s = read()
	ways, unsure = s.Ways()
	t.Logf("ways %+v, unsure %v", ways, unsure)
	if len(unsure) != 0 || len(ways) != 1 || ways[0].Iface != "mgmt" || ways[0].VLAN != 99 || ways[0].Port != "ether1" || ways[0].Tagged {
		t.Fatalf("the way of Mayak over a VLAN: %+v, unsure %v", ways, unsure)
	}
	for what, f := range map[string]func(*Want){
		"the bridge leaves VLAN 99": func(w *Want) { w.Tagged = []int{30, 40} },
		"ether1 leaves VLAN 99":     func(w *Want) { w.Ports["ether1"] = PortWant{PVID: 1} },
	} {
		if _, p := plan(s, f); len(p.Refused) == 0 {
			t.Errorf("%s: not refused: %v", what, p.Do)
		}
	}
	w, p = plan(s, func(w *Want) {
		w.PVID = 40
		w.Tagged = []int{30, 99}
		w.Ports["ether2"] = PortWant{PVID: 32, Tagged: []int{99}}
	})
	if err := apply(w, p); err != nil || len(p.Refused) != 0 {
		t.Errorf("a right plan over a VLAN: %v %v", err, p.Refused)
	}
}
