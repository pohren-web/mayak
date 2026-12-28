package backup

import (
	"context"
	"strings"
	"testing"
	"time"

	"mayak/internal/auth"
	"mayak/internal/fleet"
	"mayak/internal/poller"
)

func TestParseCommand(t *testing.T) {
	for text, want := range map[string]string{
		`add action=accept chain=input`: `add|| action=accept chain=input`,
		`set telnet disabled=yes`:       `set|telnet| disabled=yes`,
		`set 0 name=serial0`:            `set|0| name=serial0`,
		`set [ find default-name=ether1 ] comment="to the ISP" name=wan`: `set|[ find default-name=ether1 ]| comment="to the ISP" name=wan`,
		`set "my list" comment="a=b \"c\" ]"`:                            `set|"my list"| comment="a=b \"c\" ]"`,
		`add !keepalive local-address=192.0.2.1 name=gre1`:               `add|| !keepalive= local-address=192.0.2.1 name=gre1`,
		`set allow-remote-requests=yes`:                                  `set|| allow-remote-requests=yes`,
		`add comment="" name=x`:                                          `add|| comment="" name=x`,
	} {
		c, ok := ParseCommand(text)
		got := c.Verb + "|" + c.Target + "|"
		for _, p := range c.Params {
			got += " " + p.Name + "=" + p.Value
		}
		if !ok || got != want {
			t.Errorf("%s:\n got %s (%v)\nwant %s", text, got, ok, want)
		}
	}
	for _, bad := range []string{"", `add comment="open`, "set [ find name=x name=y", "name=x"} {
		if c, ok := ParseCommand(bad); ok {
			t.Errorf("%q is taken: %+v", bad, c)
		}
	}
	for w, want := range map[string]string{`"\D0\9C\D0\B0\D1\8F\D0\BA"`: "Маяк", `"a\r\nb\tc\_d\\\"\$x"`: "a\r\nb\tc d\\\"$x", "plain": "plain", `""`: ""} {
		if got := unquote(w); got != want {
			t.Errorf("unquote(%s) = %q, want %q", w, got, want)
		}
	}
}

const dnsExport = "# 2026-12-23 02:00:01 by RouterOS 7.24.4\n/interface list\nadd name=WAN\nadd name=LAN\n" +
	"/interface list member\nadd interface=ether1 list=WAN\nadd interface=bridge list=LAN\n" +
	"/ip dns\nset allow-remote-requests=yes servers=192.0.2.1\n" +
	"/ip firewall filter\nadd action=accept chain=input connection-state=established,related,untracked\n" +
	"add action=drop chain=input comment=\"drop all \\\n    not coming from LAN\" in-interface-list=!LAN\n"

// Queue 91: the tables of a backup are judged as those read from the router.
func TestDNSFromExport(t *testing.T) {
	judge := func(text string) (poller.Exposure, bool) {
		return poller.DNSExposure([]string{"ether1"}, inputTables(Statements(text)))
	}
	if e, answers := judge(dnsExport); !answers || e.Verdict != "closed" || e.Why != "ether1: rule on line 12 of the backup drops it" || e.Rule != nil {
		t.Errorf("the default firewall: %v %+v", answers, e)
	}
	if e, _ := judge(strings.Replace(dnsExport, "add action=accept chain=input connection", "add action=accept chain=input dst-port=53 protocol=udp\nadd action=accept chain=input connection", 1)); e.Verdict != "open" ||
		e.Why != "UDP: from ether1: rule on line 11 of the backup accepts it" {
		t.Errorf("an accept for DNS: %+v", e)
	}
	if e, _ := judge(strings.Replace(dnsExport, "/ip firewall filter", "/ip firewall raw\nadd action=drop chain=prerouting dst-port=53 in-interface-list=WAN protocol=udp\nadd action=drop chain=prerouting dst-port=53 in-interface-list=WAN protocol=tcp\n/ip firewall mangle", 1)); e.Verdict != "closed" {
		t.Errorf("closed in raw: %+v", e)
	}
	if e, _ := judge(strings.Replace(dnsExport, " in-interface-list=!LAN", " disabled=yes in-interface-list=!LAN", 1)); e.Verdict != "open" {
		t.Errorf("the rule is off: %+v", e)
	}
	for _, off := range []string{strings.Replace(dnsExport, "=yes servers", "=no servers", 1), strings.Replace(dnsExport, "allow-remote-requests=yes ", "", 1)} {
		if e, answers := judge(off); answers {
			t.Errorf("a DNS for the router alone: %+v", e)
		}
	}
}

// The newest complete backup counts; a new one, or another uplink, is judged
// again; a router said to have no uplink is not listed.
func TestResolvers(t *testing.T) {
	st := testStore(t)
	ctx := context.Background()
	admin := &auth.User{Role: "superadmin"}
	ids := make([]int64, 3)
	for i, name := range []string{"gw", "sw", "new"} {
		ids[i] = addDevice(t, st, name, "ssh").ID
	}
	iface := func(id int64, name string, uplink bool) {
		if _, err := st.DB.Exec("INSERT INTO interfaces (device_id, name, uplink) VALUES (?,?,?) ON CONFLICT(device_id, name) DO UPDATE SET uplink = excluded.uplink", id, name, uplink); err != nil {
			t.Fatal(err)
		}
	}
	iface(ids[0], "ether1", true)
	iface(ids[1], "ether1", false)
	open := strings.Replace(dnsExport, "in-interface-list=!LAN", "in-interface=ether9", 1)
	save := func(id int64, text string, at time.Time) {
		t.Helper()
		i := Analyze(text)
		if _, _, err := st.SaveBackup(ctx, fleet.NewBackup{DeviceID: id, Text: text, SHA256: i.SHA256, RouterOS: i.RouterOS, Size: i.Size, Complete: i.Complete, Problem: i.Problem, Trigger: "manual", At: at}); err != nil {
			t.Fatal(err)
		}
	}
	at := time.Date(2026, 12, 23, 2, 0, 0, 0, time.UTC)
	save(ids[0], open, at)
	save(ids[1], open, at)
	c := &Resolvers{Store: st}
	check := func(what string, want string, noBackup int) DNSReport {
		t.Helper()
		r, err := c.Check(ctx, admin, ids)
		if err != nil {
			t.Fatal(err)
		}
		got := ""
		for i, id := range ids {
			if x, ok := r.Open[id]; ok {
				got += []string{"gw", "sw", "new"}[i] + ":" + x.Verdict + " "
			}
		}
		if got != want || r.NoBackup != noBackup {
			t.Fatalf("%s: %s(%+v), want %s", what, got, r, want)
		}
		return r
	}
	r := check("the first look", "gw:open sw:unknown ", 1)
	if r.Open[ids[0]].CheckedAt != at.UnixMilli() || r.Judged != 2 || r.Closed != 0 {
		t.Fatalf("%+v", r)
	}
	if err := st.SetUplinks(ctx, admin, ids[1], []string{}); err != nil {
		t.Fatal(err)
	}
	check("the switch has no uplink", "gw:open ", 1)
	iface(ids[0], "ether1", false)
	iface(ids[0], "ether9", true)
	if r := check("the uplink is another port, which the filter closes", "", 1); r.Closed != 1 {
		t.Fatalf("%+v", r)
	}
	iface(ids[0], "ether9", false)
	iface(ids[0], "ether1", true)
	save(ids[0], dnsExport, at.Add(time.Hour))
	check("a new backup with the right rule", "", 1)
	save(ids[0], "/ip dns\nset allow-remote-requests=yes\n", at.Add(2*time.Hour)) // cut short: no header
	check("an incomplete backup is not looked at", "", 1)
}
