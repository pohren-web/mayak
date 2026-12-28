package ops

import (
	"strings"
	"testing"
)

func TestTemplateCheck(t *testing.T) {
	ok := Template{Name: " DNS servers ", Kind: "commands", Body: "/ip dns set servers=1.1.1.1\r\n\n"}
	if err := ok.Check(); err != nil || ok.Name != "DNS servers" || ok.Body != "/ip dns set servers=1.1.1.1" {
		t.Fatalf("%v %+v", err, ok)
	}
	s := Template{Name: "backup script", Kind: "script", Body: ":log info x", ScriptName: "mayak-backup_1.0"}
	if err := s.Check(); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []Template{
		{Name: "", Kind: "commands", Body: "x"},
		{Name: "a\nb", Kind: "commands", Body: "x"},
		{Name: "x", Kind: "other", Body: "x"},
		{Name: "x", Kind: "commands", Body: "  \n "},
		{Name: "x", Kind: "commands", Body: strings.Repeat("a", 33<<10)},
		{Name: "x", Kind: "script", Body: "x", ScriptName: "has space"},
		{Name: "x", Kind: "script", Body: "x", ScriptName: "-dash-first"},
		{Name: "x", Kind: "script", Body: "x"},
	} {
		if err := bad.Check(); err == nil {
			t.Errorf("accepted: %+v", bad)
		}
	}
}

func TestWarnings(t *testing.T) {
	body := strings.Join([]string{
		"# remove old entries: only a comment",
		"/ip dns set servers=1.1.1.1",
		"/ip firewall address-list remove [find list=old]",
		"/interface ethernet disable ether5",
		"/ip service set telnet disabled=yes",
		"/ip firewall filter add chain=input action=drop in-interface=ether1",
		"/system reboot",
		"/user set admin password=x",
		"/system reset-configuration no-defaults=yes",
		":put \"remove is just a word here\"",
	}, "\n")
	got := strings.Join(Warnings(body), "\n")
	for _, want := range []string{
		"line 3 removes items", "line 4 disables something", "line 5 disables something", "line 5 changes how the router is reached",
		"line 6 adds or changes a rule that drops traffic", "line 7 reboots", "line 8 changes accounts or passwords",
		"line 9 resets the whole configuration",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	for _, not := range []string{"line 1 ", "line 2 "} {
		if strings.Contains(got, not) {
			t.Errorf("false warning %q in:\n%s", not, got)
		}
	}
	if w := Warnings("/ip address print\n/system identity print"); len(w) != 0 {
		t.Errorf("reads warned: %v", w)
	}
}

func TestTemplateCommand(t *testing.T) {
	c := Template{Kind: "commands", Body: "/a\n/b"}
	if c.Command(true, true) != "/a\n/b" {
		t.Error("commands must run as written")
	}
	s := Template{Kind: "script", ScriptName: "mayak-x", Body: ":put \"a\"\t:put 1"}
	got := s.Command(false, true)
	for _, want := range []string{`/system script add name="mayak-x" source=":put \"a\"    :put 1"`, `is already on this router`, `/system script run`, `the router stored a different source`} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	if strings.Contains(s.Command(true, false), "is already on this router") || strings.Contains(s.Command(true, false), "script run") {
		t.Error("replace / run flags ignored")
	}
}
