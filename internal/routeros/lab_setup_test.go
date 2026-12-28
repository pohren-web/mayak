//go:build lab

package routeros

import (
	"bytes"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// The commands of the Security page (queue 84) pasted into a terminal, as an
// admin does it: a shell with a terminal, not a command. The text is read
// from the page's own file; the CHR only, which gets an action and rules of
// its own name and loses them again.
func TestLabSetupPaste(t *testing.T) {
	env, ask := loadLabEnv(t), labAdmin(t)
	writer := os.Getenv("MAYAK_LAB_SECOND_USER")
	if h, _, _ := net.SplitHostPort(env.addr); !net.ParseIP(h).IsLoopback() || writer == "" {
		t.Skip("the throw-away CHR only")
	}
	page, err := os.ReadFile("../../public/js/syslog-setup.js")
	if err != nil {
		t.Fatal(err)
	}
	_, text, ok := strings.Cut(strings.ReplaceAll(string(page), "\r\n", "\n"), "return `{\n")
	text, _, ok2 := strings.Cut(text, "\n}`;")
	if !ok || !ok2 {
		t.Fatal("the commands are not where they were in syslog-setup.js")
	}
	text = "{\n" + strings.NewReplacer("${server}", "192.0.2.88", "${port}", "5514", "mayak", "mayaklabpaste").Replace(text) + "\n}\n"
	clean := `:foreach i in=[/system logging find] do={:if ([:tostr [/system logging get $i action]] = "mayaklabpaste") do={/system logging remove $i}}; ` +
		`/system logging action remove [find where name="mayaklabpaste"]`
	ask(clean)
	defer ask(clean)

	c, err := ssh.Dial("tcp", env.addr, &ssh.ClientConfig{User: writer + "+ct200w80h", Auth: []ssh.AuthMethod{ssh.Password(env.password)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 10 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	s, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	s.Stdout = &out
	in, err := s.StdinPipe()
	if err == nil {
		err = s.RequestPty("vt100", 80, 200, ssh.TerminalModes{})
	}
	if err == nil {
		err = s.Shell()
	}
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(4 * time.Second) // the prompt
	// a new router offers its licence to read at the first terminal login; at
	// the prompt the letter is only a bad command
	_, _ = in.Write([]byte("n\r\n"))
	time.Sleep(3 * time.Second)
	_, _ = in.Write([]byte(strings.ReplaceAll(text, "\n", "\r\n")))
	time.Sleep(6 * time.Second)
	_, _ = in.Write([]byte("/quit\r\n"))
	done := make(chan error, 1)
	go func() { done <- s.Wait() }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		_ = c.Close()
		<-done
	}
	got := ask(`:foreach i in=[/system logging action find] do={:local a [/system logging action get $i]; :if (($a->"name") = "mayaklabpaste") do={:put (($a->"remote") . " " . ($a->"remote-port") . " " . ($a->"remote-protocol") . " " . ($a->"remote-log-format"))}}; ` +
		`:foreach i in=[/system logging find] do={:if ([:tostr [/system logging get $i action]] = "mayaklabpaste") do={:put [:tostr [/system logging get $i topics]]}}`)
	want := "192.0.2.88 5514 tcp cef info warning error critical"
	if strings.Join(strings.Fields(got), " ") != want {
		t.Fatalf("%q, want %q; the terminal said:\n%s", got, want, out.String())
	}
}
