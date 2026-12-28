//go:build lab

package routeros

import (
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// How RouterOS refuses SSH logins with the right password, and how long it
// goes on (ADR-0009; 7.25.3 behaves otherwise than 7.24.4): plain SSH
// connections to the CHR, one at a time, each with its time and answer. A
// measurement, no check: MAYAK_LAB_LOGIN_RAW=1 only.
func TestLabRefusals(t *testing.T) {
	env := loadLabEnv(t)
	if os.Getenv("MAYAK_LAB_SECOND_USER") == "" || os.Getenv("MAYAK_LAB_LOGIN_RAW") != "1" {
		t.Skip("a measurement on the CHR: MAYAK_LAB_LOGIN_RAW=1")
	}
	start := time.Now()
	try := func(user, password string) bool {
		at := time.Now()
		c, err := net.DialTimeout("tcp", env.addr, 8*time.Second)
		if err == nil {
			c.SetDeadline(time.Now().Add(30 * time.Second))
			var sc ssh.Conn
			var chans <-chan ssh.NewChannel
			var reqs <-chan *ssh.Request
			sc, chans, reqs, err = ssh.NewClientConn(c, env.addr, &ssh.ClientConfig{User: user, Auth: []ssh.AuthMethod{ssh.Password(password)}, HostKeyCallback: ssh.InsecureIgnoreHostKey()})
			if err == nil {
				cl := ssh.NewClient(sc, chans, reqs)
				if s, e := cl.NewSession(); e == nil {
					s.Output(":put 1")
				}
				cl.Close()
			} else {
				c.Close()
			}
		}
		what := "in"
		if err != nil {
			what = "REFUSED"
			if !strings.Contains(err.Error(), "unable to authenticate") {
				what = err.Error()
			}
		}
		t.Logf("%7.1f s  %-9s %-8s took %.1f s", at.Sub(start).Seconds(), user, what, time.Since(at).Seconds())
		return err == nil
	}
	series := func(name string, n int, gap time.Duration, users ...string) {
		t.Logf("== %s, %s apart", name, gap)
		time.Sleep(90 * time.Second)
		for i := range n {
			try(users[i%len(users)], env.password)
			time.Sleep(gap)
		}
	}
	series("one account", 20, time.Second, env.user)
	// it refuses now: which pause ends that, when every try is a pause apart?
	for _, d := range []time.Duration{5, 7, 10} {
		t.Logf("== heated up, then tries %d s apart", d)
		for refused := 0; refused < 3; { // three refusals in a row
			if try(env.user, env.password) {
				refused = 0
			} else {
				refused++
			}
		}
		for range 5 {
			time.Sleep(d * time.Second)
			try(env.user, env.password)
		}
	}
	series("one account", 30, 2*time.Second, env.user)
	series("one account", 25, 3*time.Second, env.user)
}
