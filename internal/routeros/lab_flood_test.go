//go:build lab

package routeros

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// Can somebody who guesses passwords without a pause keep Mayak from logging
// in - and so from writing the block that would stop them (queue 86, ADR-0009)?
// Measured on the throw-away CHR only: wrong passwords from a second address
// (CHR_SECOND_SOURCE=1 in scripts/chr/ci-chr.sh) or from Mayak's own, while
// the right one is tried every 10 s over SSH and REST, and a session that was
// open before goes on working. A measurement, no check: MAYAK_LAB_FLOOD=1.
func TestLabFlood(t *testing.T) {
	env := loadLabEnv(t)
	if os.Getenv("MAYAK_LAB_FLOOD") != "1" {
		t.Skip("a measurement on the CHR: MAYAK_LAB_FLOOD=1, CHR_SECOND_SOURCE=1")
	}
	host, _, _ := net.SplitHostPort(env.addr)
	adminURL := os.Getenv("MAYAK_LAB_CHR_ADMIN")
	if host != "127.0.0.1" || !strings.HasPrefix(adminURL, "http://127.0.0.1:") {
		t.Fatal("this only ever runs against the CHR started for it on this computer")
	}
	const other = "127.0.0.1:2223" // the same router, seen by it as another address
	admin := func(script string) string {
		body := `{"script":"` + strings.ReplaceAll(script, `"`, `\"`) + `","as-string":"yes"}`
		r, _ := http.NewRequest("POST", adminURL+"/execute", strings.NewReader(body))
		r.SetBasicAuth("admin", "")
		r.Header.Set("Content-Type", "application/json")
		a, err := (&http.Client{Timeout: 20 * time.Second}).Do(r)
		if err != nil {
			return err.Error()
		}
		defer a.Body.Close()
		b, _ := io.ReadAll(a.Body)
		return string(bytes.TrimSpace(b))
	}
	t.Log(admin("/ip dhcp-client add interface=ether4 add-default-route=no use-peer-dns=no"))
	time.Sleep(5 * time.Second)
	t.Log(admin(":put [/ip address print as-value]"))

	login := func(addr, user, password string) (*ssh.Client, error) {
		c, err := net.DialTimeout("tcp", addr, 8*time.Second)
		if err != nil {
			return nil, err
		}
		c.SetDeadline(time.Now().Add(20 * time.Second))
		sc, chans, reqs, err := ssh.NewClientConn(c, addr, &ssh.ClientConfig{User: user, Auth: []ssh.AuthMethod{ssh.Password(password)}, HostKeyCallback: ssh.InsecureIgnoreHostKey()})
		if err != nil {
			c.Close()
			return nil, err
		}
		c.SetDeadline(time.Time{})
		return ssh.NewClient(sc, chans, reqs), nil
	}
	short := func(err error) string {
		switch {
		case err == nil:
			return "in"
		case strings.Contains(err.Error(), "unable to authenticate"):
			return "REFUSED"
		}
		return err.Error()
	}
	web := &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, DisableKeepAlives: true}}
	rest := func() string {
		r, _ := http.NewRequest("GET", "https://127.0.0.1:8443/rest/system/identity", nil)
		r.SetBasicAuth(env.user, env.password)
		a, err := web.Do(r)
		if err != nil {
			return err.Error()
		}
		a.Body.Close()
		return a.Status
	}

	phase := func(name, from string, at int, pause time.Duration) {
		time.Sleep(20 * time.Second) // what was before is forgotten
		open, err := login(env.addr, env.user, env.password)
		if err != nil {
			t.Logf("== %s: no session to begin with: %v", name, err)
			return
		}
		defer open.Close()
		time.Sleep(12 * time.Second)
		ctx, stop := context.WithCancel(context.Background())
		var wg sync.WaitGroup
		var knocks, answered atomic.Int32
		for range at {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for ctx.Err() == nil {
					knocks.Add(1)
					c, err := login(from, "admin2", "wrong")
					if c != nil {
						c.Close()
					}
					if short(err) == "REFUSED" {
						answered.Add(1)
					}
					select {
					case <-ctx.Done():
					case <-time.After(pause):
					}
				}
			}()
		}
		t.Logf("== %s", name)
		in, tries := 0, 0
		for tries < 6 {
			time.Sleep(10 * time.Second)
			tries++
			began := time.Now()
			c, err := login(env.addr, env.user, env.password)
			took := time.Since(began)
			if c != nil {
				in++
				c.Close()
			}
			still := "the open session works"
			if s, e := open.NewSession(); e != nil {
				still = "the open session: " + e.Error()
			} else {
				if _, e := s.Output(":put 1"); e != nil {
					still = "the open session: " + e.Error()
				}
				s.Close()
			}
			t.Logf("   ssh %-8s %4.1f s | rest %s | %s", short(err), took.Seconds(), rest(), still)
		}
		n, a := knocks.Load(), answered.Load()
		stop()
		wg.Wait()
		t.Logf("   let in %d of %d; meanwhile %d wrong logins tried, %d answered with a refusal", in, tries, n, a)
		for i := range 6 { // and when the knocking ends
			time.Sleep(3 * time.Second)
			c, err := login(env.addr, env.user, env.password)
			if c != nil {
				c.Close()
				t.Logf("   after it ended: let in at try %d", i+1)
				break
			}
			t.Logf("   after it ended: %s", short(err))
			time.Sleep(8 * time.Second)
		}
	}
	phase("nobody knocks", env.addr, 0, 0)
	phase("another address, one login after the other", other, 1, 0)
	phase("another address, one every 5 s", other, 1, 5*time.Second)
	phase("another address, 5 at once without a pause", other, 5, 0)
	phase("Mayak's own address (behind one NAT), one every 5 s", env.addr, 1, 5*time.Second)
	t.Log(admin(`:put [:len [/log find where message~"login failure"]]`))
}
