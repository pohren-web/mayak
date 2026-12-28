//go:build lab

package routeros

// What RouterOS takes for "two logins at once" (see loginSlot): a probe with
// two accounts against the throw-away CHR only — it is skipped unless
// MAYAK_LAB_SECOND_USER names a second account with the same password, which
// only scripts/chr/in-docker.sh sets. Plain SSH connections, no login slot.
// Not part of the default lab run (-run LabRouter):
//
//	CHR_GO_RUN=LabLoginOrder CHR_TESTS=none bash scripts/chr/native-chr.sh

import (
	"context"
	"net"
	"os"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestLabLoginOrder(t *testing.T) {
	env := loadLabEnv(t)
	second := os.Getenv("MAYAK_LAB_SECOND_USER")
	if second == "" {
		t.Skip("MAYAK_LAB_SECOND_USER not set: the CHR only")
	}
	dial := func(user string) (*ssh.Client, error) {
		raw, err := net.DialTimeout("tcp", env.addr, 8*time.Second)
		if err != nil {
			return nil, err
		}
		sc, chans, reqs, err := ssh.NewClientConn(raw, env.addr, &ssh.ClientConfig{User: user, Auth: []ssh.AuthMethod{ssh.Password(env.password)},
			HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 8 * time.Second})
		if err != nil {
			raw.Close()
			return nil, err
		}
		return ssh.NewClient(sc, chans, reqs), nil
	}
	run := func(c *ssh.Client) error {
		s, err := c.NewSession()
		if err != nil {
			return err
		}
		defer s.Close()
		_, err = s.Output(":put 1")
		return err
	}
	// settle: both accounts log in alone, 5 s apart, before a round starts;
	// reports how long the router kept refusing.
	settle := func() time.Duration {
		start := time.Now()
		for {
			ok := true
			for _, u := range []string{env.user, second} {
				time.Sleep(5 * time.Second)
				c, err := dial(u)
				if err != nil {
					ok = false
					break
				}
				c.Close()
			}
			if ok {
				time.Sleep(5 * time.Second)
				return time.Since(start) - 15*time.Second
			}
			if time.Since(start) > 3*time.Minute {
				t.Fatalf("the router refuses logins for more than 3 minutes")
			}
		}
	}
	// A series: `logins` logins one after another, never two at once, each
	// running a command and logging out, `gap` after the logout before the
	// next one. Isolated pairs of logins never failed on a CHR 7.24.4 (two
	// accounts back to back, with the first session open or closed): what
	// fails is a run of them.
	type series struct {
		name      string
		alternate bool // the two accounts in turn, else one account
		holdOpen  bool // a session of the first account stays open meanwhile, the second logs in and out
		gap       time.Duration
	}
	all := []series{
		{name: "one account, no gap"},
		{name: "two accounts in turn, no gap", alternate: true},
		{name: "two accounts in turn, 300 ms", alternate: true, gap: 300 * time.Millisecond},
		{name: "two accounts in turn, 1 s", alternate: true, gap: time.Second},
		{name: "two accounts in turn, 2 s", alternate: true, gap: 2 * time.Second},
		{name: "two accounts in turn, 4 s", alternate: true, gap: 4 * time.Second},
		{name: "A stays open, B in and out, no gap", holdOpen: true},
		{name: "A stays open, B in and out, 1 s", holdOpen: true, gap: time.Second},
	}
	const logins = 20
	if os.Getenv("MAYAK_LAB_LOGIN_RAW") != "1" { // the measurement itself: 12 minutes
		all = nil
	}
	for _, v := range all {
		refusing := settle()
		var held *ssh.Client
		if v.holdOpen {
			c, err := dial(env.user)
			if err != nil {
				t.Fatalf("%s: the session to hold open: %v", v.name, err)
			}
			if err := run(c); err != nil {
				t.Fatalf("%s: the session to hold open: %v", v.name, err)
			}
			held = c
		}
		failed, first := 0, 0
		for i := 1; i <= logins; i++ {
			user := env.user
			if v.holdOpen || (v.alternate && i%2 == 0) {
				user = second
			}
			err := func() error {
				c, err := dial(user)
				if err != nil {
					return err
				}
				defer c.Close()
				return run(c)
			}()
			if err != nil {
				failed++
				if first == 0 {
					first = i
				}
			}
			time.Sleep(v.gap)
		}
		heldAlive := ""
		if held != nil {
			if err := run(held); err != nil {
				heldAlive = "; the open session of A is dead: " + err.Error()
			}
			held.Close()
		}
		t.Logf("%-38s %2d of %d logins refused, the first: #%d; before it the router refused lone logins for %s%s",
			v.name, failed, logins, first, refusing.Round(time.Second), heldAlive)
	}

	// the same run of logins through the driver, which spaces them: none refused
	settle()
	loginGapOther, loginGapSame = 4*time.Second, time.Second // the unit tests of this package run without the gaps
	t.Cleanup(func() { loginGapOther, loginGapSame = 0, 0 })
	for i := 1; i <= logins; i++ {
		user := env.user
		if i%2 == 0 {
			user = second
		}
		c := New(Config{Addr: env.addr, User: user, Password: env.password})
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		_, err := c.Run(ctx, ":put 1")
		cancel()
		c.Close()
		if err != nil {
			t.Errorf("login %d of %d (%s) through the driver: %v", i, logins, user, err)
		}
	}
}
