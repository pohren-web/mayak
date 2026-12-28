//go:build lab

package ops

// The scripts that change a WireGuard peer (queue 139), under the undo timer, on
// the throw-away CHR only: names and comments with quotes and dollars go through
// two readings of the router, what is confirmed stays, what is not goes back.
//
//	CHR_GO_RUN=LabWG CHR_TESTS=none bash scripts/chr/native-chr.sh

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"slices"
	"testing"
	"time"

	"mayak/internal/fleet"
	"mayak/internal/poller"
	"mayak/internal/routeros"
)

type labWGExec struct{ addr, user, password string }

func (l labWGExec) Exec(ctx context.Context, _ fleet.Target, _ poller.Cred, script string) (string, error) {
	c := routeros.New(routeros.Config{Addr: l.addr, User: l.user, Password: l.password, DialTimeout: 5 * time.Second, RetryRefused: true})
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

func TestLabWG(t *testing.T) {
	x := labWGExec{addr: os.Getenv("MAYAK_LAB_ADDR"), user: os.Getenv("MAYAK_LAB_SECOND_USER"), password: os.Getenv("MAYAK_LAB_PASSWORD")}
	if os.Getenv("MAYAK_LAB_CHR_ADMIN") == "" || x.user == "" || x.addr != "127.0.0.1:2222" {
		t.Skip("MAYAK_LAB_CHR_ADMIN, MAYAK_LAB_SECOND_USER not set: the throw-away CHR only")
	}
	const iface, key = `wg "edit" $1`, "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg="
	dev := fleet.Target{Name: "chr", Method: "ssh"}
	run := func(script string) string {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
		defer cancel()
		out, err := x.Exec(ctx, dev, poller.Cred{}, script)
		if err != nil {
			t.Fatalf("%s: %v", script, err)
		}
		return out
	}
	look := func() routeros.WGPeerNow {
		t.Helper()
		p, err := routeros.ParseWGLook(run(routeros.WGLook(iface, key)))
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	q := routeros.Quote
	run("/interface wireguard add name=" + q(iface) + " listen-port=13299\n/interface wireguard peers add interface=" + q(iface) + " public-key=" + q(key) + " allowed-address=10.139.0.2/32,fd39::2/128 comment=" + q(`old "one" $2`))
	defer run("/interface wireguard peers remove [find where interface=" + q(iface) + "]\n/interface wireguard remove [find where name=" + q(iface) + "]")

	was := look()
	t.Logf("%+v", was)
	if !was.Found || was.Disabled || was.Comment != `old "one" $2` || len(was.Allowed) != 2 {
		t.Fatalf("%+v", was)
	}
	if len(was.Ways) == 0 || slices.ContainsFunc(was.Ways, func(w routeros.WGWay) bool { return w.Out != "ether1" || w.Remote.String() != "10.0.2.2" }) {
		t.Fatalf("the way of Mayak: %+v", was.Ways)
	}

	want := []netip.Prefix{netip.MustParsePrefix("10.139.0.7/32")}
	do := routeros.WGSet(iface, key, `Анна "new" $3`, `new "two" $4`, want)
	undo := routeros.WGSet(iface, key, was.Name, was.Comment, was.Allowed)
	ctx, cancel := context.WithTimeout(t.Context(), UndoTimeout(UndoAfterMin))
	defer cancel()
	began := time.Now()
	if _, err := Guarded(ctx, x, dev, poller.Cred{}, Change{Do: do, Undo: undo, After: UndoAfterMin}); err != nil {
		t.Fatal(err)
	}
	now := look()
	t.Logf("changed and confirmed in %s: %+v", time.Since(began).Round(time.Second), now)
	if now.Name != `Анна "new" $3` || now.Comment != `new "two" $4` || !slices.Equal(now.Allowed, want) {
		t.Fatalf("%+v", now)
	}

	// not as wanted: the router takes it back
	off, on := routeros.WGSetDisabled(iface, key, true), routeros.WGSetDisabled(iface, key, false)
	_, err := Guarded(ctx, x, dev, poller.Cred{}, Change{Do: off, Undo: on, After: UndoAfterMin, Check: func(context.Context, func(string) (string, error)) error {
		if !look().Disabled {
			t.Error("not switched off")
		}
		return errors.New("not as wanted")
	}})
	var back *TakenBackError
	if !errors.As(err, &back) || look().Disabled {
		t.Fatalf("%v, %+v", err, look())
	}
	run(off)
	if !look().Disabled {
		t.Fatal("still on")
	}
	run(routeros.WGRemove(iface, key))
	if look().Found {
		t.Fatal("still there")
	}
}
