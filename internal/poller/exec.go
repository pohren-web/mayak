package poller

// Commands that change a router (ADR-0005): the only way Mayak writes to
// a device. Every call opens its own connection — never the polling session
// — checks the pinned SSH host key or REST certificate before the password
// is sent, proves the login with `:put ok`, then runs the command. A command
// of several lines runs as one script (routeros.AsScript): it stops at the
// first error, over SSH as over REST.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"mayak/internal/fleet"
	"mayak/internal/routeros"
)

// Cred is a run-as account for one run (SPEC M6.4): never stored or logged.
// Empty: the account stored with the device.
type Cred struct{ Username, Password string }

// Executor runs commands on a device.
type Executor interface {
	Exec(ctx context.Context, t fleet.Target, as Cred, script string) (string, error)
}

// CommandError: the router ran the command and reported a failure.
type CommandError struct{ Line string }

func (e *CommandError) Error() string { return e.Line }

// NotSentError: the command never reached the router (no connection, login
// refused, identity changed): nothing was changed.
type NotSentError struct{ Reason string }

func (e *NotSentError) Error() string { return e.Reason }

// ErrLost: the connection broke while the command ran; it may or may not
// have taken effect. After /system reboot this is what success looks like.
var ErrLost = errors.New("the connection was lost while the command ran: its result is unknown")

// NotMarked: the refusal for a router no admin has marked for writing.
const NotMarked = "Mayak may not write to this router: an admin allows it first (Devices → Writing to routers)"

// Gate stands before the real Executor and asks again, right before every
// command, whether the router is marked for writing (queue 138). Refusal says
// it to a person beforehand; the gate holds for whoever forgot to ask, and for
// a mark taken off in the middle of a run: nothing more is sent then, and a
// change under an undo timer is taken back by the router itself (ADR-0013).
type Gate struct {
	Executor
	Allowed func(ctx context.Context, device int64) (bool, error)
}

func (g Gate) Exec(ctx context.Context, t fleet.Target, as Cred, script string) (string, error) {
	ok, err := g.Allowed(ctx, t.ID)
	if err != nil {
		return "", &NotSentError{Reason: "whether Mayak may write to this router could not be read: " + err.Error()}
	}
	if !ok {
		return "", &NotSentError{Reason: NotMarked}
	}
	return g.Executor.Exec(ctx, t, as, script)
}

// Refusal says why a device cannot take commands now ("" = it can). The
// server checks it before a run; Exec checks it again.
func Refusal(d *fleet.Device, live bool) string {
	t := fleet.TargetOf(d)
	switch {
	case !d.Enabled:
		return "the device is disabled"
	case t.Method == "snmp":
		return "SNMP-only device: no commands"
	case d.Status == "key-changed" || d.Status == "other-device" || d.PendingIdentity != nil:
		return "the device's identity is in question: accept or reject what it presented first"
	}
	if why := refusal(t, live); why != "" {
		return why
	}
	if !d.WriteAllowed {
		return NotMarked
	}
	return ""
}

func refusal(t fleet.Target, live bool) string {
	switch {
	case t.Method == "snmp":
		return "SNMP-only device: no commands"
	case !live:
		return ""
	case IsDemo(t):
		return "demo device: never contacted in live mode"
	case unpinnedSecond(t):
		return errUnpinnedSecond.Error()
	case t.Method == "rest" && t.APIPort == 80:
		return "commands over REST need HTTPS"
	case t.Method == "rest" && t.TLSCert == "":
		return "not reached yet: its certificate is not pinned, so it cannot take commands"
	case t.Method != "rest" && t.SSHHostKey == "":
		return "not reached yet: its SSH host key is not pinned, so it cannot take commands"
	}
	return ""
}

// checked turns RouterOS output into a result: an error line → CommandError.
func checked(out string) (string, error) {
	if line, bad := routeros.CommandFailed(out); bad {
		return out, &CommandError{Line: line}
	}
	return out, nil
}

// account for a write: the run-as account, else the device's account for
// changes, else the account it is polled with.
func (l *Live) account(t fleet.Target, as Cred) (string, proof, error) {
	if as.Username != "" {
		return as.Username, proof{password: as.Password}, nil
	}
	if t.WriteUsername != "" {
		password, err := l.Box.Decrypt(t.WritePasswordEnc)
		if err != nil || password == "" {
			return "", proof{}, &NotSentError{Reason: "the stored password of the account for changes cannot be decrypted (was the encryption key changed?)"}
		}
		return t.WriteUsername, proof{password: password}, nil
	}
	own, err := l.proofOf(t)
	if err != nil {
		return "", proof{}, &NotSentError{Reason: err.Error() + " (was the encryption key changed?)"}
	}
	if t.Username == "" || own.none() {
		return "", proof{}, &NotSentError{Reason: "no account stored for this device: give one for this run"}
	}
	return t.Username, own, nil
}

func (l *Live) Exec(ctx context.Context, t fleet.Target, as Cred, script string) (string, error) {
	if why := refusal(t, true); why != "" {
		return "", &NotSentError{Reason: why}
	}
	user, with, err := l.account(t, as)
	if err != nil {
		return "", err
	}
	if t.Method == "rest" {
		c := routeros.NewREST(routeros.RESTConfig{User: user, Password: with.password, PinnedCert: t.TLSCert, Timeout: 2 * time.Minute,
			BaseURL: fmt.Sprintf("https://%s/rest", net.JoinHostPort(strings.Trim(t.Host, "[]"), strconv.Itoa(t.APIPort)))})
		defer c.Close()
		if out, err := c.Execute(ctx, ":put ok"); err != nil || strings.TrimSpace(out) != "ok" {
			return "", notSent(err, out)
		}
		out, err := c.Execute(ctx, script)
		if err != nil {
			if errors.Is(err, routeros.ErrRejected) {
				return "", &CommandError{Line: err.Error()}
			}
			if errors.Is(err, routeros.ErrUnfinished) { // no refusal: the command may still be running (writes audit W7)
				return "", fmt.Errorf("%w; %w", err, ErrLost)
			}
			return "", ErrLost
		}
		return checked(out)
	}
	c := routeros.New(routeros.Config{User: user, Password: with.password, Key: with.key, PinnedKey: t.SSHHostKey, DialTimeout: 8 * time.Second, RetryRefused: true,
		Addr: net.JoinHostPort(strings.Trim(t.Host, "[]"), strconv.Itoa(t.SSHPort))})
	defer c.Close()
	if out, err := c.Run(ctx, ":put ok"); err != nil || strings.TrimSpace(out) != "ok" {
		return "", notSent(err, out)
	}
	out, err := c.Run(ctx, routeros.AsScript(script))
	switch {
	case err == nil:
		return checked(out)
	case routeros.IsCommandError(err):
		if line, bad := routeros.CommandFailed(out); bad {
			return out, &CommandError{Line: line}
		}
		return out, &CommandError{Line: strings.TrimSpace(out + " (exit status not zero)")}
	case errors.Is(err, context.DeadlineExceeded):
		return out, fmt.Errorf("no answer in time: %w", ErrLost)
	default:
		return out, ErrLost
	}
}

func notSent(err error, out string) error {
	if err == nil {
		return &NotSentError{Reason: "unexpected answer to a login check: " + strings.TrimSpace(out)}
	}
	if line, bad := routeros.CommandFailed(out); bad {
		return &NotSentError{Reason: line}
	}
	return &NotSentError{Reason: classify(err).Error}
}

// Reachable: a fresh login answers — the check after each device of a bulk
// run (SPEC M6.3).
func Reachable(ctx context.Context, x Executor, t fleet.Target, as Cred) error {
	out, err := x.Exec(ctx, t, as, ":put ok")
	if err != nil {
		return err
	}
	if strings.TrimSpace(out) != "ok" {
		return fmt.Errorf("unexpected answer: %q", strings.TrimSpace(out))
	}
	return nil
}
