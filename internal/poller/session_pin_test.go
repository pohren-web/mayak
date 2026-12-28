package poller

import (
	"testing"

	"mayak/internal/fleet"
	"mayak/internal/routeros"
)

// A new router was logged in to twice: the first session stored its host key,
// and the stored key alone made the next read open another one. RouterOS
// counts logins and refuses the ones too many (ADR-0009). A key that is not
// the one the session met still ends it.
func TestSessionKeptWhenItsKeyIsStored(t *testing.T) {
	l := &Live{}
	target := fleet.Target{ID: 1, Host: "192.0.2.1", SSHPort: 22, Username: "ro", PasswordEnc: "x"}
	as := proof{password: "p"}
	first := l.session(target, as)
	if l.session(target, as) != first {
		t.Fatal("the same target got another session")
	}
	// what the first login leaves behind: the client knows the key
	met := routeros.New(routeros.Config{PinnedKey: "SHA256:met"})
	l.clients[slotOf(target)].c = met

	stored := target
	stored.SSHHostKey = "SHA256:met"
	if l.session(stored, as) != met {
		t.Fatal("the session was thrown away when the key it met was stored")
	}
	if l.session(stored, as) != met {
		t.Fatal("and later")
	}
	if l.session(target, as) == met {
		t.Fatal("the stored key was forgotten by an admin: the session must go")
	}

	l.clients[slotOf(target)].c = met
	other := target
	other.SSHHostKey = "SHA256:other"
	if l.session(other, as) == met {
		t.Fatal("another key is stored for the router: the session must go")
	}
	for name, change := range map[string]func(*fleet.Target){
		"address": func(x *fleet.Target) { x.Host = "192.0.2.2" }, "account": func(x *fleet.Target) { x.Username = "rw" },
		"password": func(x *fleet.Target) { x.PasswordEnc = "y" },
	} {
		l = &Live{}
		l.session(target, as)
		l.clients[slotOf(target)].c = met
		x := stored
		change(&x)
		if l.session(x, as) == met {
			t.Fatal(name, "changed: the session must go")
		}
	}
}
