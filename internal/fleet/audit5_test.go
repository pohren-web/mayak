package fleet

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"mayak/internal/auth"
	"mayak/internal/logrules"
	"mayak/internal/secret"
	"mayak/internal/store"
)

func auditStore(t *testing.T) *Store {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "mayak.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	box, _ := secret.New(make([]byte, 32))
	return &Store{DB: db, Box: box, DefaultSSHPort: 22, DefaultAPIPort: 443}
}

// Audit D31: the same address in other letters keeps the pinned key; another
// address forgets it, and asks for the password first.
func TestNewSpellingOfTheAddressKeepsThePinnedKey(t *testing.T) {
	s, ctx := auditStore(t), context.Background()
	p := func(v string) *string { return &v }
	id, err := s.CreateDevice(ctx, DeviceInput{Name: p("gw"), Host: p("gw.example.test"), Username: p("u"), Password: p("x")})
	if err != nil {
		t.Fatal(err)
	}
	s.DB.Exec("UPDATE devices SET ssh_host_key='key', tls_fingerprint='cert', host2_active=1 WHERE id=?", id)
	pins := func() (n int) {
		s.DB.QueryRow("SELECT (ssh_host_key IS NOT NULL) + (tls_fingerprint IS NOT NULL) + host2_active FROM devices WHERE id=?", id).Scan(&n)
		return n
	}
	if err := s.UpdateDevice(ctx, id, DeviceInput{Name: p("gw"), Host: p("GW.Example.Test")}); err != nil {
		t.Fatal(err)
	}
	if pins() != 3 {
		t.Errorf("pins after a new spelling: %d of 3", pins())
	}
	if err := s.UpdateDevice(ctx, id, DeviceInput{Name: p("gw"), Host: p("other.example.test")}); err == nil {
		t.Error("another address without the password")
	}
	if err := s.UpdateDevice(ctx, id, DeviceInput{Name: p("gw"), Host: p("other.example.test"), Password: p("x")}); err != nil {
		t.Fatal(err)
	}
	if pins() != 0 {
		t.Errorf("pins of the old address kept: %d", pins())
	}
}

// Audit D36: commands and answers are not in the database as text, those of
// older versions included; the history reads them as before.
func TestCommandsAreStoredEncrypted(t *testing.T) {
	s, ctx := auditStore(t), context.Background()
	res, err := s.DB.Exec("INSERT INTO users (username, password_hash, role) VALUES ('ops', 'x', 'operator')")
	if err != nil {
		t.Fatal(err)
	}
	uid, _ := res.LastInsertId()
	p := func(v string) *string { return &v }
	dev, err := s.CreateDevice(ctx, DeviceInput{Name: p("gw"), Host: p("198.18.0.1"), Username: p("u"), Password: p("x")})
	if err != nil {
		t.Fatal(err)
	}
	const cmd, answer = "/user set ops password=Plain-Pass-1", "answer with Plain-Pass-1"
	run := func() int64 {
		id, err := s.CreateRun(ctx, RunSpec{UserID: uid, Username: "ops", Command: cmd, StopAfter: 1}, []Target{{ID: dev, Name: "gw"}, {ID: dev, Name: "gw2"}})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.FinishResult(ctx, id, 0, "ok", answer, ""); err != nil {
			t.Fatal(err)
		}
		s.FinishResult(ctx, id, 1, "ok", answer, "")
		return id
	}
	fresh, old := run(), run()
	s.DB.Exec("UPDATE command_runs SET command=? WHERE id=?", cmd, old) // as 0.7.42 stored it
	s.DB.Exec("UPDATE command_results SET output=? WHERE run_id=?", answer, old)
	if n, err := s.SealRuns(ctx); err != nil || n != 3 {
		t.Fatalf("sealed %d, want 3: %v", n, err)
	}
	if n, err := s.SealRuns(ctx); err != nil || n != 0 {
		t.Errorf("sealed again: %d %v", n, err)
	}
	var plain int
	s.DB.QueryRow("SELECT (SELECT COUNT(*) FROM command_runs WHERE command LIKE '%Plain%') + (SELECT COUNT(*) FROM command_results WHERE output LIKE '%Plain%')").Scan(&plain)
	if plain != 0 {
		t.Errorf("%d texts are stored as they are", plain)
	}
	for _, id := range []int64{fresh, old} {
		r, results, err := s.RunOf(ctx, uid, id)
		if err != nil || r.Command != cmd || *results[1].Output != answer {
			t.Errorf("run %d: %+v %v", id, r, err)
		}
	}
	other, _ := secret.New([]byte(strings.Repeat("k", 32)))
	r, err := (&Store{DB: s.DB, Box: other}).RunByID(ctx, old)
	if err != nil || !strings.Contains(r.Command, "cannot be decrypted") {
		t.Errorf("another key: %+v %v", r, err)
	}
}

// Audit D32: a user of some sites reads the rules that watch those sites.
func TestLogRulesOfTheirSitesOnly(t *testing.T) {
	s, ctx := auditStore(t), context.Background()
	p := func(v string) *string { return &v }
	var site, dev [2]int64
	for i, n := range []string{"a", "b"} {
		res, err := s.DB.Exec("INSERT INTO sites (name) VALUES (?)", n)
		if err != nil {
			t.Fatal(err)
		}
		site[i], _ = res.LastInsertId()
		if dev[i], err = s.CreateDevice(ctx, DeviceInput{Name: p("gw-" + n), Host: p("198.18.0.1"), Username: p("u"), Password: p("x")}); err != nil {
			t.Fatal(err)
		}
		s.DB.Exec("UPDATE devices SET site_id=? WHERE id=?", site[i], dev[i])
	}
	ids := map[string]int64{}
	for name, r := range map[string]logrules.Rule{"every": {}, "site a": {SiteID: &site[0]}, "site b": {SiteID: &site[1]}, "device a": {DeviceID: &dev[0]}, "device b": {DeviceID: &dev[1]}} {
		r.Name, r.Pattern, r.Count, r.Minutes, r.Enabled = name, "x", 1, 1, true
		id, err := s.SaveLogRule(ctx, r)
		if err != nil {
			t.Fatal(err)
		}
		ids[name] = id
	}
	if _, err := s.DB.Exec("INSERT INTO log_rule_fires (rule_id, device_id, at, lines, sample) VALUES (?,?,1,1,'x')", ids["every"], dev[1]); err != nil {
		t.Fatal(err)
	}
	names := func(u *auth.User) string {
		list, err := s.LogRulesFor(ctx, u)
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]bool{}
		for _, r := range list {
			got[r.Name] = true
		}
		out := ""
		for _, n := range []string{"every", "site a", "site b", "device a", "device b"} {
			if got[n] {
				out += n + ";"
			}
		}
		return out
	}
	scoped := &auth.User{ID: 1, Role: "viewer", SiteScope: []int64{site[0]}}
	if got := names(scoped); got != "every;site a;device a;" {
		t.Errorf("a user of site a: %s", got)
	}
	if got := names(&auth.User{ID: 2, Role: "admin", AllSites: true}); got != "every;site a;site b;device a;device b;" {
		t.Errorf("an admin: %s", got)
	}
	if last, err := s.LastFired(ctx, scoped); err != nil || len(last) != 0 {
		t.Errorf("a rule fired on a device they do not see: %v %v", last, err)
	}
}

// Writes audit W3 (queue 75): the router's error may repeat the command, a
// password included: it is stored encrypted, also the ones of before 0.7.50.
func TestRunErrorsAreSealed(t *testing.T) {
	s, ctx := auditStore(t), context.Background()
	res, err := s.DB.Exec("INSERT INTO users (username, password_hash, role) VALUES ('ops', 'x', 'operator')")
	if err != nil {
		t.Fatal(err)
	}
	uid, _ := res.LastInsertId()
	p := func(v string) *string { return &v }
	dev, err := s.CreateDevice(ctx, DeviceInput{Name: p("gw"), Host: p("198.18.0.1"), Username: p("u"), Password: p("x")})
	if err != nil {
		t.Fatal(err)
	}
	const line = "bad parameter Plain-Pass-2 (line 1 column 9)"
	id, err := s.CreateRun(ctx, RunSpec{UserID: uid, Username: "ops", Command: "x", StopAfter: 1}, []Target{{ID: dev, Name: "a"}, {ID: dev, Name: "b"}, {ID: dev, Name: "c"}})
	if err != nil {
		t.Fatal(err)
	}
	s.FinishResult(ctx, id, 0, "failed", "", line)
	s.FinishResult(ctx, id, 1, "failed", "", line)
	s.DB.Exec("UPDATE command_results SET error=? WHERE run_id=? AND seq=1", line, id) // as 0.7.49 stored it
	s.StartResult(ctx, id, 2)
	if _, err := s.InterruptRuns(ctx); err != nil {
		t.Fatal(err)
	}
	if n, err := s.SealRuns(ctx); err != nil || n != 1 {
		t.Errorf("sealed %d, want 1: %v", n, err)
	}
	if n, err := s.SealRuns(ctx); err != nil || n != 0 {
		t.Errorf("sealed again: %d %v", n, err)
	}
	var plain int
	s.DB.QueryRow("SELECT COUNT(*) FROM command_results WHERE error LIKE '%Plain%'").Scan(&plain)
	_, results, err := s.RunOf(ctx, uid, id)
	if err != nil || plain != 0 {
		t.Fatalf("%d stored as they are, %v", plain, err)
	}
	if *results[0].Error != line || *results[1].Error != line || *results[2].Error != cutShort {
		t.Errorf("read back: %q %q %q", *results[0].Error, *results[1].Error, *results[2].Error)
	}
}
