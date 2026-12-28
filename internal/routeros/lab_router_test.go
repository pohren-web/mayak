//go:build lab

package routeros

// Integration tests against a real RouterOS 7 device: a lab CHR
// (scripts/chr/New-ChrVm.ps1) or ONE router of the fleet (ADR-0002, rollout
// step 2). Built only with the `lab` tag, so a plain `go test ./...` never
// contacts a device; then skipped unless MAYAK_LAB_ADDR is set, in the
// environment or in test/lab/.env (see test/lab/.env.example).
//
// Safe for a production router by construction: a READ-ONLY account is
// required (the run stops if the account has write/policy/reboot rights),
// every command is a read, the only write attempted is a no-op that the
// router must refuse, and the whole run uses a single SSH login.
//
//	go test -tags lab -count=1 -run LabRouter -v ./internal/routeros

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type labEnv struct {
	addr, user, password string
	hostKey              string // expected SHA256 fingerprint; empty = trust on first use
	record               bool
	probeWrite           bool // also try a no-op write that the router must refuse
}

func loadLabEnv(t *testing.T) labEnv {
	t.Helper()
	if f, err := os.Open(filepath.Join("..", "..", "test", "lab", ".env")); err == nil {
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if k, v, ok := strings.Cut(line, "="); ok && os.Getenv(strings.TrimSpace(k)) == "" {
				os.Setenv(strings.TrimSpace(k), strings.TrimSpace(v))
			}
		}
		f.Close()
	}
	e := labEnv{
		addr:       os.Getenv("MAYAK_LAB_ADDR"),
		user:       os.Getenv("MAYAK_LAB_USER"),
		password:   os.Getenv("MAYAK_LAB_PASSWORD"),
		hostKey:    os.Getenv("MAYAK_LAB_HOSTKEY"),
		record:     os.Getenv("MAYAK_LAB_RECORD") == "1",
		probeWrite: os.Getenv("MAYAK_LAB_PROBE_WRITE") == "1",
	}
	if e.addr == "" || e.user == "" || e.password == "" {
		t.Skip("lab router not configured (test/lab/.env.example)")
	}
	return e
}

// Commands whose raw output is recorded as golden files for the parsers
// (REVIEW BUG-6 / BUG-12). Text forms first, structured forms after.
var goldenCommands = []struct{ file, cmd string }{
	{"resource.txt", "/system resource print without-paging"},
	{"routerboard.txt", "/system routerboard print without-paging"},
	{"health.txt", "/system health print without-paging"},
	{"interface-detail.txt", "/interface print detail without-paging"},
	{"ip-address-detail.txt", "/ip address print detail without-paging"},
	{"resource-as-value.txt", ":put [/system resource print as-value]"},
	{"interface-as-value.txt", ":put [/interface print as-value]"},
	{"ip-address-as-value.txt", ":put [/ip address print as-value]"}, // syslog attribution (SPEC M8.2)
	// device page (SPEC M4.1, M4.3)
	{"ip-service-as-value.txt", ":put [/ip service print as-value]"},
	{"ip-neighbor-as-value.txt", ":put [/ip neighbor print as-value]"},
	{"bridge-vlan-as-value.txt", ":put [/interface bridge vlan print as-value]"},
	{"interface-stats-as-value.txt", ":put [/interface print stats as-value]"},
	// SNMP OIDs of the same data, straight from the device (REVIEW BUG-7)
	{"resource-oid.txt", "/system resource print oid without-paging"},
	{"routerboard-oid.txt", "/system routerboard print oid without-paging"},
	{"health-oid.txt", "/system health print oid without-paging"},
	{"interface-oid.txt", "/interface print oid without-paging"},
	{"license-oid.txt", "/system license print oid without-paging"},
}

// Candidate spellings of structured JSON output; which one works (if any) on
// this RouterOS version is exactly what ADR-0002 asks to verify.
var serializeForms = []string{
	":put [:serialize to=json [/system resource print as-value]]",
	":put [:serialize to=json value=[/system resource print as-value]]",
}

func TestLabRouter(t *testing.T) {
	env := loadLabEnv(t)
	var pinned string
	c := New(Config{Addr: env.addr, User: env.user, Password: env.password, KeepAlive: 30 * time.Second,
		PinnedKey: env.hostKey, OnFirstUse: func(fp string) { pinned = fp }})
	defer c.Close()
	run := func(t *testing.T, cmd string) string {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		out, err := c.Run(ctx, cmd)
		if err != nil {
			t.Fatalf("%s: %v", cmd, err)
		}
		return out
	}

	// the first contact after a boot: a fresh CHR generates its SSH keys, which
	// under emulation can take longer than one command's deadline
	for start := time.Now(); ; {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		_, err := c.Run(ctx, ":put ok")
		cancel()
		// only a router that does not answer yet is waited for: a refused login
		// is never repeated (a real router may block repeated failures)
		if err == nil || errors.Is(err, ErrHostKeyChanged) || errors.Is(err, ErrAuthFailed) ||
			strings.Contains(err.Error(), "unable to authenticate") || time.Since(start) > 2*time.Minute {
			break
		}
		t.Logf("waiting for SSH: %v", err)
		time.Sleep(5 * time.Second)
	}
	version := strings.TrimSpace(run(t, ":put [/system resource get version]"))
	board := strings.TrimSpace(run(t, ":put [/system resource get board-name]"))
	if env.hostKey != "" {
		pinned = env.hostKey
	}
	t.Logf("RouterOS %q on %q at %s, host key %s", version, board, env.addr, pinned)
	if env.hostKey == "" {
		t.Logf("host key trusted on first use: compare it with the router, then set MAYAK_LAB_HOSTKEY")
	}
	if !strings.HasPrefix(version, "7.") {
		t.Fatalf("RouterOS 7 required, got %q", version)
	}

	t.Run("one persistent session for many commands", func(t *testing.T) {
		for i := 0; i < 10; i++ {
			run(t, ":put [/system identity get name]")
		}
		if d := c.Dials(); d != 1 {
			t.Fatalf("%d logins for 11 commands, want 1", d)
		}
	})

	t.Run("account is read-only", func(t *testing.T) {
		policy := strings.TrimSpace(run(t, `:put [/user group get [/user get [find where name="`+env.user+`"] group] policy]`))
		t.Logf("policy: %s", policy)
		for _, p := range strings.FieldsFunc(policy, func(r rune) bool { return r == ',' || r == ';' }) {
			if p == "write" || p == "policy" || p == "reboot" || p == "sensitive" {
				t.Fatalf("test account has %q policy; use a read-only group", p)
			}
		}
		if !env.probeWrite {
			t.Log("write probe skipped (MAYAK_LAB_PROBE_WRITE=1 enables it)")
			return
		}
		// a no-op write must be refused by the router itself
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		out, err := c.Run(ctx, "/system identity set name=[/system identity get name]")
		if err == nil && !strings.Contains(strings.ToLower(out), "permission") {
			t.Fatalf("write was not refused: %q", out)
		}
		t.Logf("write refused as expected: %v %s", err, strings.TrimSpace(out))
	})

	t.Run("changed host key stops before the password", func(t *testing.T) {
		impostor := New(Config{Addr: env.addr, User: env.user, Password: env.password,
			PinnedKey: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"})
		defer impostor.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if _, err := impostor.Run(ctx, ":put 1"); !errors.Is(err, ErrHostKeyChanged) {
			t.Fatalf("want ErrHostKeyChanged, got %v", err)
		}
	})

	t.Run("deadline keeps the session", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if _, err := c.Run(ctx, ":delay 5s"); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("want deadline exceeded, got %v", err)
		}
		if out := strings.TrimSpace(run(t, ":put ok")); out != "ok" {
			t.Fatalf("after deadline: %q", out)
		}
		if d := c.Dials(); d != 1 {
			t.Fatalf("%d logins, want 1", d)
		}
	})

	t.Run("structured output", func(t *testing.T) {
		for _, form := range serializeForms {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			out, err := c.Run(ctx, form)
			cancel()
			var v any
			if err == nil && json.Unmarshal([]byte(strings.TrimSpace(out)), &v) == nil {
				t.Logf(":serialize works on %s: %s", version, form)
				record(t, env, version, board, "resource.json", out)
				return
			}
			t.Logf("not supported: %s -> %v %q", form, err, strings.TrimSpace(out))
		}
		t.Logf(":serialize to=json unavailable on %s: parse `print as-value` instead (ADR-0002 fallback)", version)
	})

	// Backups (SPEC M7): /export with the read-only account. RouterOS leaves
	// secrets out without the "sensitive" policy; the export must still be
	// complete: the header, and no "#error exporting" line.
	t.Run("export with a read-only account", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()
		out, err := c.Run(ctx, "/export")
		if err != nil {
			t.Fatalf("/export: %v", err)
		}
		first, _, _ := strings.Cut(strings.TrimLeft(out, "\r\n"), "\n")
		if !strings.HasPrefix(first, "# ") || !strings.Contains(first, " by RouterOS ") {
			t.Fatalf("no export header: %q", first)
		}
		if strings.Contains(out, "#error exporting") {
			t.Fatal("the router could not export every menu with this account")
		}
		t.Logf("export: %d bytes, %d lines, header %q", len(out), strings.Count(out, "\n"), strings.TrimSpace(first))
		record(t, env, version, board, "export.rsc", out) // test/lab/recorded: git-ignored (addresses, names)
	})

	t.Run("golden files", func(t *testing.T) {
		for _, g := range goldenCommands {
			if strings.HasPrefix(board, "CHR") && strings.HasPrefix(g.cmd, "/system routerboard") {
				t.Logf("skipped on CHR (no RouterBOARD): %s", g.cmd)
				continue
			}
			record(t, env, version, board, g.file, run(t, g.cmd))
		}
	})
}

// record writes test/lab/recorded/<version>/<board>/<file> when MAYAK_LAB_RECORD=1.
// That folder is git-ignored: real-device output carries serial numbers,
// public addresses and MACs. Fixtures are committed only after masking.
func record(t *testing.T, env labEnv, version, board, file, out string) {
	t.Helper()
	if !env.record {
		return
	}
	ver := strings.Fields(version)[0] // "7.20.1 (stable)" -> "7.20.1"
	model := strings.Map(func(r rune) rune {
		if strings.ContainsRune(`/\: `, r) {
			return '_'
		}
		return r
	}, board) // "CHR", "RB5009UPr+S+IN", "hAP ax^2" -> "hAP_ax^2"
	dir := filepath.Join("..", "..", "test", "lab", "recorded", ver, model)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, file), []byte(out), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Logf("recorded %s (%d bytes)", filepath.Join(dir, file), len(out))
}
