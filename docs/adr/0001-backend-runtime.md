# ADR-0001 Backend runtime: stay on Node.js or move to Go

- Status: **Accepted** (2026-09-26, by the owner, after the spike below).
- Decision: **Go** for the backend; keep the HTTP/WS API contract and the
  front-end; keep the black-box test suite as the acceptance gate.

## Context

Requirements that dominate the choice: no device limit (thousands of
concurrent sessions), cross-platform native service (Windows first), single
small binary, reliability. Today: Node.js 24 + Express + `node:sqlite`,
packaged with Node SEA (92 MB exe, 123 MB Linux binary) and WinSW for the
Windows service. The backend is still small (~1.5k lines), so switching costs
are at their lowest now and grow with every feature.

## Options

| | Node.js (TypeScript) | Go |
|---|---|---|
| Binary | 90–125 MB (full runtime + ICU) | ~20–35 MB static, UI embedded via `go:embed` |
| Packaging maturity | SEA is Stability 1.1 (even in Node 26); `node:sqlite` RC since 25.7, experimental in 24 | `go build` cross-compiles every OS/arch from one machine (`CGO_ENABLED=0`) |
| Windows service | external wrapper (WinSW, needs .NET 4.6.1) | native `golang.org/x/sys/windows/svc`; binary installs itself (`mayak service install`) |
| SQLite | `node:sqlite` (built in) | `modernc.org/sqlite` (pure Go, SQLite 3.53; 1.3–2× slower than C on CPU-bound work — irrelevant at this load) |
| SSH | `ssh2` (mature) | `golang.org/x/crypto/ssh` (mature) |
| RouterOS API | community libs | `github.com/go-routeros/routeros/v3` (MIT) |
| SNMP | `net-snmp` | `gosnmp` |
| 2FA / WebAuthn | otplib, @simplewebauthn | `pquerna/otp`, `go-webauthn/webauthn` |
| MCP server | official TS SDK | official Go SDK (v1.x, with Google) |
| Concurrency for 1k+ routers | event loop; fine for I/O, CPU spikes (bcrypt, parsing) block everything | goroutines + `context` deadlines per device, parallel parsing |
| Memory, 30 devices (estimate — measure in the load test) | ~80–130 MB | ~20–40 MB typical for Go services of this kind |
| Release tooling | custom build script | GoReleaser OSS: archives, deb/rpm/apk (nfpm), Docker multi-arch, checksums, SBOM (MSI is Pro-only → ship zip + `service install`, or WiX directly) |
| Cost of switch now | 0 | rewrite ~1.5k lines of backend; front-end and tests reused |

## Decision

Go backend, one module, packages roughly: `cmd/mayak`, `internal/api` (REST +
WS), `internal/auth`, `internal/store` (SQLite + migrations), `internal/poller`,
`internal/routeros` (ssh/api/rest/snmp drivers + parsers), `internal/syslog`,
`internal/jobs` (backups, upgrades, commands), `internal/notify`,
`internal/metrics`, `internal/mcp`, UI embedded from `public/` (`embed.go`).

Migration path (changed from the original proposal after the review: *port
together with the Phase 0 fixes*, not "port first, fix later"):

1. The Go backend grows on branch `spike/go-backend` (CI already runs it on
   Windows, Linux and macOS, plus the native Windows service job).
2. Each Phase 0 item is implemented **in Go**; the Node backend is only the
   behavioural reference: no new features and no Phase 0 fixes in Node
   (exception: a safety fix the owner needs before the Go version ships).
3. Acceptance = the black-box suite run against the Go binary
   (`MAYAK_TEST_CMD`): every regular test green, every `todo` fixed on the way
   turned into a regular test. The suite never touches the database directly
   (REVIEW MNT-7), so the Go schema is free to evolve through migrations.
4. When the Go binary passes the whole suite, it replaces the Node backend in
   `main` (PR), the release pipeline switches to Go, and `src/` is deleted.
   The front-end (`public/`) and `test/` stay.

## If staying on Node (rejected)

TypeScript strict; Fastify or Express 5; Node 26 LTS (from Oct 2026:
`node:sqlite` RC, `--build-sea`, ESM entry); CI matrix builds SEA per OS;
keep WinSW; accept the size and the two non-stable features (REVIEW PKG-3).

## Spike results (2026-09-26, branch `spike/go-backend`)

Scope: prove or disprove the Go risks before deciding; no feature work.
Layout as proposed above: `cmd/mayak`, `internal/{config,store,auth,api,app,
routeros,winsvc}`, UI embedded from `public/` via `embed.go` at the module
root. Go 1.27, `modernc.org/sqlite` (no cgo), `golang.org/x/crypto/ssh`,
`golang.org/x/sys/windows/svc`, `golang-jwt/jwt/v5`.

| Go/no-go criterion | Result |
|---|---|
| Existing black-box tests pass against the Go binary, unchanged | ✅ `auth`, `static`, `startup`: 17/17 regular tests. The todo tests SEC-17 and BUG-13 pass too (fixed while porting). SEC-4's todo also "passes", but only because `/api/devices` answers 501 in the spike — a false positive. |
| SQLite without cgo + migrations + backup before migrating | ✅ `PRAGMA user_version` migrations, each in a transaction; `VACUUM INTO` backup before a pending migration (a test found and fixed a same-second backup-name collision); a v0.2.0 Node database is adopted as schema v1 with its data; a newer schema is refused. |
| Persistent SSH per device (BUG-5) with TOFU (SEC-5) | ✅ against an in-process SSH server: 20 commands = 1 connection + 1 login; commands serialised per device; host key pinned on first use, a changed key fails **before** the password is sent; a hung command times out without dropping the connection; reconnect after the peer drops. A command that reached the router is never re-sent automatically (only a channel that never opened is retried) — found by the spike's tests. |
| Scale model | ✅ 1,000 persistent sessions on loopback: first poll with handshakes ~0.5 s, second poll ~0.05 s, ~39 MB heap for client *and* server in one process. Says nothing about internet latency; the load test (Phase 0 item 6) still applies. |
| Native Windows service, self-installing, not LocalSystem (PKG-4, SEC-18) | 🟡 implemented (`mayak service install|start|stop|uninstall`, virtual account `NT SERVICE\Mayak`, recovery restart 10/30/60 s, data/log ACL = SYSTEM + Administrators + service account). Verified by the CI job `go-windows-service` (install, account, ACL, crash → auto-restart, uninstall) — **pending the first GitHub run**; deliberately not installed on the owner's workstation. |
| One machine builds every target | ✅ win/linux/darwin × amd64/arm64 from Windows, `CGO_ENABLED=0`. |
| Size / memory / start-up (Windows 10, idle, empty fleet, after 20 logins) | Binary **11.2 MB** (Node SEA: 92 MB). Working set **12.8 MB** vs 83 MB for Node (Node also runs its poller). Start to first `/api/health`: 0.5 s vs 1.2 s. |

Not covered by the spike (by design): RouterOS-specific output and
`:serialize` on CHR (ADR-0002, needs CHR), everything beyond health/auth/UI
(sites, devices, dashboard, metrics, WS, poller, mock provider), the users CLI
in Go, systemd/launchd units.

Estimate confirmed: parity with the current API (all 47 regular tests green on
the Go binary) ≈ 3–4 sessions on top of the spike, done together with Phase 0
items 8–11 rather than as a separate port.

## Parity reached (2026-09-26)

The Go binary (13 MB) now serves the whole v0.2.0 API — sites, devices,
metrics, dashboard, activity, WebSocket, poller with the mock and live
providers, the `mayak user|reset-admin|seed-demo` CLI — and the vanilla UI runs
on it unchanged (smoke-tested: login, dashboard, live updates).

- **Black-box suite:** all 36 regular API tests pass against the Go binary;
  CI job `go backend` runs the full `npm run test:api` on Windows, Linux and
  macOS. (The other 11 of the "47 regular" tests are Node unit tests of `src/`
  internals and do not apply.)
- **Bugs not ported:** 16 of the 19 `todo` bug reports pass on Go — see the
  status table at the top of `docs/REVIEW.md`. Open: SEC-2, SEC-3, SEC-4.
- **Real device:** the live SSH provider uses the persistent driver and the
  parsers verified on RouterOS 7.24.4 (ADR-0002).
- **Not ported yet:** SNMP polling (SNMP devices report `unknown`; REVIEW BUG-7
  redesigns it anyway), REST certificate pinning, epoch-ms timestamps (BUG-9;
  the API keeps v0.2.0's `YYYY-MM-DD HH:MM:SS` strings so the UI works as is).

Next per the migration path: finish Phase 0 in Go (sessions and login first),
then open the PR that replaces the Node backend in `main`.

## Node backend removed (v0.3.0, 2026-09-26)

Sessions/throttling/forced password change (SEC-2/3/4) and SNMP (BUG-7) were
done in Go; every former `todo` bug report passes, so the marks were removed
and the Node backend (`src/`, the Node SEA build, WinSW) was deleted.
`npm` remains only as the runner of the black-box suite and the build
script (`scripts/build.mjs` cross-compiles the six targets).

## Consequences

Go: smaller, faster, native services, simpler cross-compilation; one more
language in the repo (front-end stays TS/JS). Node: no rewrite, larger
artefacts, packaging on less stable ground.
