# Developing Mayak

The rules, the commands and the map of the code. How to send a change: `CONTRIBUTING.md`.

## Non-negotiable rules

- **Clean room** (`docs/PROVENANCE.md`). Never bring in code, texts, icons or
  screenshots of a commercial product, nor look into its files.
- **No licence checks, no telemetry.** Outbound network only for optional public
  feeds (NVD, MikroTik versions/changelogs, our update check, DB-IP's country table), each switchable.
- **Never contact demo devices** (tag `demo`, RFC 5737 addresses) outside the
  mock provider. Keep `test/api/live-safety.test.js` green.
- **Router safety.** Anything that writes to a router needs: role check, site
  scope check, confirmation in UI, activity-log entry, safety stop for bulk
  runs, and CHR integration tests before it touches real hardware.
- **Secrets.** Router passwords, SNMP communities, webhook secrets and API
  keys are encrypted at rest (AES-256-GCM, key in `DATA_DIR/.secrets.json` or
  `ENCRYPTION_KEY`), never returned by the API, never logged.
- **Tests are the contract.** Don't weaken or delete a test to get green.
  A newly found bug may be recorded first as a `todo` test with a REVIEW id;
  fixing it means removing `todo` and keeping the test.
  `test/api/review-regressions.test.js` holds the fixed v0.2.0 findings.
- **Real routers.** Tests never contact a device unless explicitly asked:
  the lab test is behind the `lab` build tag and uses ONE router with a
  read-only account (`test/lab/.env`, git-ignored). Real-device output is
  committed only after masking (`scripts/mask-routeros-fixture.mjs`).

## Commands

```bash
npm ci                      # test-suite dependencies only (Node >= 22)
npm start                   # builds dist-go/mayak, runs it: http://localhost:3000, admin/admin, mock + demo fleet
npm test                    # build + go test ./... + the black-box API suite (~30 s)
npm run test:go | test:api  # one half only (test:api needs dist-go/mayak: npm run build:dev)
npm run typecheck           # the pages' JavaScript read by TypeScript (tsconfig.json): type errors, unused names; also part of the API suite
node scripts/screenshots.mjs   # the README's pictures (docs/img), from the simulator
npm run vulncheck           # known vulnerabilities of the Go used and the modules linked (OSV; names and versions only); clean before every release
npm run build               # dist/: six targets, zips, SBOMs (*.sbom.cdx.json), SHA256SUMS.txt, licence notices
MAYAK_TEST_CMD="dist/Mayak-0.6.0-linux-amd64/mayak" npm run test:api   # test a packaged binary
go test -tags lab -count=1 -run LabRouter -v ./internal/routeros   # ONE real router, read-only (test/lab/.env)
MAYAK_LAB_PASSWORD=... bash scripts/chr/ci-chr.sh chr.img && node --test --test-concurrency=1 "test/chr/*.test.js"   # CHR in QEMU (CI job `chr`, Linux)
node scripts/chr/docker-chr.mjs [--serve|--stop]   # the CI job `chr` on this machine, in Docker (any OS)
bash scripts/chr/native-chr.sh   # the same on Linux / in a WSL distro without Docker (QEMU started directly)
CHR_GO_RUN=LabLoginOrder CHR_TESTS=none bash scripts/chr/native-chr.sh   # only a lab test (here: the login-spacing probe; MAYAK_LAB_LOGIN_RAW=1 measures RouterOS itself, 12 min)
CHR_GO_RUN=LabSyslog CHR_TESTS=none bash scripts/chr/native-chr.sh   # the remote-log probe alone: forged user names against the CHR, read with the receiver's code (ADR-0011, 4 min; MAYAK_LAB_RECORD_DIR=/abs/dir keeps the bytes)
CHR_VERSION=7.24.3 CHR_ZIP_SHA256=4e5b… CHR_TESTS="test/chr-upgrade/upgrade.test.js" node scripts/chr/docker-chr.mjs   # a real upgrade (job chr-upgrade)
git tag vX.Y.Z && git push origin vX.Y.Z   # release.yml publishes it (version in package.json, Dockerfile, config.go, CHANGELOG.md)
node scripts/load-test.mjs --devices 1000 --minutes 10 --check   # load test (PERF-5; monthly in CI: load.yml)
go test -tags load -count=1 -run StorageBudget -v ./internal/fleet   # size of 90 days of metric history
node scripts/lab-live.mjs --minutes 10   # live mode against the ONE router in test/lab/.env, read-only
```

Env: `PORT`, `HOST`, `SYSLOG_HOST` (the syslog receiver's own address; default HOST), `ALLOWED_HOSTS` (host names answered besides addresses, localhost, the computer's and the certificate's names; `*` = any; A9), `TRUSTED_PROXIES` (reverse proxies whose X-Forwarded-* are believed; docs/REVERSE-PROXY.md), `DATA_DIR`, `MAYAK_PROVIDER=mock|live`,
`MONITOR_INTERVAL_MS`, `MONITOR_CONCURRENCY`, `METRICS_RETENTION_DAYS`, `TRAFFIC_RETENTION_DAYS` (5-minute traffic rows, default 30),
`DEFAULT_SSH_PORT`, `DEFAULT_API_PORT`, `SEED_DEMO`, `LOG_LEVEL`,
`ENCRYPTION_KEY`, `HTTPS_PORT`, `TLS_CERT_FILE`, `TLS_KEY_FILE`,
`HTTP_REDIRECT`, `HTTPS_HSTS`, `SYSLOG_PORT`, `IDS_TRUST_UDP` (true: UDP syslog may block too, S3), `LOGS_RETENTION_DAYS`,
`LOGS_MAX_PER_DEVICE`, `SYSLOG_SENDERS` (devices = store syslog only from addresses of devices, the default; any), `BACKUPS_MIRROR` (on/off), `DB_COPIES_DIR` (nightly copies of the own database, default DATA_DIR/copies; start-up only), `ROUTEROS_FEED` (on/off), `ROUTEROS_FEED_URL`,
`NVD_FEED` (on/off), `NVD_FEED_URL`, `GEOIP_FEED` (on/off), `GEOIP_FEED_URL` ({month} = YYYY-MM), `MAYAK_UPDATE_CHECK` (on/off), `MAYAK_UPDATE_URL`, `READ_ONLY` (true = never write to a
router, start-up only), `MAYAK_DB_TRACE` (ms; logs slow SQLite write-lock
waits/holds with the caller, off by default — ADR-0010). Invalid values stop the start with a message. The
live ones (internal/config/runtime.go) can also be changed on the Settings
page; the environment wins. Tests run with SYSLOG_PORT=0, ROUTEROS_FEED=off and
NVD_FEED=off and MAYAK_UPDATE_CHECK=off and GEOIP_FEED=off unless they need them (upgrades.test.js, cves.test.js and ids.test.js serve
their own feeds).

## Layout

```
cmd/mayak/              entry: serve, service install|start|stop|uninstall, user, reset-admin, seed-demo, backup, restore
embed.go               embeds public/ into the binary
internal/config/       env config + validation, data dir, secrets file (fail-fast, atomic write)
internal/store/        SQLite (pure Go, modernc) + numbered migrations (store/migrations/*.sql)
internal/auth/         passwords + policy, sessions, login throttling, authz.go = the access rules
internal/fleet/        data layer: sites, devices, metrics, activity, dashboard (scope filtered in SQL)
internal/api/          HTTP handlers, strict input, sign-in/sessions, WebSocket hub + tickets, static UI
internal/poller/       monitor loop, mock provider, live SSH / REST / SNMP provider, demo guard
internal/routeros/     persistent SSH driver (TOFU host keys), REST client (pinned certificate) + RouterOS output parsers
internal/syslog/       syslog receiver (UDP/TCP 5514), message parser, sender attribution
internal/backup/       configuration backups: /export over SSH, completeness, schedules, diff
internal/dbcopy/       nightly checked copies of Mayak's own database (SPEC M7.10), never the secrets file; with a password set, a full copy beside each
internal/fullcopy/     the full copy (.mayak: database + key, sealed with a password) and putting any copy back: staged aside, swapped in by Finish before the next start reads the data folder
internal/scan/         network scan (SPEC M12): knocks at SSH/HTTPS/HTTP, sends no credentials, never a demo or documentation address; simulated with mock
internal/mapread/      reads the switch tables of the network map every 10 minutes (switchable, read-only, ADR-0012); remembers its cables every minute (cables.go, asks no router)
internal/netmap/       where a thing is connected and what it is: pure rules over those tables, no SQL, no network; group.go: which department
internal/ops/          bulk commands: filter language, sequential runs with the safety stop (ADR-0005), templates; undo.go: a change under an undo timer (ADR-0013)
internal/vlan/          VLAN plans of a bridge: read, the way Mayak comes in, commands and what takes them back (ADR-0014); a page shows them, nothing runs one
internal/wgclient/     a new WireGuard client: keys, next free address, the .conf (pure; the private key is kept nowhere)
internal/updates/      RouterOS releases: MikroTik's upgrade server (switchable), release notes, device state, the patch gap
internal/selfupdate/   new versions of Mayak itself: our release feed once a day (switchable), never installs
internal/cves/         RouterOS CVEs from NVD (switchable): daily pull, version-range match, severity (ADR-0007)
internal/locate/       where a MAC, an address or a name is seen: compares tables the API read from the routers (queue 74), asks nothing itself
internal/geoip/        country of an address: DB-IP's monthly table (switchable, CC BY 4.0), kept in DATA_DIR/geoip, looked up locally
internal/ids/          login attacks from syslog: message match, sliding window, whitelist, own addresses (ADR-0008), the routers' own logs asked (confirm.go)
internal/notify/       webhooks: events from the poller, JSON / ntfy / Discord / custom, HMAC, the hold, guarded dialer
internal/alerts/       metric thresholds: N samples in a row to fire and to recover, active alerts kept in the DB
internal/certs/        HTTPS certificate: own (DATA_DIR/tls/server.*) or self-signed
internal/guard/        the program's own errors in background work: caught, logged, told; the loop goes on (audit D6)
internal/secret/       AES-256-GCM ("iv:tag:ct" hex, same as v0.2.0)
internal/seed/         admin bootstrap, demo fleet, account commands
internal/winsvc/       native Windows service (virtual account NT SERVICE\Mayak)
internal/unixsvc/      systemd unit (Linux) and launchd job (macOS) for `mayak service`
public/                vanilla-JS SPA (no build step), dark/light theme
packaging/windows/     install/uninstall scripts (native service), README-Windows (RU)
packaging/zabbix/      the Zabbix template, built by scripts/zabbix-template.mjs (test/api/zabbix.test.js)
scripts/               build.mjs (release/dev build), zip.mjs (the archives, with unix modes on any OS), run-dev.mjs, chr/ (lab VM: Hyper-V, QEMU for CI), mask-routeros-fixture.mjs
test/api/              node:test black-box suite: HTTP, WebSocket and the `mayak` CLI — never the DB
                       pages.test.js opens every page in Edge or Chrome (MAYAK_BROWSER; skipped without one)
test/chr/              the server in live mode against a CHR (needs the VM; not in `npm test`)
test/chr-restore/      a router wiped and put back from a copy of Mayak (queue 155; resets its CHR, so it runs alone or last)
test/chr-upgrade/      a real RouterOS upgrade of an older CHR, by Mayak and by hand (each file alone: it changes its CHR; needs the internet; CI job chr-upgrade)
test/fixtures/routeros/  masked real RouterOS output (byte-exact) for the parser golden tests
test/fixtures/tls/     two throw-away self-signed certificates for the REST pinning test
test/fixtures/nvd/     ten real NVD API 2.0 records for RouterOS (public data) for the CVE parser tests
docs/                  SPEC, REVIEW, ROADMAP, CHR (RU), SIDE-BY-SIDE (RU), adr/ and the user guides (RU)
```

## Conventions

- Go: `gofmt`; errors wrapped with context; no panics in request paths.
  Goroutines start through `internal/guard` (its test finds the ones that
  do not; an exception says `// unguarded: why`).
  SQL only in `internal/fleet` / `internal/auth` / `internal/seed`; every
  explicit transaction writes (the DSN starts them IMMEDIATE).
- Schema changes = a new numbered file in `internal/store/migrations/`
  (applied in a transaction, backup taken first); never edit an applied one.
- Authorisation: handlers go through `authenticated`/`signedIn`; visibility
  rules live in `internal/auth/authz.go` and list queries use
  `DeviceFilter`/`SiteFilter` (covered by `authz_test.go`).
- API errors: `{ "error": string }` with a proper status; no stack traces;
  500 and above also `"request"`, the number in the server's log line.
  Input is strict: unknown JSON fields and query parameters are a 400.
- Front-end: build DOM with `el()`; never assign `innerHTML` with data. The
  access token lives in memory only; the refresh token is an HttpOnly cookie.
- Timestamps: the device table, sessions and the metric tiers use epoch ms
  (device table since migration 0065, REVIEW BUG-9: write `nowMs`, read
  `utcText(col)` in `internal/fleet/devices.go`); the API formats them as
  the same UTC strings. Some older tables (activity, users, sites) still
  hold `datetime('now')` strings.
- Metric history goes only through `internal/fleet/metrics.go`: add a metric
  as four columns (`_sum _n _min _max`) in every tier (new migration) and in
  `MetricNames`; keep queries on the `(device_id, ts)` key (plan test).
- Keep `packaging/windows/*.ps1` ASCII-only and compatible with Windows
  PowerShell 5.1 (no `??`, ternary, `&&`/`||`); `.cmd` files use CRLF.

## Decisions

- `docs/adr/0001-backend-runtime.md` — **Go** (accepted 2026-09-26; the Node
  backend was removed in v0.3.0).
- `0002-routeros-transport.md` — persistent SSH + structured output + TOFU:
  implemented and verified on a real RouterOS 7.24.4 router; still "Proposed"
  until the owner accepts it.
- `0005-router-writes.md` — the one path for every write to a router
  (separate connection, pinned identity, run-as, confirmation, activity log,
  safety stop, management service protected): proposed, implemented.
  Writes audit 2026-12-22 (the review of 2026-12-22, W1–W8):
  a router is held for a write (`Runner.Claim`); every caller is listed in
  `internal/poller/writes_test.go`; a REST answer cut at 60 s = result unknown.
  Independent audit the same day (the review of 2026-12-22,
  I1–I12): record first, write second; asked again right before what cannot be
  taken back; an API key never decides where writes go. Marked routers (queue
  138): `devices.write_allowed`, none by default, `poller.Gate` asks it before
  every command. I2 (syslog from behind
  a router's own NAT) closed in 0.7.52: ADR-0011 "Read back".
- `0003-metrics-storage.md` — metric tiers (5 min / 1 h / 1 day, no `ts`
  index) **accepted and implemented** in v0.5.0; its syslog part is still
  proposed.
- `0006-webhooks.md` — outbound requests to typed-in addresses: secrets
  write-only (address included), link-local refused at save and at dial, no
  redirects or env proxy, one 10 s attempt, HMAC over the body, scoped
  admins only for their sites: proposed, implemented.
- `0007-cve-matching.md` — CVEs from NVD: one full pull a day, RouterOS 7
  only, no match for a range without bounds, NVD's own score first,
  informational only: proposed, implemented.
- `0008-login-attack-watch.md` — failed logins from syslog counted per
  address over the fleet; Mayak's own address and logins never
  counted; auto mode adds to `mayak-blocklist` of opted-in routers through
  ADR-0005, never a firewall rule: proposed, implemented. Its "Trust"
  section (v0.6.3): only syslog over TCP from a router's management address
  counts towards a block or teaches Mayak's own address; anything else only
  lists ("not confirmed"). Which message that is: ADR-0011. Its "Scale"
  section (attack review A14): the safety stop of new blocks an hour follows
  the number of routers (2 a router, 20 to 240; an assumption until
  measured in audit mode) and auto mode comes back by itself after it; an
  IPv6 source is counted and blocked as its /64. Independent check V1–V10
  (0.7.54, the review of 2026-12-23): only devices an admin
  of all sites stands behind (`devices.ids_source`) and whose own log showed a
  login of Mayak (`ids_heard.own_at`) may cause a block.
- `0009-ssh-login-spacing.md` — RouterOS refuses SSH logins that follow each
  other quickly (measured on a CHR): 4 s after a login of another account to
  the same router, 1 s after one of the same; REST not spaced. 7.25.3 goes on
  refusing while anybody knocks: 10 s of quiet after a refusal, 4 s apart after
  8 logins in a minute, by address and port: proposed, implemented.
- `0010-sqlite-busy.md` — SQLITE_BUSY on the Windows runner: busy_timeout
  15 s, 16 idle connections kept, `MAYAK_DB_TRACE`; a Go write queue was
  tried and rejected (it made writers wait for checkpoint fsyncs): proposed,
  implemented.
- `0011-syslog-trust-cef.md` — RouterOS cuts a log record at a line break
  inside a user name and sends the pieces as messages of its own, in every
  format (measured on a CHR; attack review A6). A message is trusted only
  when its sender is sure (ADR-0008) and it is a CEF event whose own fields
  (`outcome=`, `src=`, written by RouterOS, client text escaped) say what
  its text says; `default` and `syslog` never; over TCP only CEF is
  readable. Each message judged by itself. "Read back" (0.7.52): before a block
  and before an address becomes Mayak's own, the routers' own logs are read
  (`internal/ids/confirm.go`, `internal/routeros/loginlog.go`; only
  `extra-info` proves a login there) and must hold the same logins; not read
  or not there = nothing written: proposed, implemented.
- `0012-network-map.md` — a neighbour is a cable when LLDP found it or no
  third device lies between; the place of a thing is stored, not the tables;
  operators and up see it. Cables are remembered as runs (`map_cables`), the
  page puts the past together (`public/js/mapstate.js`): proposed, implemented.
- `0013-undo-timer.md` — a write that may cut the router off goes through
  `ops.Guarded`: a scheduler entry on the router undoes it unless Mayak signs in
  anew and confirms; it counts by uptime, never by the clock; no secrets in an
  undo (RouterOS logs it): proposed, implemented.
- `0014-vlan-plans.md` — VLAN changes of a bridge are planned as a whole
  (`internal/vlan`), a plan that cuts Mayak's own way is refused; a page shows
  plans and sends nothing (queue 140, `poller.VLANReader`), and none runs one
  before a real lab switch and the owner's word: proposed, the ground implemented.
- Still proposed: `0004-frontend.md` (TypeScript + Svelte + Vite — Phase 1).
