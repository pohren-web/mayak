# Code review — Mayak v0.2.0

Reviewed: the whole repository at v0.2.0 (≈2.9k lines). Findings are ordered by
severity inside each group. Line numbers refer to v0.2.0.

**Executable findings.** Every finding marked 🧪 has a black-box test. They
were written as `todo` bug reports against v0.2.0 and pass since v0.3.0; now
they are regular regression tests (`test/api/review-regressions.test.js`,
`auth`, `live-safety`, `startup`). Do not weaken a test to make it pass.

**Second review (2026-09-26).** An independent pass confirmed all 39 original
findings and added SEC-13…18, BUG-11…18, MNT-7…8, PKG-7…8 (new rows below,
marked *2nd*). Severity changes and disagreements with the original fixes are
listed in [Second review notes](#second-review-notes) at the end.

Severity: **Critical** (exploitable / data loss) · **High** (must fix before
real devices) · **Medium** (before a wider rollout) · **Low**.

Deployment context that raises some severities: the target fleet (~30 routers)
sits on **static public IPs**, so polling crosses the internet. Anything that
lets a man-in-the-middle read router credentials is High.

## Review of the v0.6.0 stack (2026-11-02)

The PR stack #5–#30 (everything new in v0.6.0) had its own review, PR #32:
the review of 2026-11-02,
with findings R1–R21. R1–R10 and R18 were fixed before the merge (status in
section 5 of the report); the low ones R11–R17, R20 and R21 were fixed after
it in PR #37; R19 no longer applies (the stack is merged). Each fix has a
test; all are listed in `CHANGELOG.md`, 0.6.0, "Исправления безопасности".
None of them is tracked in the tables below. SEC-9 (the activity log was not
scoped by site) is closed since 0.7.4.

## Status of the v0.2.0 findings (table made for v0.5.0, 2026-09-26)

Later reviews keep their own status: the v0.6.0 stack (above) and the full
audit of 2026-12-21, D1–D58
(the review of 2026-12-21;
all closed except D22, the paid CI; D58, folder rights on the
owner's computer, was closed there 2026-12-22, and the installer warns).

v0.3.0 replaced the Node backend with Go (ADR-0001); v0.4.0 finished the
Phase 0 driver items (REST pinning, statuses, per-device schedule, CHR in CI)
and release publishing; v0.5.0 the metric history (ADR-0003) and the load
test. The tables further down
still describe the v0.2.0 Node code they were written against. "Proof" names
what verifies each fix: a black-box regression test (the former `todo` bug
reports, now regular tests in `test/api/review-regressions.test.js`,
`auth`, `live-safety`, `startup`, `sessions`, `snmp`, `identity`,
`rest-pinning`), a Go test, or a CI job (`chr` = a real RouterOS 7 CHR in QEMU).

| Finding | Status on Go | Proof |
|---|---|---|
| SEC-1 WS leaks other sites | ✅ fixed | regression test SEC-1 |
| SEC-2 stateless JWTs, no revocation | ✅ fixed: server-side sessions (hashed random tokens, rotation, reuse → revoke), refresh token in an HttpOnly SameSite=Strict cookie for the browser, one-time WebSocket tickets, sockets closed when their session ends | `sessions.test.js` (7), regression test SEC-2, `session_test.go` |
| SEC-3 no login throttling | ✅ fixed: per-user 5 / per-address 20 failures in 15 min → 429 + Retry-After, checked before hashing; failures logged | regression test SEC-3, `sessions.test.js`, `session_test.go` |
| SEC-4 admin/admin forever | ✅ fixed: forced change before any other API (also for adopted v0.2.0 databases and after `reset-admin`), policy 10–128 characters, bcrypt cost 12 with rehash on sign-in | regression test SEC-4, `sessions.test.js`, CI `windows-package` |
| SEC-5 host keys / certificates | ✅ fixed: SSH host key and REST certificate pinned on first use; a change → `key-changed` before the credentials are sent; what the device presented is kept and an admin accepts exactly that (`POST /api/devices/{id}/accept-identity`, activity log, UI confirmation); a new address or port forgets the pins | `sshclient_test.go`, `rest_test.go`, `rest-pinning.test.js`, `monitor_test.go`, CI `chr` (certificate replaced on a real RouterOS), real router (ADR-0002) |
| SEC-6 stack traces, UNIQUE → 500 | ✅ fixed (JSON errors, 409) | regression test SEC-6 |
| SEC-9 scope differences | ✅ devices and tags fixed in v0.3.0, the activity log scoped by site in 0.7.4 (SPEC M1.4) | regression tests SEC-9a/9b, `authz_test.go`, `activity-scope.test.js`, `scope-everywhere.test.js` |
| SEC-10 operators manage devices | ✅ fixed (admin only) | regression test SEC-10, `authz_test.go` |
| SEC-11 unreadable password → empty login | ✅ fixed (`credentials-unreadable`, no login) | code review (`internal/poller/live.go`) |
| SEC-12 no input validation | ✅ fixed (strict JSON, unknown fields/params rejected) | regression test SEC-12 |
| SEC-13 site deletion widens scope | ✅ fixed (`users.scope_mode`, migration 0002) | regression test SEC-13, `authz_test.go` |
| SEC-14 site edit without scope check | ✅ fixed | regression test SEC-14 |
| SEC-15 SNMP community in clear | ✅ fixed (encrypted; v0.2.0 rows encrypted at start) | regression test SEC-15 |
| SEC-16 demo guard only in the poller | ✅ fixed (provider + Test Connection, RFC 5737/3849) | regression tests SEC-16a/b, `poller_test.go` |
| SEC-17 corrupt secrets overwritten | ✅ fixed (fail-fast, atomic write) | regression test SEC-17 |
| SEC-18 service as LocalSystem | ✅ fixed (native service, `NT SERVICE\Mayak`) | CI `windows-package` |
| BUG-1 / BUG-2 site delete / rename | ✅ fixed (409) | regression tests BUG-1, SEC-6 |
| BUG-3 whole-fleet poll bursts | ✅ fixed: schedule per device (`poll_interval_ms` or the global interval) with ±10 % jitter, first polls spread over one interval, one probe in flight per device, bounded workers | `schedule_test.go` |
| BUG-4 coarse status model | ✅ fixed: `online`, `offline`, `not-accessible`, `auth-failed`, `key-changed`, `other-device` (serial / software ID changed; nothing stored until accepted), `stale` (no recorded poll for 2.5 intervals, ≥ 90 s), `disabled`, `credentials-unreadable`, `unknown` | `monitor_test.go`, `identity.test.js`, `schedule_test.go` |
| BUG-5 SSH login per poll | ✅ fixed (one persistent session per device) | `sshclient_test.go`, real router |
| BUG-6 / BUG-12 fragile / wrong parsing | ✅ fixed (parsers + golden tests on real RouterOS 7.24.4 output) | `parse_test.go` |
| BUG-7 SNMP RAM index 1, scalar sensors | ✅ fixed: RAM by hrStorageType (row 65536 on the real router), sensors from mtxrGaugeTable, CPU averaged; OIDs checked against `print oid` of a real router | `snmp_test.go`, `snmp.test.js` (real SNMPv2c agent) |
| BUG-10 alert dialogs, parallel refreshes | ✅ one refresh at a time (single-flight); 0.7.48 (queue 68): own dialogs instead of `alert/prompt/confirm` everywhere | `test/api/frontend-rules.test.js`; `public/js/dialog.js` |
| BUG-11 edit wipes fields | ✅ fixed (absent field = unchanged, `hasSnmpCommunity`) | regression test BUG-11 |
| BUG-13 unchecked settings | ✅ fixed | regression test BUG-13 |
| BUG-14 non-string login → 500 | ✅ fixed | regression test BUG-14 |
| BUG-15 WS reconnect with an expired token | ✅ fixed: fresh ticket per connection (after a refresh if needed), backoff, stops after repeated 4001 | code review (`public/js/ws.js`), browser check |
| BUG-17 pruning only after 6 h | ✅ fixed (prune at start) | code review |
| MNT-1 no migrations | ✅ fixed (`user_version`, transaction, backup first) | `store_test.go` |
| MNT-7 tests write SQLite | ✅ fixed (CLI; Go implements the same CLI) | `test/api/cli.test.js` on Go |
| PKG-3 / PKG-4 / PKG-6 Node SEA, WinSW, size | ✅ Go: static binary 13 MB, native service, six targets from one machine | CI `release`, `windows-package` |
| PKG-9 upgrade stripped ACLs | ✅ fixed in `install.ps1` and the Go installer | CI `windows-package` |
| PKG-7 Docker as root, stray ports | ✅ fixed: multi-stage Go image, non-root user, HEALTHCHECK, only port 3000 | CI `docker` |
| PKG-8 unpinned downloads, npm install scripts | ✅ resolved: nothing is downloaded at build time besides Go modules verified by `go.sum`; npm only installs the two test libraries | `scripts/build.mjs` |
| PKG-5 installer never ran on Windows | ✅ install → upgrade → uninstall runs on every push (syslog firewall ports come with syslog) | CI `windows-package` |
| PERF-1 one row per metric per poll | ✅ fixed: one wide row per device per 5 minutes, hour and day rollups with their own retention, no `ts` index (ADR-0003); ≈ 2 GB per 1,000 devices per 90 days measured | `metrics_test.go`, `store_test.go` (migration), `storage_load_test.go` (`-tags load`) |
| PERF-5 no load test | ✅ `scripts/load-test.mjs` (1,000 / 2,000 simulated devices; CPU, RSS, API latency, polling on time) and the storage test, monthly in CI; numbers in `docs/ROADMAP.md` | `.github/workflows/load.yml` |
| BUG-16 30-day chart returns every sample | ✅ fixed: 7 d / 30 d read the hour tier (≤ 720 points), `stepMs` for gaps | `metrics_test.go` |
| SEC-8 HTTP only | ✅ fixed: HTTPS listener next to HTTP; own certificate (files, hot reload) or a self-signed one made, kept and renewed by the server; Secure cookie, WSS; optional redirect and HSTS (opt-in: HSTS with a self-signed certificate would lock browsers out). Reverse-proxy mode stays for later | `certs_test.go`, `https.test.js`, CI `windows-package` (service with HTTPS) |
| MNT-4 env-only configuration | ✅ fixed: settings layer env > database > default; Settings page shows values from the environment read-only, applies changes at once (poller interval and concurrency, retention, default ports, session lifetime, log level) and logs them | `settings.test.js`, `schedule_test.go` (limiter resize, shorter interval) |
| BUG-8 data not collected | ✅ interface addresses (IPv4 + IPv6) are collected on every poll for syslog attribution (v0.6.0); traffic counters on every poll, IP services, discovery neighbours and bridge VLANs every 5 minutes (v0.6.0); the read-only policy and device-mode were already read; every health sensor 0.7.15, SFP optics 0.7.25; PoE read, not yet seen on a real router with PoE-out | `routeros` parse test, `syslog.test.js`, `device-page.test.js`, CHR test |
| BUG-9 time strings without zone | ✅ fixed 0.7.33: the device table's time columns (last check, last seen, added, changed, update check, second address) are epoch ms, migration 0065; SQL writes `unixepoch('subsec')`, the API formats the same UTC text as before | `device_times_test.go` (migration: same instant, NULL kept, trigger), `TestPollFreshness`, `TestMarkStale`, the API suite |
| PKG-2 builds and publishing | ✅ CI builds and tests every target; a `vX.Y.Z` tag publishes a GitHub release with the zips and `SHA256SUMS.txt` (notes from `CHANGELOG.md`) | `.github/workflows/release.yml` |

Checked against the code on 2026-12-22 (queue 69). Closed since the table was
made: SEC-7 (a Content-Security-Policy without inline script or style, the
`html` hatch gone; attack review A9), BUG-18 (the dashboard drawn again ends
the live updates of the one before, 0.7.47), PERF-2 (scope and filters in SQL,
`internal/fleet`), MNT-2 (the pages are type-checked in the API suite,
0.7.49), MNT-6 (parser golden tests, the CHR suites; no Playwright).

Closed in 0.7.72 (queue 119-121): PERF-3 (the newest state of each device,
together, once a second; before, a thousand devices polled at once overran
the queue of a page and the news behind them went lost), PERF-4 (only changed
interfaces are written), MNT-5 (a number per request in the answer and the log
line; the lines stay key=value text), MNT-6 again (every page opened in a real
browser, `test/api/pages.test.js`).

Still open, none rated High: PKG-1 (code signing). (MNT-3, Express,
does not apply to the Go server.)

Found and fixed while building v0.3.0 (not in v0.2.0): concurrent write
transactions failed with SQLITE_BUSY instead of waiting (`mayak user add`
while the server stored poll results) — transactions now start IMMEDIATE
(`store_test.go`); the fixture masking script mistook SNMP OID fragments for
IPv4 addresses (caught by `snmp_test.go`).

Found and fixed while building v0.6.0 (2026-10-01): **TEST-1** — in the
full CHR suite in Docker (QEMU without KVM) the late write tests (update
channel, account for changes, reboot) failed: SSH logins of mayak-rw and of
the polling mayak-ro were refused together, the polling session dropping just
before. Cause: the SSH keep-alive. RouterOS 7.24.4 closes an SSH connection
when it receives a `keepalive@openssh.com` request, so the "persistent"
polling session sent one every 30 s and logged in again every 30 s on every
router (a login/logout pair in each router's log, BUG-5 back through a side
door); the teardown and new login collided with the writes' logins. Probe on
the CHR: keep-alive every 10 s → 7 logins in 70 s; none → 1. Fix: TCP
keep-alive instead (the OS probes, RouterOS never sees them); a command
failing mid-way drops the connection without asking it
(`TestNoSSHKeepAliveRequests`). The full suite passes again (12 of 12 and
the lab test). Under emulation a write login is still refused now and then
and taken by the retries (the account-for-changes test ran 87 s instead of
~13 s): watch it when CI runs with KVM again.

---

## Security

| ID | Sev | Where | Problem | Fix |
|---|---|---|---|---|
| SEC-1 🧪 | High | `src/ws/hub.js:35`, `src/mikrotik/poller.js:79,92` | WebSocket `broadcast()` sends every device event to every connected client. A viewer scoped to one site receives live status of the whole fleet. | Keep `{userId, role, siteScope}` per socket; filter every event by the device's `site_id` (same rule as `canAccessSite`). Re-read scope on change. |
| SEC-2 🧪 | High | `src/routes/auth.js:24,40`, `public/js/api.js:5`, `public/js/ws.js:15`, `src/ws/hub.js:12,17` | Refresh tokens are stateless 7-day JWTs: no rotation, no revocation; password change does not sign out other sessions; refresh token lives in `localStorage` (readable by any XSS); WS auth token travels in the query string (ends up in proxy logs); a WS stays authorised after the token expires. | Server-side sessions table (hashed refresh token, rotation on every use, reuse detection → revoke family). Refresh token in `HttpOnly; Secure; SameSite=Strict` cookie, access token in memory only. `token_version` on users, bumped on password/2FA change. WS: authenticate with a short-lived one-time ticket (`POST /api/ws-ticket`) and check `Origin`; close sockets whose session is revoked/expired. |
| SEC-3 🧪 | High | `src/routes/auth.js:9-13` | No brute-force protection. `bcrypt.compareSync` blocks the event loop (a login flood stalls polling and the UI). Unknown usernames skip the hash → timing oracle for user enumeration. | Per-IP + per-username sliding-window limiter with exponential backoff (429 + `Retry-After`); async `bcrypt.compare`; compare against a dummy hash when the user does not exist; log failed logins to the activity log. |
| SEC-5 | High | `src/mikrotik/ssh.js:39`, `src/mikrotik/rest.js:17` | SSH host keys are never verified; REST uses `rejectUnauthorized:false`. Over the internet a MITM gets the router admin password. | Trust-on-first-use pinning: store SSH host-key fingerprint and REST cert fingerprint per device on first successful connect; on change mark the device `key-changed`, stop sending credentials, alert, require an explicit "accept new key". |
| SEC-13 🧪 *2nd* | High | `src/db/schema.sql:16-20`, `src/auth/middleware.js:19-21` | Deleting a site cascades its `user_sites` rows away, and "no rows" means *unrestricted*: a viewer scoped only to that site silently gets the whole fleet (confirmed: 0 → 12 devices, `siteScope: null`). The model also cannot express the spec's "empty list = sees nothing". | Explicit `users.scope_mode` (`all` \| `sites`); a scoped user whose last site is deleted sees nothing. Migrate existing rows (no rows → `all`). |
| SEC-14 🧪 *2nd* | High | `src/routes/sites.js:31-36` | `PUT /api/sites/:id` checks neither scope nor existence: a scoped admin renamed a site outside its scope (200); an unknown id returns 200 with an empty body; no activity-log entry. | Same rule as create/delete (superadmin or unrestricted admin), 404 for unknown ids, log `site-update`. |
| SEC-15 🧪 *2nd* | High | `src/routes/devices.js:64`, `src/mikrotik/snmp.js:29` | SNMP community is stored in clear (docs/DEVELOPING.md requires encryption; SPEC M2.2 was marked ✅). An empty community falls back to `public`, sent over the internet. | Encrypt like `password_enc`; expose only `hasSnmpCommunity`; no silent `public` default — require a value for SNMP devices. |
| SEC-16 🧪 *2nd* | High | `src/routes/devices.js:119-125`, `src/mikrotik/poller.js:101-106`, `src/mikrotik/provider.js:9` | The "never contact demo devices" rule is enforced only in the poller: Test Connection probes a `demo` device in live mode (confirmed). RFC 5737 addresses are not checked anywhere, although README/docs/DEVELOPING.md say they are. | One choke point in `provider.js` (later: the driver layer): tag `demo` **or** RFC 5737 host → never connect; poller skips, Test Connection answers 4xx. Tag match case-insensitive. |
| SEC-17 🧪 *2nd* | High | `src/config.js:29-44` | An unreadable `.secrets.json` (half-written at first start, broken by hand) is replaced by **new random keys and overwritten**: every stored router password becomes undecryptable for good, then SEC-11 kicks in. Writes are not atomic. | Parse error → fatal, file untouched. Write via temp file + rename. If `mayak.db` holds encrypted data but the key is missing → refuse to start (unless `ENCRYPTION_KEY` is set). |
| SEC-18 *2nd* | Medium | `packaging/windows/install.ps1:119-143` | The service runs as LocalSystem (WinSW default): any RCE in the app or a dependency owns the Windows host. | Virtual service account `NT SERVICE\Mayak` with rights only on the data/log folders (WinSW `<serviceaccount>`, or natively in the Go service). CI asserts the account. |
| SEC-4 🧪 | High (was Medium) | `src/seed.js:13`, `src/routes/auth.js:42` | Default `admin/admin` is usable forever; minimum password length 6; bcrypt cost 10. | `must_change_password` flag: until changed, every API except `/auth/me`, `/auth/password`, `/auth/logout` returns 403 `{error:'password_change_required'}`. Min length 12 (or a zxcvbn-style check), bcrypt cost 12 (or argon2id). |
| SEC-6 🧪 | Medium | `src/server.js` (no error handler), `src/routes/sites.js:31` | Unhandled errors use Express' development handler: **HTTP 500 with the full stack trace and absolute server paths** (confirmed: renaming a site to an existing name). Express 4 also ignores rejected promises from `async` handlers (→ `unhandledRejection` → process exit on Node ≥ 15). | Global JSON error handler (no stack unless `LOG_LEVEL=debug` and localhost); map SQLite `UNIQUE` → 409, validation → 400/422; `NODE_ENV=production` in packaged builds; move to Express 5 (async-aware) or wrap handlers. |
| SEC-9 🧪 | Medium | `src/auth/middleware.js:39`, `src/routes/devices.js:137`, `src/routes/activity.js:6` | Scope rules differ from the spec: devices without a site are visible to scoped operators/viewers (spec: only superadmin/admin); `/api/devices/meta/tags` returns tags of all devices; the activity log is not scoped (scoped admin sees everything). *2nd:* a scoped operator can create a site-less device (or move one to "no site"), which then shows up for scoped users of every other site (confirmed). | Implement the rules from `docs/SPEC.md §M1` in one place (`authz.js`), and use SQL-level filtering so no route can forget it. |
| SEC-10 🧪 | Medium | `src/routes/devices.js:73,86,104,127` | Operators can add, edit and delete devices. Spec: device/site management is admin; operators do day-to-day operations (commands, upgrades, backups). | Replace `requireRole()` strings with a permission matrix (`can(user, 'device:write', device)`), covered by a table-driven test. |
| SEC-7 | Medium | `src/server.js:28`, `public/js/util.js:6` | No Content-Security-Policy. `el()` accepts an `html` attribute that writes `innerHTML` (unused today, a trap for later). UI sets inline `style` attributes, which blocks a strict CSP. | Remove the `html` escape hatch; CSP `default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'` (+ `style-src 'self' 'unsafe-inline'` until inline styles move to classes/CSSOM). |
| SEC-8 | Medium | — | HTTP only. Passwords and tokens cross the LAN in clear text. | Built-in HTTPS (auto self-signed + custom cert), HSTS when on HTTPS, documented reverse-proxy mode (trusted proxy list). |
| SEC-12 | Medium | `src/routes/devices.js:61` and all routes | Almost no input validation (method enum, port ranges, host syntax, tag types, lengths). | Schema validation at the edge (zod / JSON Schema), reject unknown fields, consistent 400/422 bodies. |
| SEC-11 | Medium (was Low) | `src/crypto/aes.js:28`, `src/mikrotik/provider.js:13` | A password that cannot be decrypted (key changed/corrupt) silently becomes `null`; the device is then polled with an empty password. | Treat as a distinct device state `credentials-unreadable`; never attempt a login with it; surface it in UI and logs. |

## Correctness

| ID | Sev | Where | Problem | Fix |
|---|---|---|---|---|
| BUG-5 | High | `src/mikrotik/ssh.js:39-86` | A new SSH connection per poll → a "logged in / logged out" pair in every router's log every minute, plus avoidable CPU and auth-log noise. No per-command timeout (`execCommand` can hang forever). | Connection pool: one persistent session per device, keep-alive, reconnect with backoff, idle close; per-command deadline; serialise commands per device. |
| BUG-6 | High | `src/mikrotik/ssh.js:14` | Text parsing of `print detail` output is fragile (wrapped lines, flags, quoting, localisation of values). Not only fragile — wrong on RouterOS 7 today, see BUG-12. | Structured output: `print as-value` wrapped in `:serialize to=json` (verify the minimum RouterOS version on CHR) or the RouterOS API protocol (see ADR-0002). Golden-file tests with recorded outputs from several models/versions. |
| BUG-11 🧪 *2nd* | High | `src/routes/devices.js:55-71`, `public/js/views/devices.js:77-82` | `PUT /api/devices/:id` replaces every column, but the edit form sends only name/host/user/method/site/tags. Renaming a device (confirmed) resets SSH port 2222→22 and API port 8443→443, erases SNMP community, notes and poll interval, and **re-enables a disabled device**. With non-standard SSH ports on public IPs one rename breaks polling. | PATCH semantics: absent field = unchanged; secrets only replaced when sent; `hasSnmpCommunity` in responses; form gains ports/community/notes/enabled/interval. |
| BUG-12 *2nd* | High (live) | `src/mikrotik/ssh.js:4-81`, `src/mikrotik/rest.js:51-69` | SSH provider returns wrong data on RouterOS 7. **Verified 2026-09-26 on a real Chateau LTE6 ax, RouterOS 7.24.4** (fixtures in `test/fixtures/routeros/7.24.4/chateau-lte6-ax/`): `/system health print` is a `Columns: NAME, VALUE, TYPE` table → temperature/voltage always null over SSH; sensors are named `cpu-temperature`, `board-temperature1`, `psu1-voltage`, so the REST provider also misses the voltage (it looks for `voltage`); `running`/`disabled` are **flags** (`R`, `X` columns) in `print detail`, not `key=value` → every port shows down over SSH. Memory units: *not* reproduced on this board (both values in MiB, even 1024.0MiB) — `parseInt` still drops the fraction and would break on KiB/GiB; unverified. Output uses CRLF. | Part of the BUG-6 fix: structured output with per-field decoding (see ADR-0002 "Verified on real RouterOS") + golden tests on the recorded fixtures. Until then do not run SSH polling against real devices. |
| BUG-13 🧪 *2nd* | Medium | `src/config.js:57-71`, `src/mikrotik/poller.js:125` | Env values are `parseInt`-ed unchecked: a typo in `MONITOR_INTERVAL_MS` → NaN → Node uses **1 ms** → back-to-back polling of every router (confirmed); `0` does the same; `MONITOR_CONCURRENCY=0` polls nothing. No lower bound for live mode. | Validate all numeric settings at start (range, integer); invalid → refuse to start naming the variable. Minimum interval for live polling (e.g. 10 s) once per-device intervals exist (BUG-3). |
| BUG-14 🧪 *2nd* | Medium | `src/db/sqlite.js:19-26`, `src/routes/auth.js:12-13` | The wrapper treats any single plain-object argument as named parameters; with unvalidated JSON this changes binding semantics. Unauthenticated `/api/auth/login` with `password: 123` or `username: {…}` → 500 with stack (confirmed). | Validate types at the edge (SEC-12); make named binding explicit in the wrapper (e.g. `runNamed()`), never inferred from the argument shape. |
| BUG-15 *2nd* | Medium | `public/js/ws.js:12-21` | WS reconnect reuses the stored access token; once it has expired (15 min) the server closes with 4001 and the client retries every 3 s forever. After a server restart the dashboard silently stops updating. | Solved by the SEC-2 redesign (cookie session on upgrade); until then refresh before reconnect and stop on 4001. |
| BUG-16 *2nd* | Low | `src/routes/metrics.js:17-19`, `public/js/chart.js:11` | 30-day range returns every raw sample (~43k points per metric per device); the x-axis spans first..last sample, not the requested range, so a gap before the first sample is invisible. | Downsample on read (ADR-0003 tiers); axis = requested range. |
| BUG-17 *2nd* | Low | `src/mikrotik/poller.js:126` | Metric pruning first runs 6 h after start; a service restarted more often never prunes. One big `DELETE` holds the write lock. | Prune at start and in small batches. |
| BUG-18 *2nd* | Low | `public/js/views/dashboard.js:9,54-65` | "Refresh All" re-renders and adds another WS subscriber each click (removed only on navigation). | Unsubscribe before re-render. |
| BUG-4 | Medium | `src/mikrotik/poller.js`, providers | Status model too coarse: timeout, refused, auth failure, parse error all become `offline`. | States from the spec: `online`, `offline` (no response), `not-accessible` (port answers, poll fails), `auth-failed`, `other-device` (serial/software-id changed), `key-changed`, `stale` (no update for 2.5× interval, min 90 s), `disabled`, `unknown`. |
| BUG-3 | Medium | `src/mikrotik/poller.js:97,125`, `src/db/schema.sql:41` | `poll_interval_ms` is stored but ignored; the whole fleet is polled in one burst; while one cycle is still running the next is skipped entirely (a single slow device delays everyone). | Per-device scheduler (next-due time + jitter), bounded worker pool, per-device timeout, no global "running" gate. |
| BUG-7 | Medium | `src/mikrotik/snmp.js:8-11` | SNMP assumes `hrStorage` index 1 is RAM and uses only scalar `mtxrHl*` OIDs; many boards (ax generation) publish sensors only in the gauge table. | Find RAM by `hrStorageDescr`/type; read `mtxrGaugeTable`; verify on CHR + real ax/CRS devices. |
| BUG-8 | Medium | live providers | Not collected yet but required by other features: read-only policy of the RouterOS account, device-mode, all interface IPs (syslog attribution), traffic counters, PoE, SFP DOM, identity. | Add to the structured poll; see SPEC M3/M4. |
| BUG-1 🧪 | Medium | `src/routes/sites.js:38` | A site with devices can be deleted; devices silently fall to "no site" (and out of scoped users' view). | 409 while devices exist (spec). |
| BUG-2 🧪 | Low | `src/routes/sites.js:31` | Renaming a site to an existing name → 500 (see SEC-6). | 409. |
| BUG-9 | Low | `src/db/schema.sql` | Timestamps are `datetime('now')` strings without zone; the UI appends `Z`. | Store epoch milliseconds (INTEGER) or ISO-8601 with `Z`; one helper on each side. |
| BUG-10 | Low | `public/js/views/device-detail.js:138-147`, `public/js/api.js` | `alert/prompt/confirm` dialogs; parallel 401s trigger parallel refreshes (race). | In-app modals; single-flight refresh promise. |

## Scale ("no device limit")

| ID | Sev | Where | Problem | Fix |
|---|---|---|---|---|
| PERF-1 | High | `src/mikrotik/poller.js:59-62`, `src/db/schema.sql:68` | One row per metric per poll: ~4 rows/device/min → 1,000 devices ≈ 5.8 M rows/day. SQLite will cope for a while, then retention deletes and index size hurt. | Sample history every 5 min (live values stay in memory/WS); wide table (`device_id, ts, cpu, mem, temp, volt, …`); rollups (5 min → 1 h → 1 d) with per-tier retention; batch inserts in one transaction per cycle. See ADR-0003. |
| PERF-2 | Medium | `src/routes/devices.js:30`, `src/routes/dashboard.js:9` | Every request loads the whole `devices` table and filters in JS; no pagination. | SQL filtering/sorting/pagination with indexes; dashboard aggregates in SQL. |
| PERF-3 | Medium | `src/ws/hub.js:35` | One WS message per device per poll per client. | Coalesce into one diff message per client every 1–2 s. |
| PERF-4 | Low | `src/mikrotik/poller.js:66` | Interfaces are deleted and re-inserted on every poll. | Upsert + delete missing. |
| PERF-5 | Medium | — | No load test. | Mock provider with N synthetic devices (e.g. 2,000) in CI nightly; budgets in `docs/ROADMAP.md`. |

## Maintainability

| ID | Sev | Problem | Fix |
|---|---|---|---|
| MNT-1 | High | No migrations: `CREATE TABLE IF NOT EXISTS` only (`src/db/schema.sql`). The first schema change breaks every existing install. | Numbered migrations tracked in `PRAGMA user_version`, run in a transaction at start, backup copy of the DB before migrating. |
| MNT-2 | Medium | Plain JavaScript, no lint/format. | TypeScript (or JSDoc + `checkJs`), ESLint, Prettier; CI gate. |
| MNT-3 | Medium | Express 4 (see SEC-6). | Express 5 or Fastify (built-in JSON-schema validation, faster). |
| MNT-4 | Medium | Configuration is env-only. | Settings layer: env > DB > default, "from env" shown read-only in UI (spec M14). |
| MNT-5 | Low | Unstructured console logs. | JSON logs with request id / device id; log level from settings. |
| MNT-6 | Medium | Only black-box API tests exist. | Parser unit tests on golden files; integration tests against RouterOS CHR (ADR-0002); Playwright e2e for key flows. |
| MNT-7 *2nd* ✅ | Medium | The "black-box" suite is not black-box: `test/helpers/users.js` writes users and scopes straight into SQLite (table names, bcrypt `$2a$`). Any migration (MNT-1), `scope_mode` (SEC-13), a password-hash change or a Go backend breaks the harness. | A `mayak user add` / `mayak user set-scope` CLI (or `/api/users`) used by the helper; no direct DB access from tests. |
| MNT-8 *2nd* | Low | Todo tests cover only part of some findings: SEC-2 (not the `localStorage` refresh token, the token in the WS URL, WS after expiry), SEC-9 (not the activity log). The live-safety test polled an RFC 5737 address as its "real" device (contradicting SEC-16) and took 11 s. | Add the missing cases once the SEC-2 design is decided; live-safety now uses a local TCP listener (done in the 2nd review). |

## Packaging & cross-platform

| ID | Sev | Problem | Fix |
|---|---|---|---|
| PKG-1 | Medium | `mayak.exe` is unsigned → SmartScreen/AV friction. | Code-sign (Authenticode; Azure Trusted Signing or an OV cert) in CI; macOS notarisation if macOS builds ship. |
| PKG-2 | Medium | Builds only on a Linux host; no macOS, linux-arm64, win-arm64; nothing runs on real Windows in CI. | CI matrix (`.github/workflows/ci.yml` is a starting point): tests on ubuntu/windows/macos, builds for all targets, Windows job installs the service and hits `/api/health`. |
| PKG-3 | Medium | Two non-stable Node features on the delivery path: SEA (Stability 1.1 even in Node 26) and `node:sqlite` (RC since Node 25.7; experimental in the Node 24 we ship). | Accept consciously, or move the backend to Go (ADR-0001). |
| PKG-4 | Low | Windows service needs WinSW (.NET Framework 4.6.1+); no systemd unit / launchd plist shipped; no updater. | Native service code (Go: `x/sys/windows/svc`), systemd unit + launchd plist in packages, `mayak update` / update check. |
| PKG-5 | Medium | `install.ps1` has never run on a real Windows host; firewall rule covers only the web port. | Windows CI job (above); add UDP/TCP 5514 rules when syslog lands. |
| PKG-6 | Low | Binaries are 92 MB (Windows) / 123 MB (Linux) — they include the full Node runtime and ICU. | Go build ≈ 20–35 MB; or Node built with small-icu. |
| PKG-7 *2nd* | Low | Docker image runs as root; `docker-compose.yml` publishes 3443 and 5514 for features that do not exist and sets an unused `STORAGE_ADAPTER`; no `HEALTHCHECK`. | `USER node`, publish only 3000 until HTTPS/syslog land, `HEALTHCHECK` on `/api/health`. |
| PKG-8 *2nd* | Low | Only the win-x64 Node binary is hash-pinned; the linux-x64 one from npm is not verified. npm ≥ 11 skips install scripts not in `allowScripts` (esbuild, ssh2, cpu-features) — build behaviour differs between machines. | Pin every downloaded binary by SHA-256; declare `allowScripts` in `package.json` (esbuild) or document the approval. |
| PKG-9 *2nd* ✅ | High | **Upgrade bricked the install.** `install.ps1` ran `icacls <data> /inheritance:r /grant:r …(OI)(CI)F /T` on every run. On an upgrade (re-run) this strips every entry from *existing* files — inheritance flags do not apply to files — so `mayak.db` and `.secrets.json` became unreadable even for the service (crash loop, UI never answers) and `uninstall.ps1 -RemoveData` failed with "access denied". Found by the first real CI run on Windows; reproduced locally. | Fixed: explicit entries on the folder only, existing children `icacls <data>\* /reset /T`; icacls failure is fatal. CI now changes a password before the upgrade and signs in with it after, and checks the key file ACL. |

## Second review notes

Severity changes (applied in the tables above):

- **SEC-4 Medium → High.** The server listens on `0.0.0.0` over HTTP,
  `install.ps1` opens the firewall right away, and in live mode admin/admin
  guards every router credential.
- **SEC-11 Low → Medium.** Logging in with an empty password every minute to
  every router over the internet can trip router-side brute-force blocklists
  and lock the manager out of the fleet.
- **PERF-1 stays High for the "no limit" goal**, but for the current ~30-router
  fleet it is Medium (~173 k rows/day is fine for SQLite) and does not block
  read-only polling of the real fleet.

Where the original fixes should change:

- **SEC-2** — JWT + refresh-token families + a WS ticket is more machinery than
  a single-instance server needs. Simpler and stronger: an opaque random
  session id in an `HttpOnly; SameSite=Strict` cookie, a `sessions` table
  holding its hash (revocation = delete the row), the WS upgrade authenticated
  by the same cookie plus an `Origin` check; state-changing requests also check
  `Origin`. API keys (M1.9) stay a separate header. Drops `jsonwebtoken`.
- **SEC-3 / SEC-4 (hashing)** — `bcryptjs` is pure JS: its async `compare`
  still runs on the main thread (in chunks), and cost 12 makes each login ~4×
  more expensive *on the event loop*, which worsens the login-flood stall SEC-3
  is about. Use `crypto.scrypt` (runs in the libuv thread pool) for new hashes
  and rehash on the next successful login. (Moot on a Go backend.)
- **ADR-0003** — do not *sample* one value every 5 min; aggregate every poll
  into the 5-min bucket (min/avg/max), otherwise CPU spikes vanish.
- **ROADMAP Phase 0 order** — CI first (cheapest safety net); code signing out
  of Phase 0 (cost, not reliability); a backend port should be done *together
  with* the Phase 0 fixes, not "port first, fix later" (that ports the bugs and
  writes everything twice).

## Already fixed during this review

- `src/runtime.js` — path normalisation now rejects any `..` segment instead of
  normalising it away (defence in depth; nothing could escape the project root
  before, but `../package.json` resolved to the project's `package.json`).
- 2nd review: `test/api/live-safety.test.js` proves contact with a local TCP
  listener instead of polling 192.0.2.99 (MNT-8); new regular test: router
  passwords are not stored in clear anywhere in the data dir.
- MNT-7 — `mayak user add` / `mayak user set-scope` (`src/cli.js`); the test
  helper creates accounts through the binary under test, never through SQLite.
