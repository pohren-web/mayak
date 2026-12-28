# ADR-0002 How we talk to RouterOS

- Status: **Proposed**.

## Context

REST-only reading exhausts session slots, and a new SSH login for every poll
fills the router logs with login/logout pairs.
Our v0.2.0 opens a new SSH connection per poll and parses human text output
(REVIEW BUG-5, BUG-6). Polling crosses the internet (public IPs), so host
identity matters (REVIEW SEC-5).

## Decision (proposed)

1. **Baseline channel: SSH**, one persistent connection per device from a
   pool (keep-alive, reconnect with exponential backoff + jitter, idle close,
   per-command deadline, commands serialised per device).
2. **Structured output**: wrap reads as
   `:put [:serialize to=json [/path/print as-value ...]]` and parse JSON.
   Verify the minimum RouterOS 7 version that supports `:serialize to=json`
   on CHR; fall back to `print as-value` parsing if absent.
3. **Optional RouterOS API** (8729 TLS / 8728) per device when enabled on the
   router: structured sentences, one TCP session, `listen` for push-style
   updates. Same driver interface as SSH.
4. **REST** (`/rest`, HTTPS) for writes where the user wants HTTPS-only;
   **SNMPv2c** for monitoring-only devices and SNMP-first mode.
5. **Host identity**: TOFU pinning of SSH host key / TLS cert fingerprint per
   device; mismatch → `key-changed` state, credentials not sent until accepted.
6. **Exports** (`/export`) always over SSH (REST has no export).
7. **Driver contract** (per device): `Probe`, `Read(path, fields)`,
   `Run(command)`, `Export()`, `Upload(file)`, `Close()`, each with a context
   deadline. Parsers are pure functions with golden-file tests.

## Verified on real RouterOS (2026-09-26)

Device: Chateau LTE6 ax, RouterOS 7.24.4 (stable), SSH `strong-crypto=yes`,
read-only account (`ssh,read,test,api,rest-api`); driver
`internal/routeros` (Go, `golang.org/x/crypto/ssh`); test
`internal/routeros/lab_router_test.go`; fixtures
`test/fixtures/routeros/7.24.4/chateau-lte6-ax/`.

- **Persistent session works as designed**: 11+ commands over one login, one
  exec channel per command; a 1 s deadline on `:delay 5s` abandons the command
  without dropping the session; a wrong pinned host key fails before
  authentication; `strong-crypto` is compatible with `x/crypto/ssh` defaults.
- **No SSH keep-alive requests** (2026-10-01): RouterOS 7.24.4 closes the
  connection on a `keepalive@openssh.com` global request. The session sent
  one every 30 s and so logged in again every 30 s (REVIEW TEST-1). The
  connection has TCP keep-alive instead (`routeros.Config.KeepAlive`), and a
  command failing mid-way drops it without a probe.
- **`:serialize to=json [/path print as-value]` exists on 7.24.4** (the
  `value=` spelling is not needed). It coerces types heuristically, so the
  decoder needs a per-field schema:
  - durations become datetimes counted from the epoch — `uptime` 1w9h15m28s
    arrives as `"1970-01-08 09:15:28"`;
  - dotted numbers become JSON numbers — `minimum-version` `7.6` arrives as
    `7.6` (a `7.10` would read as `7.1`): take version-like fields as strings
    (`:tostr`, or from `print as-value`);
  - byte counts arrive as exact integers (`free-memory` 676454400) — better
    than the text form (`645.1MiB`).
- **`print as-value`** gives raw strings, `;`-separated (`uptime=1w09:15:28`,
  a third duration format); values containing `;` or `=` (comments) need
  quoting-aware parsing.
- **Text `print`**: CRLF line endings, flags as fixed columns (`R`, `X`, `S`,
  `D`), `;;;` comment lines, health as a NAME/VALUE/TYPE table — confirms
  REVIEW BUG-12.
- Still open: the **minimum** RouterOS version with `:serialize to=json` (most
  of the fleet is on 7.24.2) and behaviour on other boards.

## Testing

- Golden files: recorded outputs from several models/RouterOS versions under
  `test/fixtures/routeros/<version>/<model>/…`.
- Integration: RouterOS **CHR** (free licence: 1 Mbit/s per interface, never
  expires) in CI via QEMU (`evilfreelancer/docker-routeros`, needs `/dev/kvm`
  for speed) or a local Hyper-V Gen1 VM. Scenarios: probe, structured reads,
  export, upload, reboot + reconnect, key change, auth failure, read-only
  account detection.
- Real fleet only after CHR is green, first with a **read-only** RouterOS
  account on one device, then one site.

## Signing in with a key (0.7.71)

A device may sign in with an Ed25519 key Mayak made instead of a password
(`internal/routeros/sshkey.go`, `internal/fleet/sshkeys.go`). With a key the
password is not offered at all, not even after a refusal. Measured on CHR
7.24.4 (`test/chr/ssh-key.test.js`): `/user/ssh-keys/add user= key="ssh-ed25519
…"` takes the public part as one line; `/ip/ssh password-authentication` is
`yes-if-no-key` by default. Poll, backup, configuration and a command work with
it. Mayak never installs the key: that is a write of an account.

## Found on RouterOS 7.24.4 (CHR)

- SSH logins of **different users** that overlap in time all fail ("login
  failure" in the router log; two logins of one user do not). Mayak
  logs in to one router one at a time — the polling session, writes (run-as
  accounts), backups — while different routers still log in in parallel
  (`routeros.Client.connect`, `TestLoginsToOneRouterDoNotOverlap`).
  Under emulation the CHR still refused a correct login now and then (two
  quick logins of the account for changes, one after the other, in the CI
  container; not reproduced from outside it) — and, after the heavier
  tests, for several seconds in a row with nothing in the router's log and
  the polling session dropped at the same time. A write or an export
  therefore tries a refused login up to three times more, after 2, 4 and
  8 s; polling does not — its next poll is the retry. A wrong password
  costs four attempts, never a stream (`TestRefusedLoginIsTriedAgain`).
- A REST request authenticates now and then as well (not every request),
  and collides the same way: the router log showed an SSH login of mayak-rw
  refused in the very second a REST request of mayak-ro logged in (the CHR
  polled over both). The login slot is therefore per router **host**, not
  per address and port, and every REST request holds it too
  (`TestRESTAndSSHLoginsToOneRouterDoNotOverlap`). A router added twice (SSH
  and REST, as on the CHR) may wait a REST request before an SSH login.
- Over SSH exec, the lines of a command run one by one; a multi-line command
  runs as one parsed script (`routeros.AsScript`, ADR-0005).

