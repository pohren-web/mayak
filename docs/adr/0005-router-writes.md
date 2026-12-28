# ADR-0005 Writes to routers

- Status: **Proposed** (implemented for reboot, update check, IP services and
  bulk commands; verified on the CHR).

## Context

Until v0.6.0 Mayak only read from routers. Phase 1 item 5 (reboot,
"check updates", enabling and disabling IP services) and Phase 2 (bulk
commands, templates, upgrades) change routers. A wrong command can cut a
router off: the fleet sits behind public IPs, often far away. docs/DEVELOPING.md
requires every write to have a role check, a site-scope check, a
confirmation in the UI, an activity-log entry, a safety stop for bulk runs,
and CHR integration tests before it touches real hardware.

## Decision

1. **One path for every write.** `poller.Executor` runs CLI lines on a
   device: over a **separate SSH connection** for SSH devices (never the
   polling session: a hung or long write must not hold up monitoring, and a
   reboot must not look like a polling fault), over `POST /rest/execute` for
   REST devices. SNMP-only devices get no writes. Demo devices are refused in
   live mode like every other contact.
2. **Same pinned identity.** The pinned SSH host key or REST certificate is
   checked before the password is sent. Devices whose identity is in question
   (`key-changed`, `other-device`, `pending_identity`) and disabled devices
   get no writes.
3. **Account.** In this order: **run-as** credentials for one run (SPEC
   M6.4) — held in memory for that run only, never stored, logged or
   returned, the user name goes to the activity log and the run record; the
   device's **account for changes** (optional, stored encrypted like the
   polling account, never returned); the account it is polled with. The
   polling account can so stay read-only. A scheduled upgrade has nobody to
   give a run-as account: it needs an account for changes on every router
   whose polling account is read-only, checked when it is scheduled.
4. **Server-side checks, always:** a signed-in session (API keys cannot write
   to routers yet), role operator or higher, every device visible to the user
   (site scope), every device eligible (point 1, 2), and `confirm: true` with
   the exact list of device ids the user saw. A filter is never re-evaluated
   at run time: what was confirmed is what runs.
5. **Activity log:** single-device actions log once with the result; a bulk
   run logs when it starts (command, device count, run-as user) and when it
   ends (ok / failed / held).
6. **Bulk runs are sequential** with a **safety stop** (SPEC M6.3): stop after
   N failures or X % of the run (default: the first failure); an optional
   reachability check after each device (a fresh login and `:put ok`) — an
   unreachable device stops the run at once. Stopped runs **hold** the rest;
   nothing is resumed silently; a run cut by a server restart is marked
   `interrupted` at the next start (SPEC M6.10).
7. **Output is private** to the user who started the run: WebSocket events
   are addressed to that user, the history lists only their runs. Output is
   capped at 64 KB per device.
8. **Failure = non-zero exit** (SSH) or a RouterOS error on the output
   (`failure:`, `bad command name`, `syntax error`, `expected end of
   command`, `input does not match any value`, `no such item`, …) — the
   exact behaviour of RouterOS 7 is pinned by the CHR tests.
   A command of several lines runs as **one script** (`[:parse …]`): over
   SSH exec RouterOS would otherwise run each line on its own, so an error
   in line 2 would not stop line 3 (found on the CHR).
9. **The management service is protected** (SPEC M4.3): disabling the
   service Mayak uses to reach the router (`ssh` for SSH devices,
   `www-ssl`/`www` for REST devices) is refused by the server.
10. **Upgrades are runs, too** (SPEC M6.7): the same runner, one router
    after another, with a step per router instead of a command — backup,
    device-mode check, the router's own update check against the plan,
    install, and the new version after the reboot. A router that does not
    come back stops the run at once. A router in a run (anybody's) takes no
    other run and no device action until the run ends.
11. **Tests.** Every write runs against a CHR: in CI (job `chr`) and locally
    with `node scripts/chr/docker-chr.mjs` (Docker; the same steps) before a
    release reaches real hardware.

## Consequences

- A second SSH login per write run shows up in the router log; accepted
  (writes are rare, and the polling session stays clean).
- Sequential runs are slow on very large fleets; parallelism can come later
  behind the same safety stop.
- Writes by API key need their own confirmation design (later).

## Amended 2026-12-22 (writes audit, v0.7.50)

the review of 2026-12-22, findings W1-W8:

- A router is **held** for a write from its checks to its end
  (`Runner.Claim`): a run, a device action and a block of the login watch
  exclude each other (points 6 and 10). One run a user is decided in
  `StartJob`, not before it.
- A REST request RouterOS gave up after **60 seconds** (HTTP 500 "action timed
  out", HTTP 400 "Session closed"; measured) is "result unknown", never
  "refused": the command goes on on the router. A run of several stops there.
- The router's error text is private and encrypted like the command and its
  output (point 7); the activity log never holds the command's text (point 5
  said it did; changed by REVIEW R12).
- A stopping server starts nothing new and goes on to no next router; it does
  not wait for the one being written to.
- Warnings about dangerous commands are shown for typed commands, too. They
  help the one who confirms; they are not a guard.
- `internal/poller/writes_test.go` holds the list of every caller: a new
  write is added there and to the review.

## Amended 2026-12-22 (independent audit, v0.7.51)

the review of 2026-12-22, findings I1-I12:

- **Record first, write second.** A device action is in the activity log, a
  run's router is marked running and a block has its row before anything is
  sent. No record, no write. What has no result reads "unknown", never "held".
- **Asked again right before what cannot be taken back.** A step of several
  commands (an upgrade: backup, checks, install) asks before the install
  whether the run was stopped, the server stops, or the account or the device
  changed. A block asks before each router whether the mode is still auto and
  the address still not allowed.
- **An API key never decides where writes go:** not the accepted identity, not
  the account for changes, not the whitelist (point 4).
- **The confirmation names the versions** of an upgrade; another one by then is
  refused (HTTP 409).
- **A write that may cut the router off** goes under an undo timer
  (ADR-0013, v0.7.75): `ops.Guarded`, not `Executor.Exec` alone.
- **RouterOS 7.25 ends a REST command at 60 seconds**, 7.24 let it go on. An
  install over REST is therefore handed to the router as a job of its own
  (`:execute`), and its status is read afterwards.

## Amended 2026-12-24 (marked routers, queue 138)

Writing used to be on or off for the whole installation (`READ_ONLY`). It is
switched on step by step now: one router, a site, all of them.

- `devices.write_allowed` (migration 0095), off by default, also for a copy of
  a device. A signed-in admin marks the devices they see
  (`POST /api/devices/writes`, confirmed); an API key never does (point 4).
- **Asked twice.** `poller.Refusal` tells a person beforehand; `poller.Gate`
  stands around the one `Executor` of the program and reads the mark from the
  database right before every command, run-as or not. A write that forgets the
  first check is stopped by the second. Not readable means no.
- **Taken off in the middle**, nothing more is sent. A change under an undo
  timer is then not confirmed, and the router takes it back (ADR-0013). An
  upgrade already sent goes on on the router; the run ends there and says that
  its result was not read.
- **The mark is the router's, not the address's.** It goes when an API key
  points the device at another address, and when a new identity is accepted for
  it, a new SSH key or certificate alone too: its serial number is read only by
  the next poll, so until then nobody knows which router it is (write-path audit
  A5).
- `READ_ONLY=true` stands above it: no write path is built at all. Routers can
  be marked beforehand.
- **An installation that wrote before** goes on: the first start after the
  migration marks the routers Mayak was used to write to (a command or an upgrade
  was sent to them, they block attackers, an upgrade is planned for them) and
  says in the activity log how many of how many. That writing is on at that start
  proves nothing: it may be the very step that allows it, and marking every
  device would open the whole fleet (write-path audit A4). With `READ_ONLY=true`
  it marks none.
- Looking with a command (`print` typed on the Commands page, an update check,
  the look of the syslog template) goes the same way as a write, and so needs
  the mark: nobody can tell from a text that it only reads.
