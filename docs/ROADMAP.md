# Roadmap

Each phase ends with a **Definition of Done** that applies to every item:

- tests: unit (parsers/logic) + black-box API tests + CHR integration where a
  router is involved; `npm test` (or the Go equivalent) green;
- CI green on Windows, Linux, macOS; artefacts built for all targets;
- the Windows CI job installs the service, hits `/api/health`, uninstalls;
- docs updated: `docs/SPEC.md` status column, `docs/DEVELOPING.md` if conventions
  changed, an ADR for any new architectural decision;
- no new `todo` tests without a REVIEW/SPEC id.

Sizes: S ≈ one focused session, M ≈ a few sessions, L ≈ a week+ of sessions.

## Phase 0 — Decide and harden the base (before any new feature)

1. ~~Decide ADR-0001~~ — **Go**, accepted 2026-09-26 after a spike (see the
   ADR). ADR-0004 (front-end) is decided for Phase 1. — S ✅
2. Go backend replaces Node — ✅ **v0.3.0** (2026-09-26): the whole black-box
   suite passes against the Go binary (64/64, no `todo` left) and CI runs it
   on three OSes and against the packaged binaries; `src/` removed. — L ✅
3. Migrations framework + epoch-ms timestamps (MNT-1, BUG-9). Migrations ✅
   (`user_version`, one transaction each, backup before migrating, v0.2.0
   databases adopted); epoch-ms ✅ 0.7.33 (the device table's seven time
   columns, migration 0065; sessions and the metric tiers already did; the
   API still gives the same UTC strings, so the UI is unchanged; other
   tables keep their own formats). — S ✅
4. Security fixes: SEC-1, SEC-2, SEC-3, SEC-4, SEC-6, SEC-9, SEC-10, SEC-12,
   BUG-1, BUG-2 — ✅ all, plus SEC-11, SEC-13…18, BUG-11, BUG-13, BUG-14;
   their former `todo` tests are regular regression tests; activity-log
   scoping (part of SEC-9) since 0.7.4. — M ✅
5. RouterOS driver layer per ADR-0002 — ✅ **v0.4.0**: persistent SSH
   session, SSH host-key and REST certificate pinning with an explicit
   "accept new identity", parsers with golden tests and SNMP (BUG-7), a
   schedule per device with jitter (BUG-3), the full status model (BUG-4);
   verified on a real RouterOS 7.24.4 router with a read-only account and on
   every push against a CHR in QEMU (CI job `chr`: lab test, live polling
   over SSH and REST, a certificate replaced on the router). — L ✅
6. Metrics storage per ADR-0003 + load test with 1,000 / 2,000 mock devices;
   record the numbers in this file. — M ✅ **v0.5.0**: 5-minute / hour / day
   tiers (PERF-1, BUG-16), `scripts/load-test.mjs` and the storage test,
   monthly in CI (`load.yml`). Measured 2026-09-26, simulator, 60 s interval,
   6 minutes of steady state:

   | | 1,000 devices | 2,000 devices | budget (ADR-0003) |
   |---|---|---|---|
   | host | Windows 10, 8 CPU | Windows 10, 8 CPU | 2 vCPU / 1 GB |
   | CPU, % of one core | 11.8 | 18.3 | < 30 (15 % of two) |
   | RSS max | 33 MB | 37 MB | < 300 MB |
   | dashboard API p50 / p95 | 31 / 45 ms | 52 / 70 ms | p95 < 200 ms |
   | devices list p50 / p95 | 42 / 57 ms | 76 / 95 ms | — |
   | longest wait for a poll | 66 s | 66 s | < 90 s |
   | first poll of all devices after adding them | 1.1 s | 1.2 s | — |
   | metric history, 90 days (storage test) | ≈ 2 GB | ≈ 4 GB | < 2.5 GB per 1,000 |
   | write cost of one poll (storage test) | ≈ 1 ms | ≈ 1 ms | — |

   Again on 2026-12-23 (queue 119), with all that came since: the map read
   every 10 minutes, its cables every minute, traffic per port, the state of
   the router. Same simulator and interval, 10 minutes, both sizes at once:

   | | 1,000: before | 1,000: 0.7.72 | 2,000: before | 2,000: 0.7.72 | budget at 1,000 |
   |---|---|---|---|---|---|
   | host | Windows 11, 16 CPU | same | same | same | 2 vCPU / 1 GB |
   | CPU, % of one core | 46.7 | 27.6 | 90.3 | 49.2 | < 30 |
   | RSS max | 91 MB | 101 MB | 154 MB | 132 MB | < 300 MB |
   | dashboard API p95 | 89 ms | 58 ms | 213 ms | 102 ms | < 200 ms |
   | devices list p95 | 99 ms | 64 ms | — | 123 ms | — |
   | slowest page read once | 381 ms | 158 ms | 1,526 ms | 232 ms | — |
   | longest wait for a poll | 67 s | 66 s | 68 s | 66 s | < 90 s |
   | live updates of an open page, a minute | — | 40 messages, 142 kB | — | 47 messages, 289 kB | — |

   "Before" ran beside other tests on the same machine, so a little of the
   difference is theirs. 2,000 devices need more than 30 % of a core; the budget
   is set for 1,000. What was changed: `internal/fleet/hot.go` (statements kept
   prepared), `MapReads`, `listCols`, `knownNames`, the collector in
   `internal/app`.

   Again on 2026-12-24 (queue 133), 1,000 devices, now also with what a server
   gathers in 90 days (3.1 GB, 5 million log lines), 50 syslog messages a second
   and the uplinks probed (`--days 90 --history 5000 --logs 50 --probes`): CPU
   41 % of a core (26 % without all that), RSS 184 MB, dashboard p95 61 ms,
   longest wait 65 s, no message lost. Over the 30 % of the budget, which was set
   without logs and probes. The report and what was fixed:
   the review of 2026-12-24.

   Measured on a desktop, not on the 2 vCPU box of the budget; the monthly CI
   run (`load.yml`, 4 vCPU runner) is the reference from now on. The storage
   budget was raised from 1 GB to 2.5 GB per 1,000 devices per 90 days after
   measuring (ADR-0003: 73 B per 5-minute row).
7. CI (`.github/workflows/ci.yml`) — ✅ tests on Windows/Linux/macOS, release
   build of six targets with checksums, the packaged binaries under test,
   the Windows service installed / upgraded / crashed / removed, a CHR, the
   Docker image; a `vX.Y.Z` tag publishes a GitHub release
   (`release.yml`). Code signing moved out of Phase 0 (cost, not
   reliability). — M ✅

Exit: real fleet can be polled read-only safely; nothing in REVIEW rated High
remains open. — ✅ reached with v0.5.0: PERF-1 was the last High finding;
rollout step 2 ran against one real router (below).

## Phase 1 — Daily operations

1. Users, API keys, own password change, settings UI (M1.5–M1.9 partial,
   M14). — M 🟡 v0.6.0: users page (temporary passwords, role/scope at once,
   reset, sign-out, delete, last superadmin protected), API keys (M1.9), own
   password change; Settings page (M14, MNT-4: env > DB > default, applied
   at once); activity-log scoping 0.7.4, detail 0.7.33 ✅
2. HTTPS (M15). — S ✅ (v0.6.0: self-signed or own certificate, hot reload,
   redirect, opt-in HSTS; reverse-proxy guidance and WebAuthn origins come
   with passkeys)
3. Syslog + Logs page + interface-IP attribution (M8). — M ✅ v0.6.0
   (receiver UDP/TCP, attribution by interface addresses, Logs page, export,
   setup guide; verified on the CHR in CI; time-range picker and the
   command template later)
4. Backups + schedules + health + diff + ZIP + mirror (M7). — M ✅ v0.6.0
   (text export with a read-only account, verified on a real router and
   the CHR; the binary .backup (M7.9) writes to the router — later, with the
   router-safety list)
5. Device page core: interfaces grouping, faceplate with VLAN roles, services
   toggle with safety, actions (M4.1, M4.3, M4.12). — M ✅ v0.6.0: groups,
   VLAN roles and highlight, neighbours, rates, service pills; services
   toggle, reboot and update check — the first writes to routers, through
   the one path of ADR-0005, verified on the CHR (sparkline, SFP later)
6. TOTP 2FA (M1.7). — S ✅ v0.6.0

Exit: can replace day-to-day Winbox work for monitoring, logs and backups.

## Phase 2 — Changing devices at scale

1. Bulk commands + filter language + safety stop + run-as (M6.1–M6.4). — M ✅
   v0.6.0 (`fw:` and `status:fw-behind` wait for firmware reads, item 3);
   verified on the CHR over SSH and REST
2. Templates incl. script deploy, import/export (M6.5). — S ✅ v0.6.0
3. Upgrades: checks, channels, changelogs, types, verify, never downgrade
   (M6.6, M6.7, M6.9, M6.11). — M
   🟡 v0.6.0: the read-only part — latest per channel from MikroTik (switchable),
   where each device stands, RouterBOARD firmware, release notes with `!)` and
   CVE lines first (M6.6); installing RouterOS (M6.7, M6.11): one router after
   another, backup first, never down, back with the new version or the run
   stops — a real upgrade verified on a CHR (7.24.3 → latest). Firmware
   upgrades wait for a lab RouterBOARD; channel change with undo (M6.9) ✅
4. Upgrade queue, PoE-aware order, schedules, presets, pinning, active tasks
   tray (M6.8, M6.10). — L ✅ v0.6.0: scheduled upgrades from a selection,
   versions pinned, the safety stop pausing schedules until resumed, the
   account for changes per device; the active tasks tray; PoE-aware order
   (links set by hand; detecting them from LLDP and PoE readings needs a
   RouterBOARD with PoE); presets

Exit: a fleet-wide upgrade can run unattended in a maintenance window with a
safety stop.

## Phase 3 — Signals and integrations

1. Webhooks with all formats and events (M10). — M ✅ v0.6.0: every format,
   signed, scoped, held offline alerts, test button, retries with backoff
   and dead letters; the device, backup, upgrade-run and release events
   (ADR-0006). The CVE, threshold, BGP and LTE events come with items 2–3
   and Phase 4
2. Metric thresholds (M3.7), offline hold, BGP events. — S ✅ v0.6.0:
   thresholds (global + per device, N samples in a row, recovery, on the
   dashboard and as webhook events); the offline hold (webhooks, M10); BGP
   sessions read every poll and their down / up / reset as events,
   verified on a CHR with a real session
3. CVE + vendor patch gap + device-mode flagged (M9.1–M9.3). — M ✅ v0.6.0:
   device-mode flagged read, shown first and told (M9.3); the vendor patch
   gap from MikroTik's release notes (M9.2); CVEs from NVD matched by
   version, with badge, banner and card (M9.1, ADR-0007); all on the
   Security page and as webhook events
4. Auto-block/IDS + GeoIP generator (M9.4, M9.5). — M 🟡 v0.6.0: the
   login-attack watch with audit and auto mode — address-list writes
   through ADR-0005, verified on a CHR (M9.4, ADR-0008); 0.7.34: the country
   of attacking addresses from DB-IP's monthly table; the GeoIP list generator next
5. Prometheus `/metrics`, OpenAPI (done in 0.7.29), Zabbix template and MCP endpoint (read-only; done in 0.7.30; OAuth later) (M11). — M
6. Passkeys (M1.8). — S ✅ 0.7.33

## Read-only depth (M17) — before the rest of Phase 4

Reads only, so it needs no router-safety list, but every new read is
checked on the CHR for no trace (M16.5) before a real router:

1. Device tabs that read configuration (M17.1, the read parts of M4.4,
   M4.6, M4.7, M4.10, M4.11). — L ✅ 0.7.0: read on
   demand, one tab per area; tabs only for areas the device has and the
   FastTrack warning 0.7.7
2. Uplinks with traffic over 24 h / 7 days (M17.2); the probe stays
   M16.3. — M ✅ 0.7.0, rate charts 0.7.3
3. Acknowledge an issue (M17.3). — S ✅ Security page and dashboard alerts
   in 0.7.0; upgrades and "Needs attention" statuses 0.7.2
4. Log rules (M17.4), then the log digest (M17.5). — M ✅ M17.4 0.7.0; M17.5 0.7.0, one block per site 0.7.2
5. Address-list thresholds (M17.6). — S ✅ global lists in 0.7.0; per device 0.7.2
6. Interface lists (M17.7). — S ✅ a tab of M17.1; on each port 0.7.2
7. Second address of a device (M17.8). — M ✅ 0.7.8
8. Patch-gap snapshot (M17.9). — S ✅ 0.7.0

Topology (M12, Phase 4 item 3) comes after these.

## Phase 4 — Depth and polish

1. Device tabs: DHCP, Wi-Fi, IPsec, WireGuard wizard, LTE, routing,
   firewall, IPv6 (M4.4–M4.11) — their read parts move to M17.1; left here:
   Wi-Fi, LTE, IPv6, the WireGuard wizard and static leases. — L
2. PoE budget tables (M4.2). — M
3. Scan + topology (M12). — M 🟡 the topology map 0.7.9; scan and adding (M2.8) 0.7.10
4. Phone layout, PWA, RU/UK/EN (M13). — M 🟡 0.7.31: bottom bar, drawer, PWA, labels in three languages; 0.7.32: the rest of the texts, device cards, bottom sheets, pull to refresh; 0.7.33: phrases with values inside; 0.7.34: swipe between tabs, the server's error messages and the last texts ✅
5. Device bundle export/import between instances (M2.7). — S ✅ 0.7.8

## From a fleet in use (M16) — alongside the phases

By what must hold before Mayak meets a real fleet:

1. Before the first real site (rollout step 3): no trace on the router
   (M16.5), no credentials to a foreign router at an overlapping address
   (M16.1, CHR test), read-only installation (M16.6), pause a site
   (M16.2). — M
2. With Phase 3: certificates' expiry (M16.7), services open to anyone
   (M16.8), heartbeat out (M16.4), notifications without addresses
   (M16.11), fleet register export (M16.13). — M
3. WAN link check (M16.3) — after a lab test of the probe with a read-only
   account. — S ✅ 0.7.31 (off by default; CHR with the read-only account)
4. With Phase 4: roles, CAPsMAN access points and unmanaged neighbours
   (M16.9, with Wi-Fi M4.5 and topology M12), kiosk session (M16.10), port
   labels (M16.12). — M

## Phase 5 — VLAN editor (M5)

Only after CHR integration tests cover every scheme and the on-device
rollback. — L

## Rollout to a real fleet (every phase)

1. CHR in CI → 2. one lab router with a **read-only** account → 3. one
site → 4. whole fleet. Write access (commands, upgrades, VLAN) only after
read-only has run clean for a while, and first on a lab router.
