# ADR-0009 SSH logins to one router are spaced

- Status: **Proposed** (implemented 2026-10-13; measured and verified on a
  CHR 7.24.4, and on 7.25.3 since 2026-12-22 — see "RouterOS 7.25.3" and "Somebody knocks all the time"; a
  RouterBOARD is still to be measured).

## Context

Mayak logs in to a router over SSH in three roles: the polling session
(one persistent login, ADR-0002), a write (its own connection and often
another account, ADR-0005), and a configuration export. RouterOS 7.24.4
refuses some of these logins although the password is right. The router's
log then shows `login failure` for the accounts involved, the write fails
with "authentication failed", and a login watch (ours, ADR-0008, or the
admin's own) sees an attack that is not one.

Two causes were found one after the other:

1. **Logins of different accounts that overlap in time** — both fail
   (found 2026-09-30). Since then one login at a time per router host, SSH
   and REST requests alike (`holdLogin`).
2. **Logins that follow each other quickly** — found 2026-10-13, when a CHR
   test kept failing now and then with the logins already one at a time.
   Measured with plain SSH connections, no overlap, 20 logins one after
   another, each running a command and logging out
   (`internal/routeros/lab_login_probe_test.go`, `MAYAK_LAB_LOGIN_RAW=1`):

   | The run | Refused of 20 | First refused |
   |---|---|---|
   | one account, no pause | 3 | 16th |
   | two accounts in turn, no pause | 18 | 3rd |
   | two accounts in turn, 300 ms | 14 | 4th |
   | two accounts in turn, 1 s | 13 | 4th |
   | two accounts in turn, 2 s | 11 | 8th |
   | two accounts in turn, 4 s | 0 | — |
   | one session held open, the other account in and out, no pause | 11 | 8th |
   | the same, 1 s | 13 | 3rd |

   A single pair of logins, with 15 s of quiet before it, never failed in
   48 rounds — whatever the order and whether the first session was open
   or closed. After refusals the router turns every login away for some
   seconds. RouterOS documents no such limit; this is observed behaviour.

In the server it showed where two logins meet: editing a device ends its
polling session, the next poll logs in again, and a write to that device a
moment later logs in with the account for changes.

## Decision

1. SSH logins to one router host are **spaced** (`paceLogin`): a login
   waits until 4 s have passed since the last SSH login to that router by
   another account, 1 s since one by the same account. One login waits or
   logs in at a time per router; routers do not wait for each other.
2. The gap is counted from the end of the last login attempt, refused or
   not — a refusal is followed by the same wait, not by a quick retry.
3. REST requests are not spaced: they authenticate per request without a
   login in RouterOS's sense most of the time, and spacing them would slow
   every REST poll. They still take the one-at-a-time slot.
4. The polling session is not affected in the steady state: it logs in
   once. `RetryRefused` (a write tries a refused login three more times)
   stays as the second line.
5. The numbers are constants in the driver, not settings: they describe
   RouterOS, not a preference. They change when a measurement on other
   hardware or another RouterOS version says so.

## Consequences

- A write right after another write to the same router waits up to a
  second; a write right after the polling session logged in again (a
  device just edited, a router just rebooted) waits up to four. Bulk runs
  go one router after another anyway.
- 20 logins by two accounts in turn through the driver: none refused
  (same probe, without `MAYAK_LAB_LOGIN_RAW`); the full CHR suite passed
  three times in a row, where it failed one run in four before.
- Not known: whether a RouterBOARD refuses the same way and at the same
  rate (a CHR under KVM with one CPU may be the stricter case), and what
  a person logged in with Winbox adds. To measure: the probe needs two
  accounts and makes failed logins on purpose — on a lab router only,
  never on the fleet.
- A fleet where Mayak's writes and another tool's logins meet on one
  router is outside what the server can space; the read-only installation
  (SPEC M16.6) is the answer there.

## RouterOS 7.25.3 (2026-12-22, v0.7.51)

The CHR suite failed on 7.25.3 with "authentication failed" for right
passwords, and once it began it did not end while Mayak ran. Measured with
plain SSH connections (`internal/routeros/lab_refusals_test.go`,
`MAYAK_LAB_LOGIN_RAW=1`):

| The run, one account | Result |
|---|---|
| a login a second | refused from the 13th on |
| every 2 s | refused from the 19th on |
| every 3 s | none of 25 refused |
| while refusing: a try every 5 s | never let in again |
| ... every 7 s | let in at the second try |
| ... every 10 s | let in at the first try |

So a refused try counts as well, and a server that polls and retries every few
seconds keeps itself out. Added to the decision:

1. After a refused login **nobody** logs in to that router for 10 s, whatever
   the account; the retries of a write wait as long.
2. After 8 logins within a minute the next ones come 4 s apart.
3. The gaps are kept by address **and port**: behind one public address each
   forwarded port is a router of its own.

In the steady state nothing changes: a polling session logs in once. A router
whose stored password is wrong is tried once a poll, as before.

Seen on 2026-12-23 (v0.7.54, `test/chr/ids-inject.test.js` six times in a row):
in three runs of six the login of a block's write was refused after the failed
logins of the test itself. The block was deferred and written by itself 66 to
87 s after the attack. Whether somebody who knocks without a pause can hold the
write back for longer: the next section.

## Somebody knocks all the time (2026-12-23, queue 86)

`internal/routeros/lab_flood_test.go` (`MAYAK_LAB_FLOOD=1`,
`CHR_SECOND_SOURCE=1`): wrong passwords go to the CHR while the right one is
tried every 10 s over SSH and over REST, for a minute each; a session opened
before goes on running commands.

| Who knocks | SSH, right password: 7.24.4 | 7.25.3 | REST | The open session |
|---|---|---|---|---|
| nobody | 6 of 6 | 6 of 6 | 6 of 6 | works |
| another address, one login after the other | **0 of 6** | **0 of 6** | 6 of 6 | works |
| another address, one login every 5 s | 2 of 6 | 1 of 6 | 6 of 6 | works |
| another address, 5 at once | **0 of 6** | **0 of 6** | 6 of 6 | works |
| Mayak's own address (behind one NAT), every 5 s | 3 of 6 | 1 of 6 | 6 of 6 | works |

After the knocking ends the right password is let in at the second try, some
15 s later.

**So yes: whoever can reach the SSH port keeps everybody out of it, whatever
their address, for as long as they knock** - one login every 5 s is enough.
RouterOS counts the refusals for the router, not for the address. What follows:

1. Polling goes on: its session is open, or it is REST.
2. A write over SSH - the block of the very attacker included - does not get
   in. It is deferred and tried again (ADR-0008), without end if they do not
   stop.
3. A router that restarts during the attack is not read over SSH until it ends.
4. A router whose SSH is closed to the internet by its firewall is not
   affected: a dropped packet is no login. That is the remedy that works today
   (Security page, "open to the internet").

A new router was logged in to twice within a second or two: the first session
stored the host key it met, and the stored key made the next read open another
one. After an attack that second login was the one refused (the CHR suite,
`live-traffic.test.js`; 0.7.71 failed the same way in the same order). Since
0.7.72 the session that met the key is kept; with another stored key, address,
account or password it still ends.

Decided: a block that cannot log in over SSH is to be written by a way that
does work - over REST where the router has it, or through the polling session
if its account may write. That changes the path of automatic blocks, so it is
written and tested on the CHR after 2026-12-30, when the measurement in audit
mode ends; until then nothing is blocked automatically anyway.
