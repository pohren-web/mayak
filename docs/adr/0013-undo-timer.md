# ADR-0013: An undo timer on the router itself

Status: proposed, implemented (0.7.75), verified on CHRs 7.24.4. SPEC M5,
M6.12, queue 126. Extends ADR-0005; used by every write that may cut a router
off.

## Context

Some changes can cut Mayak off from the router: a VLAN, an address, a firewall
rule, a port. Then Mayak cannot take the change back, and somebody has to go
there. RouterOS has *safe mode* for this, but only inside an interactive
terminal session, and `/system backup load` reboots the router and also throws
away what others changed meanwhile.

## Decision

1. **The way back is on the router before the change is.** A scheduler entry
   `mayak-undo-<random>` holds the commands that undo the change. It is added,
   and must have run once (idly), before the change is sent: a router that does
   not run its scheduler (device-mode `home`), an account that may not write or
   an undo RouterOS cannot read means that nothing is changed.
2. **Confirmed by a new login only.** After the change Mayak signs in anew,
   sees that the change ran to its end, lets the caller check what it has to
   check, and removes the entry. Nothing of it stays on the router except the
   lines RouterOS itself writes into its log. Anything else - no answer, a
   failed check, a refusal half way, Mayak stopped, a power cut - ends with the
   router as it was before.
3. **Uptimes, not the clock.** Measured on a CHR: an entry with a start date
   follows the router's clock, and with the clock set back three hours it would
   run three hours late; an entry with `start-time=startup` counts its interval
   from the boot, so with 20 s it ran after 9. Therefore the entry ticks every
   5 s and compares uptimes: past the deadline, or below the uptime it was armed
   at (the router was rebooted), it takes the change back.
4. **The state is the comment of the entry:** ready, armed, applied, now,
   `try N at U`, `again N`, returned, failed. Runs of one entry overlap in
   RouterOS, so a try marks itself first; one that has not ended after 60 s, or
   began before a reboot, is held for dead and the next begins. After five
   tries, whatever ended them, the entry says `failed` and is disabled: an undo
   that restarts the router must not do so for ever.
   A command goes on when its connection is closed (measured, over SSH as over
   REST). So the change notes its own job in the comment, and the router ends
   that job before it takes the change back: no line of a slow change comes
   after its undo. The job is the newest one when the change begins; a command of
   somebody else that starts in the same millisecond could be taken for it.
5. **The router decides who was first.** The confirmation is refused by the
   router in the last 3 seconds before the deadline, so a confirmation and a
   tick cannot both win. When the answer to the confirmation is lost: an entry
   that is gone was confirmed, one that is there was not.
6. **One change at a time on a router,** also between two installations of
   Mayak: a second timer is refused while one waits.
7. **What Mayak says.** Kept; taken back, with the reason; or "it is not known,
   check this router", which stops a bulk run at once. A router that went back
   because Mayak did not get in again stops a run of several, too.
8. The wait is 1 to 15 minutes, 2 by default.

## Consequences

- The undo may run twice (a reboot in the middle): it has to be written so.
  For typed commands the page says it; Mayak's own changes are tested for it.
- RouterOS writes "new script scheduled by ..." with the whole undo text into
  its log: no secrets in an undo. The API refuses one that names a password or a
  key, and the page says why.
- A guarded change costs five or six logins and about 15 seconds.
- A reboot, a reset or a restored backup cannot be guarded; the API refuses the
  ones it can tell from the text.
- A power cut in the first second after a write can lose what was written last.
  The timer is at least that much older than the change, so both are lost, or
  the change alone.
- The account needs `write` (as for any change); `policy` is not needed.
