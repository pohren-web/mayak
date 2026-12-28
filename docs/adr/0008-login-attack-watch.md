# ADR-0008 Login attacks: watching the syslog, and blocking

- Status: **Proposed** (implemented in v0.6.0: the watch, audit and auto
  mode; the writes verified on a CHR 7.24.4 over SSH and REST).

## Context

SPEC M9.4 asks for an IDS from the routers' syslog: count failed logins per
source address over the whole fleet, list the addresses that fail too
often, and — in an auto mode — put them on an address-list of the routers
that opted in, with a RouterOS timeout, never touching the firewall chains.

What RouterOS 7.24.4 writes (seen on a CHR, kept in
`test/fixtures/routeros/7.24.4/chr-login`): `login failure for user nobody
from 172.17.0.1 via ssh` (and `via rest-api`), topics
`system,error,critical`; a successful login `user mayak-ro logged in from
172.17.0.1 via ssh`, topics `system,info,account`. A connection refused by a
service's "available from" list is **not** logged for ssh or www; public
reports show `denied winbox/dude connect from …` for Winbox only.

The worst thing this feature can do is lock Mayak out of the fleet:
an auto mode that blocks Mayak's own address (after a wrong stored
password, say) would cut every router off from its manager at once. The
second worst is to be blind: "admin" is the name guessed most, and many
fleets are polled as admin.

## Decision

1. **Input:** the messages of known routers only (the syslog receiver's
   attribution, SPEC M8). `login failure for user … from … via …` always;
   `denied … connect from …` only when Settings → Security asks for it.
2. **Counting:** per source address, over all routers together, in a
   sliding window (default 5 failures in 10 minutes). An address is listed
   once per burst and stays listed for the timeout (72 h by default); more
   failures meanwhile are added to the listed entry. The window lives in
   memory (bounded per address); a restart loses at most one window.
3. **Never counted** — checked before counting, so nothing of it is kept:
   - private, loopback, link-local, CGNAT and unique-local addresses;
   - the whitelist (addresses and networks typed in by an admin of all
     sites; at least /8 or /16 wide);
   - the routers' own addresses (device hosts) and the server's interfaces;
   - **Mayak's address as the routers see it**, learned from the
     routers' own log: a successful login that is Mayak's (below);
   - **Mayak's own logins**: on a router, a failure of an account
     Mayak uses *on that router* (its polling account or account for
     changes) *over the way it logs in there* (`via ssh` for an SSH device,
     `via rest-api` for a REST one) — a wrong stored password is not an
     attack. The same name on another router, or over Winbox, counts:
     "admin" guessed over Winbox is an attack even where Mayak polls as
     admin over SSH.
4. **Audit mode** (default): the Security page lists the offenders (a
   scoped user sees those that hit routers of their sites, with only those
   routers), and the webhook event `ids.detected` tells of a new one (the
   address and counts, no router names: it reaches every webhook).
5. **Off** counts nothing.
6. **Auto mode** — the setting asks for a confirmation (the Settings page
   asks; the API wants `"confirm": true`). A new offender is added to the
   address-list `mayak-blocklist` (`/ipv6 firewall address-list` for IPv6,
   kept as `/128`) of every router that opted in, with `timeout=` the
   listing time, so RouterOS releases it by itself; an entry already there
   gets its timeout renewed, never a second one. Mayak never adds a
   firewall rule: the page shows the drop rule for the admin to add.
7. **Routers opt in by hand:** admins, for routers they see, with a
   confirmation of the exact ids; a router must take writes (ADR-0005:
   enabled, not SNMP-only, identity sure) with an account that may write —
   a read-only polling account needs an account for changes.
8. **Through ADR-0005:** every add and remove goes through the executor
   (its own connection, the pinned identity, the account for changes),
   one run at a time (a queue), sequential over the routers; a run stops
   after 2 failed routers and holds the rest. A router nothing could be
   sent to (offline, in a run, no login) is not a failed one (audit D1,
   2026-12-21: two switched-off routers kept all the others from blocking).
   What did not go through is tried again by itself while the address is
   listed: an offline router when it answers its polls again, a failing one
   after 1 to 30 minutes and last in the order, the held ones with the next
   try - unless a router lost the connection while the address was written.
   It may be Mayak's own address: then it goes nowhere else until such a
   router answers a login again. Each run is in the activity
   log with the result per router, kept on the offender for the page.
9. **Safety stop of the mode:** more new blocks within an hour than the
   limit switch the mode back to audit, kept over restarts, with an
   activity-log entry and the webhook event `ids.paused`. What waited in
   the queue is not blocked. The limit and what follows the stop: the
   section "Scale" (the first version had a fixed 20 and stayed in audit
   until a person switched auto on again).
10. **Release by hand** (admins of all sites, confirmed) removes the entry
    from every router that blocks; a whitelist entry releases the blocked
    addresses it covers.

## Trust

Added after the attack review of 2026-11-12 (A3, A4, A5; the fix of REVIEW
S3 had closed one case of the class, not the class). Syslog has no
authentication, so what a message may do depends on how it came:

| How the message came | Logs page | List of offenders | Block on the routers | Teaches Mayak's own address |
|---|---|---|---|---|
| Names a router in its header; the sender's address is no router's | yes, marked | no | no | no |
| **Untrusted:** from an address of the router, over UDP or from an interface address; or in a format other than CEF, or a CEF event without its proof (point 5) | yes | yes, "not confirmed" | no | no |
| **Trusted:** over TCP from the router's management address (the device's host; over UDP too with `IDS_TRUST_UDP=true`) **and** a CEF event whose own fields say what its text says (point 5, ADR-0011) | yes | yes | yes | yes |

The sender of a UDP datagram can be forged from any network without source
filtering, and an interface address of a router is the default gateway of
its LAN: any host there can send "from" it. A TCP connection needs the
handshake to come back.

1. **An untrusted message can do one thing:** list an address, for a person
   to look at (and cause the event `ids.detected`, which is information
   only). It never causes a write to a router, never holds one back and
   never prevents one.
2. **Two counts, apart.** Every counted message goes into the window that
   decides the list; only trusted ones go into the window that decides the
   block. Auto mode queues a block when the threshold is reached in the
   trusted window, never for the message that happened to be the last (A3).
   Each window is bounded per address by itself, so a flood of forged
   failures cannot push the real ones out of the trusted count.
3. **A listing does not stop the trusted count.** An offender carries
   `confirmed`: the threshold was reached in trusted messages. An address
   listed from untrusted messages is "not confirmed"; when the trusted
   count reaches the threshold it becomes confirmed, its listing time
   starts again and auto mode blocks it — being listed gives no immunity
   (A4). An address already blocked, or whose block waits in the queue, is
   not queued again.
4. **Mayak's own address is learned from trusted messages only** — a
   "logged in" line of one of its accounts that matches a login it really
   made. Mayak logs in all the time, so an untrusted line always finds a
   login to match (A5). Every new address is in the activity log
   (`ids-own-address`: the address, the router, the account), because it is
   never counted or blocked from then on. Addresses learned before 0.6.3
   were dropped by the migration: their origin is unknown.
5. **The message must prove itself** (A6; ADR-0011, which replaces the
   guesses of 0.6.3 written here before). The user name of a failed login
   is what the client sent, and RouterOS 7.24.4 — seen on a CHR — cuts a
   log record at a line break inside it and sends every piece as a message
   of its own, in every format, over UDP and TCP. A piece can read
   `login failure for user admin from <any address> via ssh`.
   - Only the CEF format (`remote-log-format=cef`) lets a real login be
     told from a piece: RouterOS writes `outcome=` and `src=` after the
     text and escapes every `=` and backslash that came from the client. A
     message is trusted when it is a CEF event whose `outcome` and `src`
     say what its text says. The formats `default` and `syslog` are never
     trusted, whatever way they came. Over TCP only CEF separates messages
     at all.
   - Every message is judged by itself: pieces are listed at most, and
     they do not distrust the router's real reports (0.6.3 distrusted the
     router for the window — one login could hold its blocks back). The
     activity log tells of them (`ids-injection`, at most once an hour for
     a router).
   - UDP: one datagram is one message; line breaks inside become spaces.
   - `denied … connect` is never trusted: what RouterOS adds to it was not
     seen.
6. **Outside this model:** a router that is itself compromised. Its
   messages are trusted by definition; what bounds it is the whitelist, the
   safety stop of new blocks per hour and the check of the whitelist and
   the own address right before every write.
7. **A host behind the router's own NAT** (independent audit I2,
   2026-12-22; solved in 0.7.52). A TCP connection proves the address, not the machine: what a
   router masquerades leaves with the router's address. A host in its LAN that
   reaches Mayak's syslog port can send a CEF line that counts as trusted.
   So a trusted message only raises the question: before a block, and before an
   address is learned as Mayak's own, the routers that sent the messages are
   asked, and their own log must hold these logins (ADR-0011 "Read back"). Not
   there, or not readable: nothing is written, the address is "not confirmed"
   and the activity log says why (`ids-unconfirmed`). What a router lacks for
   its word to be enough is shown beforehand (`internal/ids/ready.go`, queue 81).
8. **Whose word reaches the whole fleet** (independent check V5, 2026-12-23;
   v0.7.54). A block is written on every site's routers, so only devices an
   admin of all sites stands behind may cause one (`devices.ids_source`): set
   by the server when such an admin, signed in, adds the device; dropped when
   somebody else points it at another machine (host, second host, port,
   method, an accepted identity); given by hand with `POST /api/ids/sources`.
   The others' messages only list.
9. **Mayak's own address is known per router** (V4): routers may see Mayak
   under different addresses. A router whose own log showed no login of Mayak
   for 30 days confirms nothing, and an address Mayak logged in from by the
   very log just read is never blocked. Every address of the fleet's routers is
   their own, too: second host, resolved name, interfaces (V2).

### What a flood may do (audit D17, 2026-12-22)

Untrusted messages list at most, but 15 000 of them made 3000 rows and 3000
webhooks. Within an hour, unproven detections are told one by one up to 20 and
listed up to 100 (1000 at a time); the rest is counted, shown on the page and
told once, at the end of the hour, as `ids.detected` without an address
(`more`, `notListed`). A trusted detection is never held back, and an address
listed in silence is told when it is proven. Each window counts 20 000
addresses at most; on top of that, one with the fewest failures of a random
few goes. The numbers are assumptions, not measured on the fleet.

## Scale

Added after the attack review of 2026-11-12 (A14). The first version was
sized for one site of ten devices; on a fleet of 30 routers with public
addresses it stops itself, and an attacker can make it.

1. **The limit follows the fleet.** `ids.max_per_hour = 0` (the default)
   means: 2 new blocks an hour for every router Mayak logs in to (SSH or
   REST), never under 20, never over 240. A number typed in is the limit,
   whatever the fleet.
   - Why per router: offenders are counted over the fleet, and every router
     with a public address brings its own background of password guessing.
     A fixed number that fits ten routers is used up by the background of
     thirty.
   - Why 2: **an assumption, not a measurement** - no fleet was reachable
     when this was written. It keeps the installed site (10 devices) at the
     20 it had and gives 30 routers 60. The procedure in
     `docs/AUTOBLOCK.md` (step 2) replaces it with a number measured in
     audit mode: the Security page and `GET /api/ids` (`rate`) count the
     confirmed offenders of every clock hour - each is one block in auto
     mode - whatever the mode.
   - Why a ceiling: what the stop protects is the routers - the size of
     their lists and the logins on them - and that does not grow with the
     fleet. One block is one login on every router that blocks; 240 blocks
     an hour with the 72 h timeout are at most 17 280 entries on a list.
     A run over 30 routers takes 0.5-2 s a router, so about 60-240 blocks an
     hour is also all one run after another can write; past that the write
     queue (256) fills and says so in the server's log. Writing several
     offenders in one login would lift that; not done.
2. **The stop is not for good.** `ids.resume_hours` (1 by default, 0 = as
   before) after the stop auto mode is switched on again by Mayak, the
   count of new blocks starts anew, and the addresses confirmed while it
   was off are blocked - the latest first, at most half the limit, so the
   stop does not trip on them at once; the rest are blocked when they are
   confirmed anew. The activity log (`ids-resumed`) and the webhook event
   `ids.resumed` say so. With a stop for good, 21 addresses (or as many as
   the limit plus one) bought an attacker an unblocked run until a person
   looked; now they buy at most the hours of the setting, and what was
   confirmed in them is blocked afterwards. What a flood or a mistake can
   put on the lists stays bounded: the limit an hour.
   - The time of the return is kept over restarts (a stored value no page
     edits). Nothing comes back when auto may not run then (no whitelist,
     own address unknown: `ids-paused` says why), when the server is
     read-only, or when a person set the mode meanwhile - to anything, also
     to "audit" as it is: their word stands. A stop for the other reason
     (whitelist empty, own address unknown) never comes back by itself.
3. **An IPv6 source is counted under its /64.** A host or a site has the
   whole /64 to try from, so counted by address every attempt is a first
   one and the limit is spent on one network. The offender is the network
   (kept under its network address, shown as `2001:db8:a:b::/64`), the
   entry on the routers is the /64, and a release takes the /64 off.
   - Never for a /64 that holds an address which is never counted (Mayak's
     own, a router's, a whitelist entry): blocking the network would cut
     that address off. Its addresses are counted one by one, as /128. The
     check is made when a failure is counted and again right before every
     write; a whitelist entry or an own address that appears inside a
     listed network takes the network off the list and off the routers.
   - IPv4 stays per address: a /24 is shared by strangers far more often
     than a /64.

## Consequences

- The routers must send their syslog to Mayak (Logs → set up a
  router); without it the watch sees nothing, and the page says so.
- An attacker guessing exactly the account Mayak uses on a router, over
  the way Mayak logs in there, is not counted on that router. A
  dedicated account name for Mayak (mayak-ro) closes that gap.
- Behind NAT, the address Mayak is learned under is the NAT's; anybody
  else behind the same address is never counted either.
- Entries with a timeout are dynamic: a reboot of the router clears its
  list until the next new offender. Re-adding the active blocks after a
  router restarts is not done yet.
- Switching auto on blocks only offenders caught from then on: an address
  listed before is blocked when its trusted count reaches the threshold
  anew.
- Routers that send their syslog over UDP only (without `IDS_TRUST_UDP`),
  or in a format other than CEF, are watched and listed, but nothing they
  report is ever confirmed or blocked, and Mayak's own address is not
  learned from them — auto mode cannot be switched on from their messages
  alone. For blocks a router sends `remote-protocol=tcp
  remote-log-format=cef` (ADR-0011).
- `ids.detected` tells of a listing, confirmed or not: a forged UDP
  message can cause the event, never a write.
