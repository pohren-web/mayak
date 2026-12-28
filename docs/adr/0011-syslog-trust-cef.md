# ADR-0011 A syslog message is trusted only as a CEF event with RouterOS's own fields

- Status: **Proposed** (accepted by the owner 2026-11-13 as "variant A";
  implemented; measured on a CHR 7.24.4, the same on 7.25.3, 2026-12-22).
- Closes attack review 2026-11-12, finding A6. Changes ADR-0008 "Trust",
  point 5.

## Context

The login-attack watch (ADR-0008) writes to routers on the word of their
syslog. ADR-0008 "Trust" made the *sender* sure: only a message over TCP
from the router's management address counts towards a block. A6 asked the
next question: is the *message* what it reads as? The user name of a failed
login is whatever the client sent. If a line break in it reaches the remote
log, what follows reads as more messages of the router.

0.6.3 closed Mayak's side by guessing (a datagram is one message; a TCP
line without a priority is not trusted; a `login failure` line cut before
`via` distrusts the router for the window) and left RouterOS unverified.

### What RouterOS 7.24.4 does (CHR)

Measured by `internal/syslog/lab_chr_probe_test.go`: failed logins with
forged names over SSH, REST, API, FTP and telnet, the same text logged by a
script of the router, seven remote actions capturing the bytes (UDP and TCP
in `default`, `syslog`, `cef`; `syslog` without topics). The bytes are in
`test/fixtures/routeros/7.24.4/chr-syslog-line-breaks`.

1. **RouterOS cuts the record itself.** A line feed in a message makes
   separate records of the router's log, each sent as a message of its own
   with the router's header and the topics `system,error,critical` — in
   every format, over UDP and over TCP, and in `/log` too. The name
   `x⏎login failure for user admin from 198.51.100.7 via ssh⏎y` gives five
   messages; two of them are exactly
   `login failure for user admin from 198.51.100.7 via ssh` (the second
   comes from the record's `extra-info`, cut the same way). In `default` and
   `syslog` they are, byte for byte, what a real failure looks like.
2. SSH, REST and the API take such a name. FTP and telnet end the name at
   the line break themselves. A lone CR cuts nothing. Long names (over a few
   hundred bytes) are refused by every service without a log record.
3. **Over TCP only `cef` separates messages.** In `default` and `syslog`
   RouterOS puts nothing between them (and `default` has no priority
   either): such a stream cannot be read at all. `cef` ends every event
   with `cef-event-delimiter`, CR LF by default. A CEF line has no priority:
   `Nov 13 18:53:18 <identity> CEF:0|MikroTik|<board>|<version>|10|<topics>|High|dvchost=… dvc=… msg=…`.
4. **In `cef` a real login says so in fields of its own**, written by
   RouterOS after the text (the record's `extra-info`):

   ```
   msg=login failure for user x from 192.0.2.7 via ssh app=ssh duser=x outcome=failure src=192.0.2.7
   msg=user mayak-ro logged in from 192.0.2.7 via ssh app=ssh duser=mayak-ro outcome=success src=192.0.2.7
   ```

   Seen for ssh, rest-api, api, ftp and telnet. Everything that came from
   the client is escaped, in the text and in `duser` alike: `=` as `\=`, the
   backslash as `\\`. A piece of a cut record has no `outcome=` and no
   `src=`: the fields are cut at the same line breaks, their first line
   (`app=… duser=<start of the name>`) goes with the last line of the text,
   the others are sent as text. In the 1039 CEF events of the probe's three
   runs no piece carried them — with the fields spelled out in the name, a
   backslash last in it, a backslash before each `=`, a whole CEF event in
   it.
5. The router's own log is cut the same way; there too only `extra-info`
   tells a real record (REST returns it; `print as-value` over SSH does
   not).

So before this ADR nothing a real router sent could be trusted over TCP
(`syslog` unreadable, `cef` not understood), and with `IDS_TRUST_UDP=true`
one failed login of an anonymous client put any address on the block list.

## Decision

1. **The receiver reads the CEF format** (`internal/syslog/parse.go`): the
   text, the topics, the identity, and `outcome=` / `src=`. Only a line that
   has no priority and begins with the time is an event: in the other
   formats RouterOS starts a message with a priority (`syslog`) or the
   topics (`default`), so a piece of a cut record — a whole CEF event typed
   into a user name — never stands where an event starts. Fields are read
   with the escapes honoured; a field written twice says nothing.
2. **A message is trusted when both hold:**
   - the sender is sure, as before: TCP from the router's management
     address (UDP too with `IDS_TRUST_UDP=true`);
   - the message proves itself: a CEF event whose `outcome` is that of its
     text (`failure` for `login failure …`, `success` for `… logged in …`)
     and whose `src` is the address the text names (`ids.Proof`).

   Only a trusted message counts towards a block or teaches Mayak's own
   address. Everything else that reads as a login message is listed at most
   ("not confirmed"), as untrusted messages were.
3. **`default` and `syslog` are never trusted**, over TCP or UDP, with or
   without `IDS_TRUST_UDP`: they have no fields. They remain for the Logs
   page and the list.
4. **Every message is judged by itself.** The "not trusted for the window"
   of 0.6.3 is removed: it let one login with a line break hold a router's
   blocks back while the same client guessed passwords. From a sure sender,
   a cut `login failure` line or a login message of a CEF stream without
   its proof is told in the activity log (`ids-injection`, at most once an
   hour for a router).
5. `denied … connect from …` is never trusted: what RouterOS adds to it was
   not seen. It still lists, when Settings ask for it.
6. A TCP stream without line breaks is refused as before (64 KiB), and the
   server's log now says why and what to set.

## Alternatives

- **Confirm a block by reading the router's log over the pinned
  connection** (the review's suggestion). *Added after all in 0.7.52, on top of
  the CEF proof: see "Read back".* The log is cut too; what tells a
  real record is the same `extra-info`. It costs a login on every reporting
  router for every offender, 1–4 s apart (ADR-0009) — on 30 routers with
  the usual background of guessing, logins all the time and blocks late —
  and over SSH the field needs a text parser. CEF carries the same proof in
  the message, with no login.
- **Trust no syslog** (auto mode never on). Safe, and no feature.
- **Keep guessing from the stream** (0.6.3). Shown bypassable in the review
  and, on a real RouterOS, moot: the pieces are whole messages.

## Consequences

- A router that should cause blocks sends its log with
  `remote-protocol=tcp remote-log-format=cef` (RouterOS 7.18 or later by
  MikroTik's manual; verified here on 7.24.4). `docs/AUTOBLOCK.md` and the
  Logs page's "Router setup" say so. A router left on UDP or on another
  format is watched and listed, never confirmed.
- The proof rests on one behaviour of RouterOS: it escapes `=` and the
  backslash of what a client sent, and writes `outcome=` and `src=` itself.
  The CI job `chr` checks exactly that on the pinned RouterOS version
  (`TestLabSyslogLineBreaks` reads what the CHR sends with the receiver's
  code and the watch's rule; `test/chr/ids-inject.test.js` runs the whole
  chain). A new RouterOS version is trusted after that job passed on it.
- Not verified: Winbox logins (no client here) — if their events lack the
  fields they are listed, not trusted; RouterBOARD hardware; RouterOS
  versions other than 7.24.4 and 7.25.3; `cef-event-delimiter` changed by the admin
  (without a line feed in it the stream is not read at all — fail closed).
- A client that guesses passwords with names RouterOS cuts is not counted
  by those logins; such names are no account's, so nothing is guessed by
  them either.
- Outside this model, as in ADR-0008: a router that is itself compromised.

## Read back (2026-12-23, v0.7.52, queue 80)

The CEF proof shows that RouterOS's own words were used, not that the router
said them: a TCP connection proves an address, and a host behind the router's
NAT has the router's (independent audit I2). So the word of a message is now
checked against the router's own log.

1. **When.** In auto mode, before a block: the routers whose trusted messages
   reached the threshold are asked, and together they must hold that many
   failed logins from the address within one window. And before an address
   becomes Mayak's own (never blocked): the router must hold that login - the
   account, the service, the address, within 2 minutes. In audit mode the
   same question is asked, once for as long as an address is listed, only to
   count it (0.7.53, queue 82): the measurement is then what auto mode would do.
2. **How.** One fixed command that only reads, over the polling session, so
   with no login of its own (the objection above was the cost of a login per
   router and offender; sessions stay open since ADR-0009), or a GET over REST.
   The connection is to the pinned host key or certificate.
3. **What counts as a login there.** Only the entry's `extra-info` with
   ` outcome=… src=…`: the log is cut at a line break as the messages are, and
   the client's `=` is escaped there, too. `print as-value` leaves the field
   out, `/log get` and REST give it (measured on a CHR 7.24.4 and 7.25.3,
   `lab_loginlog_test.go`). Times are compared with the router's own clock, so
   a wrong clock does no harm.
4. **A flood of forged messages** cannot make Mayak ask a router all the time:
   one reading in 5 s answers all that waits. An address that is not confirmed
   does not count towards the safety stop.
5. **Fails closed.** A router polled over SNMP, offline, or whose log no longer
   holds the entries (1000 lines by default) confirms nothing. Who can flood a
   router's log can keep an address from being blocked, never cause a block.
6. Addresses learned before are dropped by migration 0076 and learned again.
7. **Not confirmed is not the last word** (independent check V3, v0.7.54). An
   address counts once per burst; one that never pauses would be looked up
   once. So 2 minutes after a look that bore nothing out, on a change of the
   mode and at each new listing its next failure has the logs read again. A
   reading runs under the service, not under the request that asked for it (V6).

What it does not cover: a router that is itself compromised (ADR-0008, point
6). `denied … connect` is still never trusted.
