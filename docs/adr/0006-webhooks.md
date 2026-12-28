# ADR-0006 Webhooks: requests Mayak sends out

- Status: **Proposed** (implemented in v0.6.0 for the device events; tested
  against a local receiver).

## Context

Webhooks (SPEC M10) are the first requests Mayak sends to addresses its
admins type in, not to routers or MikroTik's feed. Their destinations are
often secrets themselves: a Discord webhook address or an ntfy topic lets
anyone who knows it post there. Custom webhooks carry tokens in headers. An
admin limited to some sites must not learn about routers of other sites
through a webhook. The server usually sits inside the network it manages,
next to things that must not be reached from a typed-in address (a cloud's
metadata service at 169.254.169.254, for one).

## Decision

1. **Write-only secrets.** The address, the headers of a custom webhook and
   the signing secret are stored encrypted (AES-256-GCM, like router
   passwords) and never returned. The API shows `scheme://host/…` and the
   header names. A delivery error has the address replaced by that hint.
2. **Where requests may go.** http and https only. Link-local, multicast
   and unspecified addresses are refused when a webhook is saved (a literal
   address) and again when it is dialled (whatever a name resolves to at
   that moment, so DNS cannot turn an allowed name into a refused address).
   Private and loopback addresses stay allowed: ntfy or a script on the LAN
   or on the same machine is the common case. No proxy from the
   environment; redirects are not followed (a 3xx is a failed delivery).
3. **10 s per attempt**, at most 4 at once, from a queue of 1000 that
   drops (with a warning) rather than holding up the poller. The result
   goes to the webhook's last delivery. A webhook may have **retries**:
   after 30 s, 2 min and 10 min. A failed delivery is kept in the database
   with its next attempt (a restart loses none); given up — or at once on a
   webhook without retries — it stays as a **dead letter** to read, send
   again or clear. At most 100 are kept per webhook.
4. **Signature.** With a secret, `X-Mayak-Signature: sha256=<hex
   HMAC-SHA256 of the exact body>`; `X-Mayak-Event` names the event.
5. **Scope.** Admins manage webhooks (M1.1). A webhook for every site (and
   the routers without one) needs an admin of every site; an admin of some
   sites names sites of theirs, and sees and changes only webhooks whose
   every site is theirs. Device events reach a webhook only for its sites
   and tags; events about no device (the test) reach every webhook that
   takes them.
6. **Events come from what the poller already sees.** A status change
   (offline, not accessible, back online — not "stale", which is our poller,
   not the router), a lower uptime than the last online poll (a restart), a
   different RouterOS version (an upgrade). The poller publishes them to the
   WebSocket hub and the webhooks alike (`poller.Fanout`).
7. **Holding offline alerts.** With a hold time, an offline or
   not-accessible router is told only if it is still not online when the
   time is up; a router back within it is told neither offline nor online.
   The hold is kept in `webhook_held` (v0.7.19, migration 0054): first
   it lived in memory, and a restart - every update is one - lost the
   alert of a router that went down just before it (its status was
   already offline afterwards, so no new event came). One due while
   Mayak was stopped is told 3 minutes after the start, unless the first
   polls show the router back.
8. **Reminders and left-out routers** (v0.7.20, migration 0055). A webhook
   with the event `device.still-offline` is told again every
   `remind_offline_h` hours (1-168, default 24) after a router was last
   seen, while it stays down: slots counted from `last_seen`, one a
   router per look (a minute), the last kept in `webhook_reminded` so a
   restart neither repeats nor loses one; none while the hold still holds
   it. `exclude_tags` leaves out a router with any of them, before the
   site and tag filters - the "all but" a router that is switched off
   every night needs.

## Consequences

- No outbound traffic unless an admin adds a webhook; nothing about the
  fleet leaves otherwise (docs/DEVELOPING.md: no telemetry).
- An admin can still point a webhook at a LAN address; that is an admin's
  right, not a hole — the link-local block keeps the classic metadata
  target out.
- An event about many routers (an upgrade run ending) reaches every webhook
  that takes it, whatever its sites: it carries counts, never router names.
- Events not built yet (LTE) are refused by the API
  until they exist, so a webhook never waits for an event that cannot come.
