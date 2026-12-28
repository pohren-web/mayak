# ADR-0014: Planning VLAN changes of a bridge

Status: proposed, the ground implemented (0.7.75, `internal/vlan`), verified on
a CHR 7.24.4. SPEC M5, queue 130. Since queue 140 a page shows plans and nothing
more: no page and no API can run one ("To look at" below). Builds on
ADR-0005 and ADR-0013.

## Context

A wrong VLAN on the port Mayak comes in by cuts the router off, often one far
away. The editor of SPEC M5 needs, before any page: the commands from what is to
what is wanted, what takes them back, and to know which port and VLAN must not
be touched.

## Decision

1. **One scheme:** a bridge with VLAN filtering. Refused, with the reason:
   VLANs in the tables of a switch chip, a bridge that joins VLAN interfaces, a
   bridge that is switched off, tags of another type or tags on tags. So is a
   table the plan does not understand: a name that is no port of the bridge, a
   port untagged in a VLAN that is not its own. What is not understood is never
   dropped in silence: another port would lose its VLANs, and the undo timer
   would not help, since Mayak itself still gets in. A port nothing is asked of
   keeps every setting. The model checks that a plan of no change is empty.
2. **The whole bridge is wanted, not a difference.** `State.Current` gives a
   bridge as it is; a change of it goes to `State.PlanFor`. Every port must be
   named. Nothing left to do = the router is as wanted: the check after a
   change is the same function.
3. **Read with `get`, not with `print`** (measured): `print as-value` leaves out
   the set `tagged` and `untagged` lists, and the bridge's own PVID without
   filtering. `find where vlan-ids=` finds only rows of one VLAN; the internal
   number of a row stays the same after a reboot. An answer cut short is an
   error: a plan on half a table would remove what it did not see.
4. **Order:** filtering is switched off first and on last. Rows of the table
   are changed, never removed; a VLAN that parts from its row gets a row of its
   own. The bridge's own PVID is said even when it looks right: RouterOS hides a
   value set earlier and brings it back with the filtering.
5. **What takes it back** restores everything the commands touch, may run twice
   and after any part of them. A model of the commands checks it on thousands
   of random routers (`plan_test.go`).
6. **The way of Mayak is asked from the router:** its list of services shows the
   open connections with both addresses; the route check tells the next hop, ARP
   its MAC, the bridge table the port. A plan after which frames would not pass
   that way is **refused**, whatever the undo timer would do. What is not known
   is a warning: silence is kept only for an address on a physical port outside
   every bridge. A tunnel, VRRP or a bond may run over the very bridge. A VLAN on
   a VLAN counts with the tag the bridge sees. Every connection to that service
   counts, also one of somebody else.
7. **`Editor.Apply`:** the router is read anew, the plan must be the one that was
   confirmed, a backup is taken (none, no change), then the commands run under
   the undo timer; they stay only when a new login reads the router back and
   finds nothing left to do.

## Consequences

- Tested on the CHR with the link really lost: the router came back alone in
  about a minute and a half, with every setting as before.
- The hardware side is not tested and cannot be on a CHR: whether a switch chip
  keeps forwarding in hardware is only warned about, by a list of chips.
- IPv6 between Mayak and the router, VRFs and MSTP are not understood: a warning
  or nothing.
- Before a page uses it: a real switch of the lab, and the owner's word (writes
  to the fleet).

## To look at (queue 140)

- `GET /api/devices/{id}/vlans` reads the bridges, `POST …/vlans/plan` works out a
  change; the page is `#/vlans/{id}`. Both only read, so they ask neither for the
  mark for writing (ADR-0005) nor for a confirmation, and work with `READ_ONLY=true`.
- **Not through the Executor:** `poller.VLANReader` runs one fixed script with the
  account of the polls and takes no script from outside. A test holds that every
  command in it reads; the list of the Executor's callers has no line for the page.
- A router polled over REST is read over SSH, like its backups. What is read is
  kept 10 minutes, so trying one change after another asks the router once; the
  page says when it was read. `Editor.Apply` reads anew whatever the page showed.
- A bridge whose own plan of no change is an error is shown with the reason and
  without the fields to change.
- Corrected (measured on a CHR 7.24.4, queue 139): point 6 holds over SSH. A REST
  connection stands in the list of services as `reverse-proxy` where that service
  shares port 443 with `www-ssl`, and shows a little late. The script looks for both
  names; the page reads over SSH. A change over REST (`Editor`, not in use) may
  still find no connection, which is a warning, not a refusal: to be settled before
  anything runs a plan.
