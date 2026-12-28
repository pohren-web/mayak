# Provenance — the clean-room record

Mayak was written from scratch. Its feature set was taken from a public
description of the features of the commercial product mikr (mikr.app): its
public README and documentation, restated in our own words in
`docs/SPEC.md`. The work was done without access to mikr's code, container
images, binaries or texts: nothing of it was pulled, unpacked, decompiled or
copied, and Mayak uses none of its texts, icons, screenshots or brand.

This file is the project's clean-room record. The rule that keeps it true
for future work is in `docs/DEVELOPING.md` ("Clean room"); `docs/SPEC.md` is the only
description of the original's features the code is built from.

Later sources, same rule. From 2026-11-20 (SPEC M17) also the behaviour of
the owner's licensed install of mikr as seen through its web interface by a
signed-in user, and mikr's public release notes: what a page shows and does,
restated in our words in `docs/SPEC.md`. No texts, screenshots or icons of
it are kept in this repository, and its code and image stay unread.

2026-12-23 (queue 88-94): the same sources gave the ideas of a backup as soon
as a router is back, notices about chosen ports, a check for a DNS open to the
internet, the quality of an uplink over time, one full copy under a password
and a comparison by command. What each does here is written in our words in
`docs/SPEC.md`; how RouterOS behaves comes from MikroTik's manual and our own
measurements on a CHR.

2026-12-23 (queue 96-100, the network map): the owner asked for a map with
what is connected, as he knows it from MikroTik's The Dude and from mikr's
topology page, whose public description was read that day. How cables are told
from neighbours, how a thing is placed at a port, the page and its texts are
our own (`docs/adr/0012-network-map.md`); how RouterOS answers was measured on
a CHR.

2026-12-23 (queue 101-104, the look of the map): the owner compared our map
with the topology page of his mikr install as a signed-in user sees it, and
asked for cards with the model, colours by kind, two directions, providers and
port speeds on the lines. The drawings (`public/js/mapicons.js`), colours,
layout and texts are our own; nothing of its page is kept here.

The project was called MikrClone until v0.6.0 and was renamed Mayak
(Ukrainian/Russian for "lighthouse") so that it stands as its own product.

Facts about MikroTik hardware come from MikroTik's own public pages, cited
where they are used. From 2026-12-18 (SPEC M4.2): the PoE-out limits of
RB5009UPr+S+IN, CRS328-24P-4S+RM and CRS112-8P-4S-IN from their product
pages on mikrotik.com (`internal/fleet/poe_budget.go`, each with its URL).
These are figures, not text: none of the pages' wording or images is kept.
Also from 2026-12-18: hEX PoE, PowerBox Pro, hEX PoE lite, RB4011iGS+RM,
L009UiGS-RM, hAP ac and CRS354-48P-4S+2Q+RM, from the specification tables
of their product pages; and how `/ping interface=` picks its route, from
MikroTik's RouterOS manual (Ping), for the uplink probe (SPEC M16.3). For the power supplies (queue 22): the
names, volts and watts of MikroTik's DC adapters from its accessories
catalogue, the models' "Max power consumption without attachments" and the
CRS320-8P-8B-4S+RM's built-in supply (600 W, 1150 W with a second), read
2026-12-18.
