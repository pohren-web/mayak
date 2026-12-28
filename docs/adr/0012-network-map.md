# ADR-0012: How the network map knows what is connected where

Status: proposed, implemented (0.7.56). SPEC M12, queue 96–100.

## Context

Until 0.7.55 the map linked two devices when either saw the other with
neighbour discovery. MNDP and CDP pass through MikroTik switches, so on a site
with ten switches everybody "sees" everybody and most links were not cables.
And it showed only the devices of Mayak, not the computers and phones.

## Decision

1. **A neighbour is a cable in two cases.** Found with LLDP, which stops at the
   first switch; or no third device lies between the two. M lies between D and
   T when D sees both on one port and M sees them on different ports. What
   "sees" means is taken from the neighbours and from the bridge tables, so it
   works without discovery too. Ports STP holds back count for nothing there;
   a neighbour found on one is a standby cable. A VLAN or a bridge is no port
   (queue 136): switches managed over a VLAN all hear each other on it, which
   says nothing of who stands between whom. One heard only there is no cable
   when somebody else on that VLAN is heard on a port as well.
2. **Three or more on one wire** and nobody between them: an unmanaged switch,
   drawn as a node of its own (`s:<device>:<port>`). So is one that is said to
   be on a port, by its comment or by hand (`internal/fleet/portswitch.go`);
   a guess is not drawn.
3. **The tables are read by a loop of its own** (`internal/mapread`), every 10
   minutes, four devices at a time, only reads. Over SSH they share the one
   session of the polls: a command that hangs is given up after 12 s and the
   rest of that device's round is dropped, so a waiting poll (30 s) still gets
   its turn.
4. **The place of a thing is stored, not the tables.** A MAC address is in the
   table of every switch on the way; its place is the port whose far end is not
   another device that has it further on. One row a thing: less to write and
   less kept about people. A device that was not read proves nothing: what
   was known to be at it stays there while it is seen on the port that leads
   to it. A Wi-Fi client gone off the air is not moved to the port of its
   access point, though the switches keep its address for five minutes more.
   With several access points behind one port nobody guesses which; the
   interface of a CAPsMAN names its point by the identity it holds, also when
   `/caps-man remote-cap` tells none. A neighbour that gives neither a name
   nor a system is a computer, whatever else it says (Windows says "bridge",
   "router" and "telephone"). A thing its own switch forgot while the switch
   above still has it stays at its port for a day (`map_hosts.place_at`).
5. **Who sees it**: operators and up, within their sites, as every read of a
   configuration. A viewer sees numbers, and no computers or phones among the
   neighbours either. Kept 30 days after the thing was last seen (setting),
   also with reading switched off.
6. **Two ends of a tunnel** are matched by the network of their interface
   addresses, and IPsec policies by their mirrored networks. An address that
   appears twice in a network matches nothing; so do IPsec networks more than
   one pair of routers has.
7. **No cable rather than a wrong one**: a device that says nothing of itself,
   seen on a port together with a device whose tables were not read, may be
   behind that one and is drawn unlinked.

8. **Providers are not stored** (0.7.62): they are the uplinks of a router
   (`internal/fleet/uplinks.go`) that end at no device of Mayak, worked out
   with the map. The uplink of a switch ends at the router and is none. The
   name is what is left of the port's comment without words like "WAN";
   nothing is asked about it outside.
9. **How it is drawn is the reader's, where it stands is everyone's**: look,
   direction and lines are kept in the browser; places put by hand are saved
   for all, one set a direction (`site:1`, `site:1:down`), in the units of the
   cards, so that changing the look keeps them.
10. **What is hidden** (0.7.63) is a list of nodes, not of branches: a branch is
   what hangs on the node in the tree of that moment. One's own choice stays in
   the browser until an admin of the view saves it for everyone
   (`topology_shown`, the same for both directions). Hiding changes the drawing
   only: the device is polled and its hints are listed as before. The device
   the tree starts from cannot be hidden.

11. **Cables are remembered** (0.7.65, `internal/fleet/cables.go`): once a minute
   the map of now is compared with `map_cables`; a row is one run of a cable at
   one speed. A cable is lost when an end does not answer or says its port has
   no link; an end that is not read says nothing. Both ends work and neither
   names the other for 25 minutes: moved, which is told but not drawn. A lost
   cable is not missing when a newer one was in a port of it, or when an admin
   said it was taken away. A stranger still remembered on a port without a link
   is not drawn at all.
12. **The cause of an outage** is the first device on the way from the router on
   that does not answer; those behind it are drawn grey and counted. It is read
   from the tree of the page, so it depends on the chosen main device.
13. **The past is put together by the page** from runs (`public/js/mapstate.js`),
   so the slider asks the server nothing as it moves. What is not kept (how many
   were connected, the load of a processor) is not shown for the past; before
   cables were remembered the lines are drawn as now, and the page says so.

14. **Departments** (0.7.66, `internal/netmap/group.go`): the rules are pure and
   ordered — the thing by hand, the port by hand, the comment of the port, the
   names, the switch — and are applied when read, so nothing is stored but what
   people said. A comment and a name that disagree are shown, not decided.
   Everyone sees the numbers; whose computer it is stays with operators and up.
15. **The plan** is one picture a view, in the database, so that the nightly
   copy holds it. The page makes it smaller before it is sent; the server takes
   a PNG or a JPEG by its own bytes only (no SVG: it may hold a script), at most
   6 MB. Places on it are a set of their own (`dir=plan`), in units of a plan
   1200 wide whatever the picture, so a better picture of the same floor keeps
   them. The policy of the page allows no blob: pictures, hence a data: URL.

16. **By hand** (0.7.69, `internal/fleet/maphand.go`): a line between two devices of
   Mayak and a name on the map. Seen wins over drawn: a drawn line is refused
   where a cable is seen and steps aside once one is. It is told apart by its
   colour, its dashes and a pencil; it is not remembered as a cable, but shows
   whether its ends and named ports work. A neighbour that is not in Mayak gets
   no name: more than one site may see it, and one name would be everyone's.

17. **One meaning a colour** (0.7.90, queue 204): the colour of a line tells its
   state or load and nothing else; the speed is its width and its label, radio
   and drawn by hand are dashes (this replaces the pink of 16). Seen from afar a
   box keeps its name and state only, drawn at 11.5 px of the screen whatever the
   zoom: a map that has to be zoomed to be read does not tell what is down.
18. **The slower end** is the speed of a cable; the other one is told beside it.
19. **Layers** (0.7.90, `public/js/maplayers.js`, pure): a VLAN is "cut" on a
   cable only when the tables of both ends are known: a port in an aggregation
   is not in the table and would raise a false alarm. The limits (60 and 75 °C,
   −70 dBm) are those of the pages that show the same numbers.
20. **A file of the map** is made by the browser from what is drawn, without IP
   and MAC addresses unless asked for: the whole texts are cleaned before they
   are cut to fit a box. The server makes no picture.
21. **Captions and frames** (`map_notes`, migration 0102) belong to a view and a
   direction, like the places of the boxes; kept as text, never as markup.
   Saved with the places of all boxes, and with the list the edit began from:
   another list by now is a 409, and the page puts both edits together. Those of
   the map of all sites go only to who sees all sites.
22. **Tunnels are remembered** as changes (`tunnel_events`, migration 0103), 30
   days, from the same answers as before. Both ends see the same tunnel: the one
   that saw more changes is shown, they are never added up. What runs without a
   state of its own (GRE) has no history, and the page says so. A tunnel that
   was gone from the router and is there again is noted as back.
23. **Nothing is told to be well that was not looked at**: "not lost" always says
   since when, a line Mayak does not remember says so, and the health layer is
   green only where the ports were read and the user may see them.
24. **From near to far a box loses its lines one by one**, not all at once (0.7.91,
   `midText`): the letters keep their size on the screen and as many lines are
   written as fit. With two states only, a laptop showed the whole map as names.

## Not decided here

No map of the world and no layer of PoE (the owner's choice, 2026-12-27).

No vendor names by MAC (it needs the IEEE table). SNMP-only devices give no tables.
