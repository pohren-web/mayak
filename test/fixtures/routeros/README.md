# RouterOS output fixtures

Raw command output recorded from real RouterOS devices by the lab-router
integration test (`internal/routeros/lab_router_test.go`, `MAYAK_LAB_RECORD=1`)
and masked with `scripts/mask-routeros-fixture.mjs` (MACs, serial numbers,
public IPv4 addresses and IP-Cloud names replaced; same length, so table
columns stay aligned). Files are byte-exact — CRLF line endings included — and
`.gitattributes` keeps git from converting them. They are the input of the
parser golden tests (REVIEW BUG-6 / BUG-12, ADR-0002).

Layout: `<RouterOS version>/<device>/<command>.txt|json`.

| Folder | Device | Recorded |
|---|---|---|
| `7.24.4/chateau-lte6-ax` | Chateau LTE6 ax (`S53UG+5HaxD2HaxD&FG621-EA`), arm64 | 2026-09-26, read-only account |
| `7.24.4/chr-syslog-line-breaks` | CHR in QEMU (throw-away, nothing to mask) | 2026-11-13, the remote-log probe |

Files per device: `resource.txt`, `routerboard.txt`, `health.txt`,
`interface-detail.txt`, `ip-address-detail.txt` (`print`/`print detail`
text), `resource-as-value.txt`, `interface-as-value.txt` (`:put [... print
as-value]`), `resource.json` (`:serialize to=json`).

## `chr-syslog-line-breaks`: what a remote log sends for forged user names

Recorded by `internal/syslog/lab_chr_probe_test.go` (`MAYAK_LAB_RECORD_DIR`)
on a CHR 7.24.4: failed logins over SSH, REST, API, FTP and telnet whose user
name carries a line break, the fields of the CEF format, a backslash, a whole
CEF event; the same text logged by a script of the router; two logins that
succeed (attack review A6, ADR-0011). Read by `TestCHRFixture`
(`internal/syslog/chr_fixture_test.go`) with the receiver's own code.

- `<udp|tcp>-<default|syslog|cef>.reads`, `udp-syslog-plain.reads` (syslog
  without topics) — what each remote action sent. A line for each datagram
  (UDP) or each read of the stream (TCP): the number of the connection, a
  space, the bytes as a Go string (`strconv.QuoteToASCII`; read back with
  `strconv.Unquote`). The cases stand between the script's marks
  `mpb.<service>-<case>.<try>.` and `mpe.…`.
- `router-log.json` — the same logins in the router's own log (REST `/log`,
  topics `critical` and `account`): the records are cut at the line breaks
  there too, and only a real login has `extra-info`.
- `actions.json` — the logging actions as RouterOS shows them, with the
  defaults (`cef-event-delimiter`).

The addresses are the probe's: `198.51.100.7` and `192.0.2.77` are what the
names try to pass off, `10.0.2.2` is where the CHR saw every login from.
