# ADR-0003 Metrics and log storage at "no limit" scale

- Status: **Accepted for metrics** (2026-09-26, owner: "do all" on the
  Phase 0 plan; implemented in v0.5.0). The syslog part stays **Proposed**
  until syslog lands (Phase 1).

## Context

v0.2.0 writes one row per metric per poll (REVIEW PERF-1): at 1,000 devices
≈ 5.8 M rows/day. Syslog adds bursty writes. SQLite stays the default store
(single file, zero admin), so the schema must be designed for it.

## Decision

- **Live values** (every poll) live in memory and go to the UI over WS; the
  `devices` row keeps only the latest snapshot.
- **History**: one *wide* row per device per 5-minute bucket,
  `metrics_5m(device_id, ts, <metric>_sum, <metric>_n, <metric>_min,
  <metric>_max …)` for cpu, memory, temperature, voltage. Sum and count (not
  an average) keep rollups exact. Per-sensor extras (`sensor_5m`) and traffic
  (`iface_1m`, 7 days) come with the features that need them.
- **Rollups**: 5 min → 1 h → 1 day, same columns; retention per tier:
  5 min `METRICS_RETENTION_DAYS` (default 90), 1 h 1 year, 1 day 5 years;
  pruned in batches of 5,000 rows.
- **Writes**: each poll upserts its device's current 5-minute row inside the
  poll's own transaction (measured ≈ 1 ms per poll with 10 interfaces, see
  below — no cross-device batching needed).
- **Rollup job**: every 5 minutes, off the poller's scheduling loop, one
  statement per hour/day bucket, position saved in `settings` after each, so a
  backlog (first start on a migrated database) never holds the write lock for
  long and resumes after a restart.
- **No index on `ts`**: the tiers are `WITHOUT ROWID` tables keyed by
  `(device_id, ts)`; rollups and pruning walk that key device by device
  (`device_id IN (SELECT id FROM devices)`), guarded by a query-plan test.
  A `ts` index measured 14 B of 87 B per row (16 %).
- **Charts**: 1 h / 6 h / 24 h from the 5-minute tier (≤ 288 points), 7 d /
  30 d from the hour tier (≤ 720 points, REVIEW BUG-16); the API returns the
  point spacing (`stepMs`) so the chart draws longer holes as gaps.
- **Timestamps**: INTEGER epoch milliseconds UTC in the tiers (the API still
  formats them as `YYYY-MM-DD HH:MM:SS` UTC like its other times, BUG-9).
- WAL mode, `synchronous=NORMAL`, `busy_timeout` (already in place).
- **Syslog** (proposed): `logs(id, ts, device_id NULL, src_ip, severity,
  topics, message)` + indexes `(device_id, ts)`, `(ts)`; FTS5 for text search;
  global retention days + per-device row cap enforced by a background job.
- **Optional external TSDB** for very large fleets: `/metrics` for Prometheus /
  VictoriaMetrics scraping; the UI keeps reading its own tiers.

## Budget and measurements

Budget for 1,000 devices at a 60 s interval on 2 vCPU / 1 GB RAM: CPU < 15 %
average, RSS < 300 MB, dashboard API p95 < 200 ms, every device polled within
1.5 intervals, metric history < **2.5 GB per 90 days**.

The storage budget was 1 GB in the first draft of this ADR, an estimate
without measurements. Measured (`go test -tags load -run StorageBudget
./internal/fleet`): a 5-minute row takes 73 B on disk (59 B of data, 11 B of
free space in pages), so 1,000 devices add 20 MB per day to the 5-minute tier
and 1.9 MB to the hour and day tiers — **≈ 2 GB in 90 days** (≈ 2.6 GB at full
retention of all three tiers). 1 GB would need ≤ 41 B per row all included,
i.e. dropping most of min/max/count. Accepted instead: 2 MB per device per
90 days (60 MB for a 30-router fleet); a smaller disk can use
`METRICS_RETENTION_DAYS=45`, which halves the 5-minute tier.

**Sensor tiers** (SPEC M3.5, v0.7.16; `TestSensorStorageBudget`): every
`/system health` sensor with a number and a unit gets narrow rows
`sensor_5m/1h/1d(device_id, sensor, ts, sum, n, min, max)`, same steps and
retention as `metrics_*`, rolled up and pruned with them; states ("ok",
"fail") are not history. The sensor is a number from `sensor_names`: with
the name in every row a 5-minute row took 46 B (7.4 GB in 90 days for 1,000
devices with six sensors each), with the number 29 B — **≈ 4.7 GB**, budget
5 GB. That is the worst case: on the owner's fleet a router has one or two
numeric sensors (a CRS326 one, a CCR2004 five, a cAP none), ≈ 2 MB per
sensor per device per 90 days.

**SFP optics** (SPEC M3.5, v0.7.25): the readings of each SFP module
(rx, tx, temp, volt, bias) are sensors in the same tiers, named
`sfp.<default-name>.<reading>` — the port's default-name, so a renamed port
keeps its history. Read every 5 minutes (one row per bucket), so ≈ 2 MB
per reading per module per 90 days, ≈ 10 MB a module; a 30-router fleet
with two modules a router ≈ 0.6 GB in the worst case, usually far less.
No light (rx-los) is no receive reading: a gap, not a number.

**Wi-Fi clients** (SPEC M4.5): the number of clients of a router with
Wi-Fi is one sensor, `wifi.clients`, read every 5 minutes: ≈ 2 MB a router
per 90 days. The clients themselves are not history: only the last read,
on the device row.

**LTE signal** (SPEC M4.8, v0.7.27): RSRP, RSRQ, SINR and RSSI of each
LTE interface are sensors in the same tiers, named
`lte.<default-name>.<reading>`, read every 5 minutes: ≈ 8 MB an interface
per 90 days. The data moved this month is not stored apart: it is summed
from the traffic tiers (the hour tier up to where it was rolled up, the
minute tier after it).

**Traffic tiers** (SPEC M3.5, v0.7.16; `TestTrafficStorageBudget`): the
bytes of every running interface since the previous poll, in
`traffic_1m/5m/1h/1d(device_id, iface, ts, rx, tx, ms[, rx_peak, tx_peak])`,
the interface a number from `iface_names`. The minute rows are slim (31 B
on disk, no peak: one poll a minute, its rate is the peak); the others keep
the busiest minute. Retention, the owner's choice of 2026-12-16 over the
SPEC's 90 days of 5-minute rows: minutes 7 days, 5 minutes
`TRAFFIC_RETENTION_DAYS` (default 30), hours 1 year, days 5 years —
**≈ 1.3 MB per interface** held (budget 1.5 MB): ≈ 0.4 GB for 25 routers
with 12 running interfaces each, ≈ 25 GB for 1,000 devices with 20. At
SPEC retention it would have been ≈ 1.9 MB.

The key of the sensor and traffic tiers has the sensor or interface
between the device and ts, so their rollups and pruning say
`iface IN (SELECT id FROM iface_names)` (or `sensor_names`): SQLite then
seeks the time range of each interface instead of reading a device's whole
history for every bucket. Without it a day of traffic rollup for 200
devices took 6 minutes, with it 1 min 20 s (≈ 3 s per hour of polling, in
the background); the sensor rollup halved. The plan tests check the seek.

Server under load (`node scripts/load-test.mjs`, simulator, 60 s interval):
see the table in `docs/ROADMAP.md` (Phase 0, item 6); re-run monthly by
`.github/workflows/load.yml`.
