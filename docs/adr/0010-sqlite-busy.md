# ADR-0010 SQLITE_BUSY: a longer busy timeout, kept connections, a lock trace

- Status: **Proposed** (implemented 2026-11-02; found on the Windows CI
  runner, the mechanism reproduced on Linux with slowed writes; a failing
  Windows run with the trace on has not been caught yet).

## Context

SQLite has one write lock per database. A connection that finds it taken
sleeps and tries again (`busy_timeout`): 1, 2, 5, 10 … 100 ms, no queue, no
order; after the timeout it gets `SQLITE_BUSY`. In the server up to ten poll
workers store results at the same tick (one `BEGIN IMMEDIATE` transaction
each), next to the scheduler, HTTP requests (a login writes its session) and
the `mayak` CLI, another process. database/sql kept two idle connections, so
about eight SQLite connections a second were opened and closed again (each
parsing the schema; on Windows three file handles and the lock dance of a
WAL close).

On `windows-latest` (2026-11-02) the API suite failed now and then:
`mayak user add` exited with `database is locked`, logins answered 500, a
scheduled upgrade did not end. Measured with `MAYAK_DB_TRACE` in green runs
of the same suite: the schedules server waited up to 293 ms for the lock on
Windows against 105 ms on Linux, the lock was busy 14 % of the time against
3 %, and 193 connections were opened in 30 s; the first open of a database
once took 1.5 s. The failing run (117) was three to five times slower than
usual in that file. On Linux the same failure appears when every `pwrite`
of the server is delayed by 5–20 ms (strace): the lock is busy over 90 % of
the time and the poller's own transactions fail after waiting 5028 ms.

The passive checkpoint SQLite runs inside a `COMMIT` (two fsyncs) happens
after the lock is released: with every fsync delayed by 1.5 s, other
writers waited at most 81 ms.

## Decision

1. **`busy_timeout` 15 s** instead of 5 s (`store.DefaultBusyTimeout`).
2. **16 idle connections kept**, closed after 5 minutes unused.
3. **`MAYAK_DB_TRACE=<ms>`**, off by default: the connections are opened
   through a thin wrapper that logs every write transaction that waited for,
   or held, the lock longer than that, with its caller, and a summary every
   10 s (transactions, time held, longest wait, `SQLITE_BUSY` count,
   connections opened). Without it the driver is used as is.

## Rejected: a write queue in the process

Every write of the process waited for its turn in a Go channel before it
asked SQLite for the lock, so the server's writers would not poll the lock
against each other. On Linux with slowed writes it removed the server's own
`SQLITE_BUSY` (4 → 0), but:

- the turn ends when `Commit()` returns, and that is after the checkpoint's
  fsyncs: every writer of the process waited for every checkpoint. With
  each fsync delayed by 1.5 s the longest wait went from 81 ms to 7.3 s;
- the CLI waited longer behind the queued writes (average 1.4 s → 4.9 s
  when the lock was busy 98 % of the time);
- the Windows run with the queue (126) failed `heartbeat.test.js` with 16 s
  between two beats — most likely that wait: a webhook delivery holds its
  slot until it has written its result.

A queue would need the checkpoints moved out of the commits (automatic
checkpoints off, a checkpointer of its own); not worth it while the waits
measured on Windows stay well under a second.

## Consequences

- A write fails only after 15 s of waiting; a request may wait that long in
  a stall where it failed after 5 s.
- Fewer file opens and schema parses (Windows run 125: 6–10 connections
  per test server instead of 34–230).
- Not fixed: a stalled disk. If the lock is held longer than 15 s, writes
  still fail with `SQLITE_BUSY`.
- The next failure can be read: `MAYAK_DB_TRACE: '1000'` in the CI test
  step puts the long waits, their callers and the 10 s summaries in the
  server logs (`server-logs-<os>`).
