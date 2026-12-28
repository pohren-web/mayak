package store

// MAYAK_DB_TRACE=<ms> (off by default; ADR-0010): the connections are opened
// through a thin wrapper of the modernc driver that logs every write
// transaction that waited for, or held, the write lock longer than <ms>, and
// every statement outside a transaction that ran longer, with the code that
// started it, plus a summary every 10 s (transactions, time held, longest
// wait, SQLITE_BUSY count, connections opened). A transaction here is always
// BEGIN IMMEDIATE (see Open), so its wait is the wait for the lock. "Held"
// includes the passive checkpoint SQLite runs inside COMMIT after it has
// released the lock (two fsyncs), so it can be longer than the lock was held.
// Without the variable the driver is used as is.

import (
	"context"
	"database/sql/driver"
	"fmt"
	"log/slog"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"modernc.org/sqlite"
)

type connector struct {
	dsn   string
	drv   *sqlite.Driver
	trace *tracer
}

func (c *connector) Connect(ctx context.Context) (driver.Conn, error) {
	start := time.Now()
	inner, err := c.drv.Open(c.dsn)
	c.trace.opened(time.Since(start), err)
	if err != nil {
		return nil, err
	}
	full, ok := inner.(fullConn)
	if !ok {
		inner.Close()
		return nil, fmt.Errorf("sqlite driver connection lacks a required interface")
	}
	return &conn{inner: full, c: c}, nil
}

func (c *connector) Driver() driver.Driver { return c.drv }

// the interfaces database/sql uses on modernc's connection
type fullConn interface {
	driver.Conn
	driver.ConnBeginTx
	driver.ConnPrepareContext
	driver.ExecerContext
	driver.QueryerContext
	driver.Pinger
	driver.SessionResetter
	driver.Validator
}

type conn struct {
	inner fullConn
	c     *connector
	inTx  bool
}

func (cn *conn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	start := time.Now()
	tx, err := cn.inner.BeginTx(ctx, opts)
	cn.c.trace.began(time.Since(start), err)
	if err != nil {
		return nil, err
	}
	cn.inTx = true
	return &txn{inner: tx, cn: cn, start: time.Now()}, nil
}

func (cn *conn) Begin() (driver.Tx, error) {
	return cn.BeginTx(context.Background(), driver.TxOptions{})
}

func (cn *conn) ExecContext(ctx context.Context, q string, a []driver.NamedValue) (driver.Result, error) {
	start := time.Now()
	r, err := cn.inner.ExecContext(ctx, q, a)
	if !cn.inTx {
		cn.c.trace.statement(time.Since(start), q, err)
	}
	return r, err
}

func (cn *conn) Close() error { return cn.inner.Close() }

func (cn *conn) Prepare(q string) (driver.Stmt, error) { return cn.inner.Prepare(q) }
func (cn *conn) PrepareContext(ctx context.Context, q string) (driver.Stmt, error) {
	return cn.inner.PrepareContext(ctx, q)
}
func (cn *conn) QueryContext(ctx context.Context, q string, a []driver.NamedValue) (driver.Rows, error) {
	return cn.inner.QueryContext(ctx, q, a)
}
func (cn *conn) Ping(ctx context.Context) error         { return cn.inner.Ping(ctx) }
func (cn *conn) ResetSession(ctx context.Context) error { return cn.inner.ResetSession(ctx) }
func (cn *conn) IsValid() bool                          { return cn.inner.IsValid() }

type txn struct {
	inner driver.Tx
	cn    *conn
	start time.Time
}

func (t *txn) end(err error) error {
	t.cn.inTx = false
	t.cn.c.trace.ended(time.Since(t.start), err)
	return err
}

func (t *txn) Commit() error   { return t.end(t.inner.Commit()) }
func (t *txn) Rollback() error { return t.end(t.inner.Rollback()) }

type tracer struct {
	threshold time.Duration
	conns     atomic.Int64
	// totals since the last summary line
	txs, heldNs, maxHeldNs, waitNs, maxWaitNs, busy atomic.Int64
}

// newTracer: nil unless MAYAK_DB_TRACE is a positive number of milliseconds.
func newTracer() *tracer {
	ms, err := strconv.Atoi(strings.TrimSpace(os.Getenv("MAYAK_DB_TRACE")))
	if err != nil || ms <= 0 {
		return nil
	}
	t := &tracer{threshold: time.Duration(ms) * time.Millisecond}
	slog.Warn("db trace on", "threshold_ms", ms)
	go t.loop() // unguarded: a debugging aid, off unless asked for
	return t
}

func (t *tracer) loop() {
	for range time.Tick(10 * time.Second) {
		held := t.heldNs.Swap(0)
		slog.Warn("db trace: summary (10 s)", "txs", t.txs.Swap(0), "held_ms", held/1e6, "duty_pct", held/1e6/100,
			"max_held_ms", t.maxHeldNs.Swap(0)/1e6, "wait_ms", t.waitNs.Swap(0)/1e6, "max_wait_ms", t.maxWaitNs.Swap(0)/1e6,
			"busy_errors", t.busy.Swap(0), "conns_opened_total", t.conns.Load())
	}
}

func maxInto(a *atomic.Int64, v int64) {
	for {
		old := a.Load()
		if v <= old || a.CompareAndSwap(old, v) {
			return
		}
	}
}

func isBusy(err error) bool { return err != nil && strings.Contains(err.Error(), "SQLITE_BUSY") }

func (t *tracer) opened(d time.Duration, err error) {
	n := t.conns.Add(1)
	if err != nil || d > t.threshold {
		slog.Warn("db trace: connection opened", "n", n, "ms", d.Milliseconds(), "err", err)
	}
}

func (t *tracer) began(wait time.Duration, err error) {
	t.waitNs.Add(int64(wait))
	maxInto(&t.maxWaitNs, int64(wait))
	if isBusy(err) {
		t.busy.Add(1)
	}
	if wait > t.threshold || err != nil {
		slog.Warn("db trace: waited for the write lock", "ms", wait.Milliseconds(), "caller", caller(), "err", err)
	}
}

func (t *tracer) ended(held time.Duration, err error) {
	t.txs.Add(1)
	t.heldNs.Add(int64(held))
	maxInto(&t.maxHeldNs, int64(held))
	if held > t.threshold || err != nil {
		slog.Warn("db trace: write lock held", "ms", held.Milliseconds(), "caller", caller(), "err", err)
	}
}

func (t *tracer) statement(d time.Duration, q string, err error) {
	if isBusy(err) {
		t.busy.Add(1)
	}
	if d > t.threshold || isBusy(err) {
		q = strings.Join(strings.Fields(q), " ")
		if len(q) > 80 {
			q = q[:80] + "…"
		}
		slog.Warn("db trace: statement outside a transaction", "ms", d.Milliseconds(), "sql", q, "caller", caller(), "err", err)
	}
}

// caller: the first frames outside database/sql, this package and the runtime.
func caller() string {
	pc := make([]uintptr, 40)
	n := runtime.Callers(3, pc)
	frames := runtime.CallersFrames(pc[:n])
	var out []string
	for {
		f, more := frames.Next()
		if !strings.HasPrefix(f.Function, "database/sql") && !strings.Contains(f.Function, "mayak/internal/store.") && !strings.HasPrefix(f.Function, "runtime.") {
			out = append(out, fmt.Sprintf("%s:%d", strings.TrimPrefix(f.Function, "mayak/internal/"), f.Line))
			if len(out) == 3 {
				break
			}
		}
		if !more {
			break
		}
	}
	return strings.Join(out, " < ")
}
