package fleet

import (
	"context"
	"database/sql"
	"sync"
	"sync/atomic"
)

// querier: what the parts of a poll need of a transaction.
type querier interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// maxHot: a query whose text changes with its arguments must not fill the cache.
const maxHot = 200

// hotStatements: the statements every poll and every map round run again.
// SQLite read their text anew each time, which took more of the processor
// than carrying them out (PERF-4); database/sql keeps them per connection.
type hotStatements struct {
	m sync.Map // text -> *sql.Stmt
	n atomic.Int32
}

// hotTx runs what it is given through prepared statements.
type hotTx struct {
	tx *sql.Tx
	s  *Store
}

func (h hotTx) stmt(ctx context.Context, query string) *sql.Stmt {
	v, ok := h.s.hot.m.Load(query)
	if !ok {
		if h.s.hot.n.Load() >= maxHot {
			return nil
		}
		st, err := h.s.DB.PrepareContext(ctx, query)
		if err != nil {
			return nil // run as it is: the error comes from there
		}
		var had bool
		if v, had = h.s.hot.m.LoadOrStore(query, st); had {
			st.Close()
		} else {
			h.s.hot.n.Add(1)
		}
	}
	return h.tx.StmtContext(ctx, v.(*sql.Stmt))
}

func (h hotTx) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	if st := h.stmt(ctx, query); st != nil {
		return st.ExecContext(ctx, args...)
	}
	return h.tx.ExecContext(ctx, query, args...)
}

func (h hotTx) QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	if st := h.stmt(ctx, query); st != nil {
		return st.QueryContext(ctx, args...)
	}
	return h.tx.QueryContext(ctx, query, args...)
}

func (h hotTx) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	if st := h.stmt(ctx, query); st != nil {
		return st.QueryRowContext(ctx, args...)
	}
	return h.tx.QueryRowContext(ctx, query, args...)
}
