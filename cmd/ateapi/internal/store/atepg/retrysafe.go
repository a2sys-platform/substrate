package atepg

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"go.ate.dev/substrate/internal/apierror"
)

// retrySafePool is the pool request traffic runs on. It reports a lost
// connection that left the database unchanged as Unavailable, which tells the
// caller that sending the same request again is safe. Without it every lost
// connection reaches the caller as Internal, so a router turns a database
// restart into 500s for actors that are running fine.
//
// The database is unchanged when the request never reached PostgreSQL, when a
// read-only statement lost its connection, or when a statement inside a
// transaction lost its connection before COMMIT was sent: PostgreSQL rolls back
// a transaction whose connection is gone. A lost connection during COMMIT or
// during a write outside a transaction may have committed, so it keeps its
// error and the caller sees Internal, as before.
type retrySafePool struct{ *pgxpool.Pool }

func (p retrySafePool) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	return retrySafeRow{Row: p.Pool.QueryRow(ctx, sql, args...), ctx: ctx, unchanged: readOnly(sql)}
}

func (p retrySafePool) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	rows, err := p.Pool.Query(ctx, sql, args...)
	if err != nil {
		return rows, markRetrySafe(ctx, err, readOnly(sql))
	}
	return retrySafeRows{Rows: rows, ctx: ctx, unchanged: readOnly(sql)}, nil
}

func (p retrySafePool) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	tag, err := p.Pool.Exec(ctx, sql, args...)
	return tag, markRetrySafe(ctx, err, readOnly(sql))
}

// Begin starts a transaction whose statements report a lost connection as
// Unavailable. BEGIN changes nothing, so a lost connection there is too.
func (p retrySafePool) Begin(ctx context.Context) (pgx.Tx, error) {
	tx, err := p.Pool.Begin(ctx)
	if err != nil {
		return nil, markRetrySafe(ctx, err, true)
	}
	return retrySafeTx{Tx: tx}, nil
}

type retrySafeTx struct{ pgx.Tx }

func (t retrySafeTx) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	return retrySafeRow{Row: t.Tx.QueryRow(ctx, sql, args...), ctx: ctx, unchanged: true}
}

func (t retrySafeTx) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	rows, err := t.Tx.Query(ctx, sql, args...)
	if err != nil {
		return rows, markRetrySafe(ctx, err, true)
	}
	return retrySafeRows{Rows: rows, ctx: ctx, unchanged: true}, nil
}

func (t retrySafeTx) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	tag, err := t.Tx.Exec(ctx, sql, args...)
	return tag, markRetrySafe(ctx, err, true)
}

// Commit keeps a lost connection as it is unless COMMIT was never sent: once
// it was, the transaction may have committed.
func (t retrySafeTx) Commit(ctx context.Context) error {
	return markRetrySafe(ctx, t.Tx.Commit(ctx), false)
}

type retrySafeRow struct {
	pgx.Row
	ctx       context.Context
	unchanged bool
}

func (r retrySafeRow) Scan(dest ...any) error {
	return markRetrySafe(r.ctx, r.Row.Scan(dest...), r.unchanged)
}

type retrySafeRows struct {
	pgx.Rows
	ctx       context.Context
	unchanged bool
}

func (r retrySafeRows) Err() error {
	return markRetrySafe(r.ctx, r.Rows.Err(), r.unchanged)
}

// markRetrySafe returns err as Unavailable when it shows the database was left
// unchanged: the request never reached PostgreSQL, or unchanged is set and the
// connection was lost. Any other error is returned as it is. An error after
// the caller's context ended is left alone, so a deadline stays a deadline.
func markRetrySafe(ctx context.Context, err error, unchanged bool) error {
	if err == nil || ctx.Err() != nil {
		return err
	}
	if notSent(err) || (unchanged && connectionLost(err)) {
		return apierror.Unavailable("database unavailable").WithCause(err)
	}
	return err
}

// notSent reports whether err happened before the request reached PostgreSQL.
func notSent(err error) bool {
	var connectErr *pgconn.ConnectError
	return pgconn.SafeToRetry(err) || errors.As(err, &connectErr)
}

// connectionLost reports whether err is the connection to PostgreSQL failing,
// as opposed to PostgreSQL rejecting the statement.
func connectionLost(err error) bool {
	if notSent(err) {
		return true
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		// Class 08 is connection exception. 57P01 to 57P03 are the server
		// shutting down or restarting, which ends the connection.
		return strings.HasPrefix(pgErr.Code, "08") || pgErr.Code == "57P01" || pgErr.Code == "57P02" || pgErr.Code == "57P03"
	}
	var netErr net.Error
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) || errors.As(err, &netErr)
}

// readOnly reports whether sql only reads. Only SELECT counts: the store's
// SELECT statements call no function that writes, and anything else may write.
func readOnly(sql string) bool {
	head := strings.TrimSpace(sql)
	return len(head) >= 6 && strings.EqualFold(head[:6], "SELECT")
}
