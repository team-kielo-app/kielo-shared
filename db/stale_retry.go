package db

import (
	"context"
	"errors"
	"io"
	"strings"
	"syscall"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// RowQuerier is the subset of pgx query-row surface satisfied by *pgxpool.Pool
// and *Reader.
type RowQuerier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// RowsQuerier is the subset of pgx multi-row query surface satisfied by
// *pgxpool.Pool and *Reader.
type RowsQuerier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

// staleRetryMaxAttempts bounds total executions (1 initial + 2 retries) when
// pooled connections fail pre-exec during a PgBouncer / primary recycle.
const staleRetryMaxAttempts = 3

// IsSafePreExecRetryErr reports whether err indicates a pooled connection was
// recycled or terminated by PgBouncer / PlanetScale before executing the
// statement (57P01 admin shutdown, EOF, ECONNRESET, EPIPE, pgconn.SafeToRetry,
// or pgx "conn closed"). Safe to retry for read-only or idempotent SQL when
// ctx has not been canceled.
func IsSafePreExecRetryErr(err error) bool {
	if err == nil {
		return false
	}
	if pgconn.SafeToRetry(err) ||
		errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.EPIPE) {
		return true
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "57P01" {
		return true
	}
	return strings.Contains(strings.ToLower(err.Error()), "conn closed")
}

// QueryWithStaleRetry executes a read query and retries up to two times (three
// total attempts) on pre-exec stale pooled connection errors when ctx is still
// active.
func QueryWithStaleRetry(ctx context.Context, q RowsQuerier, sql string, args ...any) (pgx.Rows, error) {
	var (
		rows pgx.Rows
		err  error
	)
	for attempt := 0; attempt < staleRetryMaxAttempts; attempt++ {
		rows, err = q.Query(ctx, sql, args...)
		if err == nil || ctx.Err() != nil || !IsSafePreExecRetryErr(err) {
			return rows, err
		}
	}
	return rows, err
}

type staleRetryRow struct {
	ctx  context.Context
	q    RowQuerier
	sql  string
	args []any
	row  pgx.Row
}

func (r *staleRetryRow) Scan(dest ...any) error {
	err := r.row.Scan(dest...)
	for attempt := 1; attempt < staleRetryMaxAttempts && err != nil && r.ctx.Err() == nil && IsSafePreExecRetryErr(err); attempt++ {
		err = r.q.QueryRow(r.ctx, r.sql, r.args...).Scan(dest...)
	}
	return err
}

// QueryRowWithStaleRetry executes a single-row read query and retries Scan up
// to two times (three total attempts) on pre-exec stale pooled connection
// errors when ctx is still active.
func QueryRowWithStaleRetry(ctx context.Context, q RowQuerier, sql string, args ...any) pgx.Row {
	return &staleRetryRow{
		ctx:  ctx,
		q:    q,
		sql:  sql,
		args: args,
		row:  q.QueryRow(ctx, sql, args...),
	}
}

// ExecIdempotentWithStaleRetry executes a single idempotent statement and
// retries up to two times (three total attempts) on pre-exec stale pooled
// connection errors when ctx is active.
func ExecIdempotentWithStaleRetry(ctx context.Context, q Execer, sql string, args ...any) (pgconn.CommandTag, error) {
	var (
		tag pgconn.CommandTag
		err error
	)
	for attempt := 0; attempt < staleRetryMaxAttempts; attempt++ {
		tag, err = q.Exec(ctx, sql, args...)
		if err == nil || ctx.Err() != nil || !IsSafePreExecRetryErr(err) {
			return tag, err
		}
	}
	return tag, err
}
