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

// IsSafePreExecRetryErr reports whether err indicates a pooled connection was
// recycled or terminated by PgBouncer / PlanetScale before executing the
// statement (57P01 admin shutdown, EOF, ECONNRESET, EPIPE, pgconn.SafeToRetry,
// or pgx "conn closed"). Safe to retry once for read-only or idempotent SQL
// when ctx has not been canceled.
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

// QueryWithStaleRetry executes a read query and retries once on a pre-exec
// stale pooled connection error when ctx is still active.
func QueryWithStaleRetry(ctx context.Context, q RowsQuerier, sql string, args ...any) (pgx.Rows, error) {
	rows, err := q.Query(ctx, sql, args...)
	if err != nil && ctx.Err() == nil && IsSafePreExecRetryErr(err) {
		rows, err = q.Query(ctx, sql, args...)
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
	if err != nil && r.ctx.Err() == nil && IsSafePreExecRetryErr(err) {
		err = r.q.QueryRow(r.ctx, r.sql, r.args...).Scan(dest...)
	}
	return err
}

// QueryRowWithStaleRetry executes a single-row read query and retries Scan
// once on a pre-exec stale pooled connection error when ctx is still active.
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
// retries once on a pre-exec stale pooled connection error when ctx is active.
func ExecIdempotentWithStaleRetry(ctx context.Context, q Execer, sql string, args ...any) (pgconn.CommandTag, error) {
	tag, err := q.Exec(ctx, sql, args...)
	if err != nil && ctx.Err() == nil && IsSafePreExecRetryErr(err) {
		tag, err = q.Exec(ctx, sql, args...)
	}
	return tag, err
}
