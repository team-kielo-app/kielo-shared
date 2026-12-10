package db

import (
	"context"
	"errors"
	"fmt"
	"io"
	"syscall"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestIsSafePreExecRetryErr(t *testing.T) {
	assert.False(t, IsSafePreExecRetryErr(nil))
	assert.False(t, IsSafePreExecRetryErr(errors.New("unique violation")))
	assert.False(t, IsSafePreExecRetryErr(&pgconn.PgError{Code: "42P01"}))

	for _, err := range []error{
		io.EOF,
		io.ErrUnexpectedEOF,
		fmt.Errorf("write: %w", syscall.ECONNRESET),
		fmt.Errorf("write: %w", syscall.EPIPE),
		&pgconn.PgError{Code: "57P01", Message: "terminating connection"},
		errors.New("conn closed"),
	} {
		assert.True(t, IsSafePreExecRetryErr(err), "expected retryable: %v", err)
	}
}

type fakeRow struct {
	val string
	err error
}

func (r fakeRow) Scan(dest ...any) error {
	if r.err != nil {
		return r.err
	}
	if len(dest) > 0 {
		if p, ok := dest[0].(*string); ok {
			*p = r.val
		}
	}
	return nil
}

type fakeStalePool struct {
	errs  []error
	calls int
}

func (p *fakeStalePool) nextErr() error {
	idx := p.calls
	p.calls++
	if idx < len(p.errs) {
		return p.errs[idx]
	}
	return nil
}

func (p *fakeStalePool) Query(_ context.Context, _ string, _ ...any) (pgx.Rows, error) {
	return nil, p.nextErr()
}

func (p *fakeStalePool) QueryRow(_ context.Context, _ string, _ ...any) pgx.Row {
	return fakeRow{val: "ok", err: p.nextErr()}
}

func (p *fakeStalePool) Exec(_ context.Context, _ string, _ ...any) (pgconn.CommandTag, error) {
	return pgconn.NewCommandTag("INSERT 0 1"), p.nextErr()
}

func TestStaleRetryHelpers_RetryOnceAndHonorContext(t *testing.T) {
	staleErr := &pgconn.PgError{Code: "57P01", Message: "admin shutdown"}

	t.Run("QueryWithStaleRetry", func(t *testing.T) {
		p := &fakeStalePool{errs: []error{staleErr, nil}}
		_, err := QueryWithStaleRetry(context.Background(), p, "SELECT 1")
		require.NoError(t, err)
		assert.Equal(t, 2, p.calls)
	})

	t.Run("QueryRowWithStaleRetry", func(t *testing.T) {
		p := &fakeStalePool{errs: []error{errors.New("conn closed"), nil}}
		var got string
		err := QueryRowWithStaleRetry(context.Background(), p, "SELECT 'ok'").Scan(&got)
		require.NoError(t, err)
		assert.Equal(t, "ok", got)
		assert.Equal(t, 2, p.calls)
	})

	t.Run("ExecIdempotentWithStaleRetry", func(t *testing.T) {
		p := &fakeStalePool{errs: []error{syscall.ECONNRESET, nil}}
		tag, err := ExecIdempotentWithStaleRetry(context.Background(), p, "INSERT ...")
		require.NoError(t, err)
		assert.Equal(t, int64(1), tag.RowsAffected())
		assert.Equal(t, 2, p.calls)
	})

	t.Run("CanceledContextDoesNotRetry", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		p := &fakeStalePool{errs: []error{io.EOF, nil}}
		_, err := ExecIdempotentWithStaleRetry(ctx, p, "INSERT ...")
		assert.ErrorIs(t, err, io.EOF)
		assert.Equal(t, 1, p.calls)
	})
}
