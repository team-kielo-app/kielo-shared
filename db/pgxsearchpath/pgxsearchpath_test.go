package pgxsearchpath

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

	sharedDB "github.com/team-kielo-app/kielo-shared/db"
)

// recordingTx implements pgx.Tx just enough to capture the SET LOCAL
// search_path query without spinning up postgres. Every other method
// panics on purpose — the helper must only call Exec.
type recordingTx struct {
	queries []string
	execErr error
}

func (r *recordingTx) Exec(_ context.Context, sql string, _ ...any) (pgconn.CommandTag, error) {
	r.queries = append(r.queries, sql)
	return pgconn.CommandTag{}, r.execErr
}

func (r *recordingTx) Begin(_ context.Context) (pgx.Tx, error) {
	panic("recordingTx.Begin must not be called")
}
func (r *recordingTx) Commit(_ context.Context) error {
	panic("recordingTx.Commit must not be called")
}
func (r *recordingTx) Rollback(_ context.Context) error {
	panic("recordingTx.Rollback must not be called")
}
func (r *recordingTx) CopyFrom(_ context.Context, _ pgx.Identifier, _ []string, _ pgx.CopyFromSource) (int64, error) {
	panic("recordingTx.CopyFrom must not be called")
}
func (r *recordingTx) SendBatch(_ context.Context, _ *pgx.Batch) pgx.BatchResults {
	panic("recordingTx.SendBatch must not be called")
}
func (r *recordingTx) LargeObjects() pgx.LargeObjects {
	panic("recordingTx.LargeObjects must not be called")
}
func (r *recordingTx) Prepare(_ context.Context, _, _ string) (*pgconn.StatementDescription, error) {
	panic("recordingTx.Prepare must not be called")
}
func (r *recordingTx) Query(_ context.Context, _ string, _ ...any) (pgx.Rows, error) {
	panic("recordingTx.Query must not be called")
}
func (r *recordingTx) QueryRow(_ context.Context, _ string, _ ...any) pgx.Row {
	panic("recordingTx.QueryRow must not be called")
}
func (r *recordingTx) Conn() *pgx.Conn {
	panic("recordingTx.Conn must not be called")
}

func TestApply_IssuesSetLocalWhenLanguageInContext(t *testing.T) {
	tx := &recordingTx{}
	ctx := sharedDB.WithLanguage(context.Background(), "sv")

	err := Apply(ctx, tx)
	require.NoError(t, err)
	require.Len(t, tx.queries, 1)
	assert.Equal(t,
		"SET LOCAL search_path TO klearn_sv,cms_sv,users,localization,communications,convo,media,public",
		tx.queries[0],
	)
}

func TestApply_NoOpWithoutLanguageInContext(t *testing.T) {
	tx := &recordingTx{}
	err := Apply(context.Background(), tx)
	assert.NoError(t, err)
	assert.Empty(t, tx.queries, "no SET LOCAL should be issued without an active language")
}

func TestApplyRequired_ReturnsNoActiveLanguageWithoutLanguageInContext(t *testing.T) {
	tx := &recordingTx{}
	err := ApplyRequired(context.Background(), tx)
	assert.ErrorIs(t, err, sharedDB.ErrNoActiveLanguage)
	assert.Empty(t, tx.queries, "strict helper must not issue SQL without an active language")
}

func TestApplyRequired_IssuesSetLocalWhenLanguageInContext(t *testing.T) {
	tx := &recordingTx{}
	ctx := sharedDB.WithLanguage(context.Background(), "sv")

	err := ApplyRequired(ctx, tx)
	require.NoError(t, err)
	require.Len(t, tx.queries, 1)
	assert.Equal(t,
		"SET LOCAL search_path TO klearn_sv,cms_sv,users,localization,communications,convo,media,public",
		tx.queries[0],
	)
}

func TestApply_PropagatesExecError(t *testing.T) {
	wantErr := errors.New("boom")
	tx := &recordingTx{execErr: wantErr}
	ctx := sharedDB.WithLanguage(context.Background(), "sv")

	err := Apply(ctx, tx)
	assert.Error(t, err)
	assert.ErrorIs(t, err, wantErr)
}

// stubBeginner is the test double for TxBeginner. It returns the
// pre-baked tx and tracks how many times Begin was called.
type stubBeginner struct {
	tx       pgx.Tx
	beginErr error
	calls    int
}

func (s *stubBeginner) Begin(_ context.Context) (pgx.Tx, error) {
	s.calls++
	return s.tx, s.beginErr
}

// trackingTx records lifecycle calls (Commit / Rollback) so tests can
// assert the helper's commit/rollback decisions are correct.
type trackingTx struct {
	recordingTx
	committed    bool
	rolledBack   bool
	commitErr    error
	rollbackCtx  context.Context
	rollbackErr  error
	hasDeadline  bool
}

func (t *trackingTx) Commit(_ context.Context) error {
	t.committed = true
	return t.commitErr
}
func (t *trackingTx) Rollback(ctx context.Context) error {
	t.rolledBack = true
	t.rollbackCtx = ctx
	t.rollbackErr = ctx.Err()
	_, t.hasDeadline = ctx.Deadline()
	return nil
}

func TestWithReadTx_RollsBackEvenOnSuccess(t *testing.T) {
	tx := &trackingTx{}
	beginner := &stubBeginner{tx: tx}
	ctx := sharedDB.WithLanguage(context.Background(), "sv")

	calls := 0
	err := WithReadTx(ctx, beginner, func(_ pgx.Tx) error {
		calls++
		return nil
	})
	require.NoError(t, err)
	assert.Equal(t, 1, calls, "fn should run exactly once")
	assert.True(t, tx.rolledBack, "read tx must always rollback")
	assert.False(t, tx.committed, "read tx must never commit")
	// Apply was issued so search_path is set inside the tx scope.
	require.Len(t, tx.queries, 1)
}

func TestWithReadTx_PropagatesFnError(t *testing.T) {
	tx := &trackingTx{}
	beginner := &stubBeginner{tx: tx}
	ctx := sharedDB.WithLanguage(context.Background(), "fi")
	wantErr := errors.New("query failed")

	err := WithReadTx(ctx, beginner, func(_ pgx.Tx) error {
		return wantErr
	})
	assert.ErrorIs(t, err, wantErr, "fn error should propagate verbatim")
	assert.True(t, tx.rolledBack)
}

func TestWithReadTx_PropagatesBeginError(t *testing.T) {
	wantErr := errors.New("connection lost")
	beginner := &stubBeginner{beginErr: wantErr}

	err := WithReadTx(context.Background(), beginner, func(_ pgx.Tx) error {
		t.Fatalf("fn must not run when begin fails")
		return nil
	})
	assert.ErrorIs(t, err, wantErr)
}

func TestWithTx_CommitsOnSuccess(t *testing.T) {
	tx := &trackingTx{}
	beginner := &stubBeginner{tx: tx}
	ctx := sharedDB.WithLanguage(context.Background(), "sv")

	err := WithTx(ctx, beginner, func(_ pgx.Tx) error {
		return nil
	})
	require.NoError(t, err)
	assert.True(t, tx.committed, "successful fn should commit")
	assert.False(t, tx.rolledBack, "successful commit should not also rollback")
}

func TestWithTx_RollsBackOnFnError(t *testing.T) {
	tx := &trackingTx{}
	beginner := &stubBeginner{tx: tx}
	ctx := sharedDB.WithLanguage(context.Background(), "fi")
	wantErr := errors.New("write conflict")

	err := WithTx(ctx, beginner, func(_ pgx.Tx) error {
		return wantErr
	})
	assert.ErrorIs(t, err, wantErr)
	assert.True(t, tx.rolledBack, "fn error must trigger rollback")
	assert.False(t, tx.committed)
}

func TestWithTx_WrapsCommitError(t *testing.T) {
	commitErr := errors.New("commit failed")
	tx := &trackingTx{commitErr: commitErr}
	beginner := &stubBeginner{tx: tx}
	ctx := sharedDB.WithLanguage(context.Background(), "sv")

	err := WithTx(ctx, beginner, func(_ pgx.Tx) error {
		return nil
	})
	assert.Error(t, err)
	assert.ErrorIs(t, err, commitErr)
	// trackingTx records Commit was attempted; the deferred rollback
	// fires because committed=false at that point.
	assert.True(t, tx.committed)
	assert.True(t, tx.rolledBack)
}

func TestWithTx_AppliesSearchPathBeforeFn(t *testing.T) {
	// Ordering guarantee: Apply must run before fn so all queries
	// inside fn see the per-language search_path. Verified by checking
	// the recorded query order and that fn observes the tx with the
	// SET LOCAL already issued.
	tx := &trackingTx{}
	beginner := &stubBeginner{tx: tx}
	ctx := sharedDB.WithLanguage(context.Background(), "sv")

	var queryCountWhenFnRan int
	err := WithTx(ctx, beginner, func(_ pgx.Tx) error {
		queryCountWhenFnRan = len(tx.queries)
		return nil
	})
	require.NoError(t, err)
	assert.Equal(t, 1, queryCountWhenFnRan, "Apply (SET LOCAL) must precede fn")
}

func TestWithReadTx_NoLanguage_NoApplyIssued(t *testing.T) {
	// Without an active language, Apply is a no-op so no SET LOCAL is
	// issued. fn still runs and the tx still rolls back — useful for
	// background workers that haven't opted into per-language scoping.
	tx := &trackingTx{}
	beginner := &stubBeginner{tx: tx}

	called := false
	err := WithReadTx(context.Background(), beginner, func(_ pgx.Tx) error {
		called = true
		return nil
	})
	require.NoError(t, err)
	assert.True(t, called)
	assert.Empty(t, tx.queries, "no SET LOCAL when ctx has no language")
	assert.True(t, tx.rolledBack)
}

func TestWithRequiredReadTx_NoLanguage_ReturnsErrorBeforeFn(t *testing.T) {
	tx := &trackingTx{}
	beginner := &stubBeginner{tx: tx}

	called := false
	err := WithRequiredReadTx(context.Background(), beginner, func(_ pgx.Tx) error {
		called = true
		return nil
	})
	assert.ErrorIs(t, err, sharedDB.ErrNoActiveLanguage)
	assert.False(t, called)
	assert.Empty(t, tx.queries)
	assert.True(t, tx.rolledBack)
}

func TestWithRequiredTx_NoLanguage_ReturnsErrorBeforeFn(t *testing.T) {
	tx := &trackingTx{}
	beginner := &stubBeginner{tx: tx}

	called := false
	err := WithRequiredTx(context.Background(), beginner, func(_ pgx.Tx) error {
		called = true
		return nil
	})
	assert.ErrorIs(t, err, sharedDB.ErrNoActiveLanguage)
	assert.False(t, called)
	assert.False(t, tx.committed)
	assert.True(t, tx.rolledBack)
}

func TestWithRequiredReadTx_HappyPath_RunsFnAndRollsBack(t *testing.T) {
	// Strict variant with a language present must behave identically
	// to the lenient WithReadTx — Apply, run fn, rollback.
	tx := &trackingTx{}
	beginner := &stubBeginner{tx: tx}
	ctx := sharedDB.WithLanguage(context.Background(), "sv")

	calls := 0
	err := WithRequiredReadTx(ctx, beginner, func(_ pgx.Tx) error {
		calls++
		return nil
	})
	require.NoError(t, err)
	assert.Equal(t, 1, calls)
	require.Len(t, tx.queries, 1, "Apply should issue exactly one SET LOCAL")
	assert.True(t, tx.rolledBack)
	assert.False(t, tx.committed)
}

func TestWithRequiredTx_HappyPath_RunsFnAndCommits(t *testing.T) {
	// Strict variant with a language present must commit on fn success.
	tx := &trackingTx{}
	beginner := &stubBeginner{tx: tx}
	ctx := sharedDB.WithLanguage(context.Background(), "sv")

	err := WithRequiredTx(ctx, beginner, func(_ pgx.Tx) error {
		return nil
	})
	require.NoError(t, err)
	require.Len(t, tx.queries, 1, "Apply should issue exactly one SET LOCAL")
	assert.True(t, tx.committed)
	assert.False(t, tx.rolledBack)
}

func TestWithRequiredTx_FnError_RollsBack(t *testing.T) {
	// fn errors after Apply succeeded must roll back, not commit.
	tx := &trackingTx{}
	beginner := &stubBeginner{tx: tx}
	ctx := sharedDB.WithLanguage(context.Background(), "fi")
	wantErr := errors.New("write conflict")

	err := WithRequiredTx(ctx, beginner, func(_ pgx.Tx) error {
		return wantErr
	})
	assert.ErrorIs(t, err, wantErr)
	assert.False(t, tx.committed)
	assert.True(t, tx.rolledBack)
}

// optionsStubBeginner also takes TxOptions, as pgxpool.Pool and *pgx.Conn do.
type optionsStubBeginner struct {
	stubBeginner
	opts []pgx.TxOptions
}

func (s *optionsStubBeginner) BeginTx(_ context.Context, opts pgx.TxOptions) (pgx.Tx, error) {
	s.calls++
	s.opts = append(s.opts, opts)
	return s.tx, s.beginErr
}

func TestWithTx_SendsBeginAndSetLocalInOneMessage(t *testing.T) {
	tx := &trackingTx{}
	beginner := &optionsStubBeginner{stubBeginner: stubBeginner{tx: tx}}
	ctx := sharedDB.WithLanguage(context.Background(), "sv")

	require.NoError(t, WithTx(ctx, beginner, func(_ pgx.Tx) error { return nil }))

	require.Len(t, beginner.opts, 1)
	assert.Regexp(t, `^BEGIN; SET LOCAL search_path TO klearn_sv,cms_sv,`, beginner.opts[0].BeginQuery)
	assert.Empty(t, tx.queries, "no separate SET LOCAL round trip")
	assert.True(t, tx.committed)
}

func TestWithReadTx_NoLanguageBeginsPlainlyThroughOptions(t *testing.T) {
	tx := &trackingTx{}
	beginner := &optionsStubBeginner{stubBeginner: stubBeginner{tx: tx}}

	require.NoError(t, WithReadTx(context.Background(), beginner, func(_ pgx.Tx) error { return nil }))

	require.Len(t, beginner.opts, 1)
	assert.Empty(t, beginner.opts[0].BeginQuery)
	assert.True(t, tx.rolledBack)
}

func TestWithRequiredTx_NoLanguageFailsBeforeBeginningThroughOptions(t *testing.T) {
	beginner := &optionsStubBeginner{stubBeginner: stubBeginner{tx: &trackingTx{}}}

	err := WithRequiredTx(context.Background(), beginner, func(_ pgx.Tx) error { return nil })

	assert.ErrorIs(t, err, sharedDB.ErrNoActiveLanguage)
	assert.Equal(t, 0, beginner.calls)
}

type sequenceBeginner struct {
	tx    pgx.Tx
	errs  []error
	calls int
}

func (s *sequenceBeginner) Begin(_ context.Context) (pgx.Tx, error) {
	idx := s.calls
	s.calls++
	if idx < len(s.errs) && s.errs[idx] != nil {
		return nil, s.errs[idx]
	}
	return s.tx, nil
}

type sequenceOptionsBeginner struct {
	sequenceBeginner
	opts []pgx.TxOptions
}

func (s *sequenceOptionsBeginner) BeginTx(_ context.Context, opts pgx.TxOptions) (pgx.Tx, error) {
	s.opts = append(s.opts, opts)
	return s.Begin(context.Background())
}

func TestBegin_RetriesOnceOnPreExecStaleConnectionErrors(t *testing.T) {
	cases := []struct {
		name string
		err  error
	}{
		{name: "ECONNRESET", err: fmt.Errorf("write failed: %w", syscall.ECONNRESET)},
		{name: "EPIPE", err: fmt.Errorf("write failed: %w", syscall.EPIPE)},
		{name: "EOF", err: fmt.Errorf("read failed: %w", io.EOF)},
		{name: "ErrUnexpectedEOF", err: fmt.Errorf("read failed: %w", io.ErrUnexpectedEOF)},
		{name: "57P01", err: &pgconn.PgError{Code: "57P01", Message: "terminating connection"}},
	}

	for _, tc := range cases {
		t.Run("BeginTx/"+tc.name, func(t *testing.T) {
			tx := &trackingTx{}
			beginner := &sequenceOptionsBeginner{
				sequenceBeginner: sequenceBeginner{tx: tx, errs: []error{tc.err, nil}},
			}
			ctx := sharedDB.WithLanguage(context.Background(), "fi")
			fnCalls := 0
			err := WithTx(ctx, beginner, func(_ pgx.Tx) error {
				fnCalls++
				return nil
			})
			require.NoError(t, err)
			assert.Equal(t, 2, beginner.calls)
			assert.Equal(t, 1, fnCalls)
			assert.True(t, tx.committed)
		})

		t.Run("Begin/"+tc.name, func(t *testing.T) {
			tx := &trackingTx{}
			beginner := &sequenceBeginner{tx: tx, errs: []error{tc.err, nil}}
			ctx := sharedDB.WithLanguage(context.Background(), "fi")
			fnCalls := 0
			err := WithReadTx(ctx, beginner, func(_ pgx.Tx) error {
				fnCalls++
				return nil
			})
			require.NoError(t, err)
			assert.Equal(t, 2, beginner.calls)
			assert.Equal(t, 1, fnCalls)
			assert.True(t, tx.rolledBack)
		})
	}
}

func TestBegin_DoesNotRetryWhenContextCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(sharedDB.WithLanguage(context.Background(), "fi"))
	cancel()

	t.Run("BeginTx", func(t *testing.T) {
		beginner := &sequenceOptionsBeginner{
			sequenceBeginner: sequenceBeginner{tx: &trackingTx{}, errs: []error{syscall.ECONNRESET, nil}},
		}
		err := WithTx(ctx, beginner, func(_ pgx.Tx) error {
			t.Fatalf("fn must not execute")
			return nil
		})
		assert.ErrorIs(t, err, syscall.ECONNRESET)
		assert.Equal(t, 1, beginner.calls)
	})

	t.Run("Begin", func(t *testing.T) {
		beginner := &sequenceBeginner{tx: &trackingTx{}, errs: []error{io.EOF, nil}}
		err := WithReadTx(ctx, beginner, func(_ pgx.Tx) error {
			t.Fatalf("fn must not execute")
			return nil
		})
		assert.ErrorIs(t, err, io.EOF)
		assert.Equal(t, 1, beginner.calls)
	})
}

func TestBegin_DoesNotRetryNonTransientOrExceedSingleRetry(t *testing.T) {
	t.Run("non-transient error", func(t *testing.T) {
		wantErr := &pgconn.PgError{Code: "42P01", Message: "undefined table"}
		beginner := &sequenceOptionsBeginner{
			sequenceBeginner: sequenceBeginner{tx: &trackingTx{}, errs: []error{wantErr, nil}},
		}
		err := WithReadTx(context.Background(), beginner, func(_ pgx.Tx) error { return nil })
		assert.ErrorIs(t, err, wantErr)
		assert.Equal(t, 1, beginner.calls)
	})

	t.Run("second stale failure surfaces error", func(t *testing.T) {
		beginner := &sequenceOptionsBeginner{
			sequenceBeginner: sequenceBeginner{tx: &trackingTx{}, errs: []error{syscall.ECONNRESET, io.EOF}},
		}
		err := WithReadTx(context.Background(), beginner, func(_ pgx.Tx) error { return nil })
		assert.ErrorIs(t, err, io.EOF)
		assert.Equal(t, 2, beginner.calls)
	})
}

func TestRollbackUsesDetachedContextWithDeadlineWhenParentCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(sharedDB.WithLanguage(context.Background(), "fi"))

	t.Run("WithReadTx", func(t *testing.T) {
		tx := &trackingTx{}
		beginner := &stubBeginner{tx: tx}
		err := WithReadTx(ctx, beginner, func(_ pgx.Tx) error {
			cancel()
			return ctx.Err()
		})
		assert.ErrorIs(t, err, context.Canceled)
		assert.True(t, tx.rolledBack)
		assert.NoError(t, tx.rollbackErr, "rollback must receive an active context even after parent cancel")
		assert.True(t, tx.hasDeadline, "rollback context must have a bounded timeout")
	})

	t.Run("WithTx", func(t *testing.T) {
		ctx2, cancel2 := context.WithCancel(sharedDB.WithLanguage(context.Background(), "fi"))
		tx := &trackingTx{}
		beginner := &stubBeginner{tx: tx}
		err := WithTx(ctx2, beginner, func(_ pgx.Tx) error {
			cancel2()
			return ctx2.Err()
		})
		assert.ErrorIs(t, err, context.Canceled)
		assert.True(t, tx.rolledBack)
		assert.NoError(t, tx.rollbackErr)
		assert.True(t, tx.hasDeadline)
	})
}
