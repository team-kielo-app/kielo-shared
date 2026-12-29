package db

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Reader hands out the pool for reads that never follow their own write: admin
// screens, reports, background scans. On PlanetScale those can run on a
// replica, which the primary's pooler cannot route to: a replica is reached on
// the direct port with "|replica" appended to the username.
//
// The primary is the system's first ceiling (prod 2026-11-12: 70% CPU on
// average and 100% at p95 on 1/16 vCPU, 68% of its query time SELECTs, two
// replicas with no client). A read that can wait a few seconds for a write to
// arrive belongs on a replica; a read inside a learner's own write path does
// not.
//
// Off unless DB_REPLICA_READS is on. Without a replica, and whenever the
// replica is unreachable or further behind than the lag limit, Pool returns
// the primary, so a caller never has to care which one it got.
type Reader struct {
	primary *pgxpool.Pool
	replica *pgxpool.Pool
	maxLag  time.Duration

	now        func() time.Time
	probe      func(ctx context.Context) (time.Duration, error)
	queryFn    func(ctx context.Context, pool *pgxpool.Pool, sql string, args ...any) (pgx.Rows, error)
	queryRowFn func(ctx context.Context, pool *pgxpool.Pool, sql string, args ...any) pgx.Row

	mu        sync.Mutex
	checkedAt time.Time
	healthy   bool
	probing   bool
}

const (
	defaultReplicaMaxConns int32 = 2
	defaultReplicaMaxLag         = 30 * time.Second
	replicaRecheckEvery          = 15 * time.Second
	replicaProbeTimeout          = 2 * time.Second
	replicaIdleTime              = 2 * time.Minute
	replicaUserSuffix            = "|replica"
	replicaPort                  = "5432"
	planetScaleHostSuffix        = ".psdb.cloud"
)

// replicaLagSQL is zero when everything received has been replayed, so an idle
// primary does not read as a lagging replica.
const replicaLagSQL = `SELECT CASE
  WHEN NOT pg_is_in_recovery() THEN 0
  WHEN pg_last_wal_receive_lsn() = pg_last_wal_replay_lsn() THEN 0
  ELSE COALESCE(EXTRACT(EPOCH FROM now() - pg_last_xact_replay_timestamp()), 0)
END::float8`

var errNoReplicaRoute = errors.New("no replica route for this database host")

// ReplicaDSN derives the replica connection string from the primary's: the
// direct port and the "|replica" username. DATABASE_REPLICA_URL wins when set.
// Only PlanetScale hosts have this route; anything else is an error and the
// caller stays on the primary.
func ReplicaDSN(primaryDSN string) (string, error) {
	if explicit := EnvString("DATABASE_REPLICA_URL", ""); explicit != "" {
		return explicit, nil
	}
	u, err := url.Parse(strings.TrimSpace(primaryDSN))
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") || u.User == nil {
		return "", fmt.Errorf("replica dsn: the primary is not a postgres URL")
	}
	if !strings.HasSuffix(strings.ToLower(u.Hostname()), planetScaleHostSuffix) {
		return "", errNoReplicaRoute
	}
	name := u.User.Username()
	if !strings.HasSuffix(name, replicaUserSuffix) {
		name += replicaUserSuffix
	}
	if password, ok := u.User.Password(); ok {
		u.User = url.UserPassword(name, password)
	} else {
		u.User = url.User(name)
	}
	u.Host = u.Hostname() + ":" + replicaPort
	return u.String(), nil
}

func replicaReadsOn() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("DB_REPLICA_READS"))) {
	case "1", "true", "on", "yes":
		return true
	}
	return false
}

// NewReader returns the reader for a service's primary pool. It never fails
// and never connects at start: with the switch off, a host that has no
// replicas or a replica that is down, reads go to the primary.
func NewReader(primary *pgxpool.Pool, primaryDSN string) *Reader {
	r := &Reader{primary: primary, maxLag: replicaMaxLag(), now: time.Now}
	if !replicaReadsOn() {
		return r
	}
	dsn, err := ReplicaDSN(primaryDSN)
	if err != nil {
		log.Printf("INFO: DB_REPLICA_READS is on but reads stay on the primary: %v", err)
		return r
	}
	cfg, err := PoolConfig(dsn, PoolOptions{QueryRole: "replica"})
	if err != nil {
		log.Printf("WARN: replica pool config failed, reads stay on the primary: %v", err)
		return r
	}
	// A replica connection is a backend of its own on a small machine, and
	// there is no pooler in front of it: a few per instance, none held idle.
	cfg.MaxConns = EnvInt32("PGX_REPLICA_MAX_CONNS", defaultReplicaMaxConns)
	cfg.MinConns = 0
	if cfg.ConnConfig.RuntimeParams["application_name"] == "" {
		cfg.ConnConfig.RuntimeParams["application_name"] = resolveQueryApp("")
	}
	cfg.MaxConnIdleTime = replicaIdleTime
	pool, err := pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		log.Printf("WARN: replica pool failed, reads stay on the primary: %v", err)
		return r
	}
	r.replica = pool
	r.probe = func(ctx context.Context) (time.Duration, error) {
		var seconds float64
		if err := pool.QueryRow(ctx, replicaLagSQL).Scan(&seconds); err != nil {
			return 0, err
		}
		return time.Duration(seconds * float64(time.Second)), nil
	}
	return r
}

func replicaMaxLag() time.Duration {
	seconds := EnvInt32("DB_REPLICA_MAX_LAG_S", int32(defaultReplicaMaxLag/time.Second))
	return time.Duration(seconds) * time.Second
}

// Pool is the pool to read from now: the replica while it answers and is
// within the lag limit, the primary otherwise. The replica is asked at most
// once per recheck interval, inside the call that finds the answer stale.
func (r *Reader) Pool(ctx context.Context) *pgxpool.Pool {
	if r == nil {
		return nil
	}
	if r.replica == nil || r.probe == nil {
		return r.primary
	}
	if r.replicaUsable(ctx) {
		return r.replica
	}
	return r.primary
}

// OnReplica reports whether Pool would hand out the replica right now, for
// logs and health pages.
func (r *Reader) OnReplica(ctx context.Context) bool {
	return r != nil && r.replica != nil && r.probe != nil && r.replicaUsable(ctx)
}

func (r *Reader) replicaUsable(ctx context.Context) bool {
	r.mu.Lock()
	if !r.checkedAt.IsZero() && r.now().Sub(r.checkedAt) < replicaRecheckEvery {
		healthy := r.healthy
		r.mu.Unlock()
		return healthy
	}
	if r.probing {
		// Another goroutine is actively probing the replica; return last known
		// state immediately instead of blocking concurrent readers up to 2s.
		healthy := r.healthy
		r.mu.Unlock()
		return healthy
	}
	r.probing = true
	prevHealthy := r.healthy
	firstCheck := r.checkedAt.IsZero()
	r.mu.Unlock()

	var usable bool
	completed := false
	defer func() {
		r.mu.Lock()
		if completed {
			r.healthy = usable
			r.checkedAt = r.now()
		}
		r.probing = false
		r.mu.Unlock()
	}()

	probeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), replicaProbeTimeout)
	defer cancel()
	lag, err := r.probe(probeCtx)
	usable = err == nil && lag <= r.maxLag
	completed = true
	if usable != prevHealthy || firstCheck {
		switch {
		case err != nil:
			log.Printf("WARN: replica reads off, using the primary: %v", err)
		case !usable:
			log.Printf("WARN: replica reads off, using the primary: replica is %s behind (limit %s)", lag.Round(time.Second), r.maxLag)
		default:
			log.Printf("INFO: replica reads on (replica %s behind)", lag.Round(time.Millisecond))
		}
	}
	return usable
}

func (r *Reader) queryOn(ctx context.Context, pool *pgxpool.Pool, sql string, args ...any) (pgx.Rows, error) {
	if r != nil && r.queryFn != nil {
		return r.queryFn(ctx, pool, sql, args...)
	}
	return pool.Query(ctx, sql, args...)
}

func (r *Reader) queryRowOn(ctx context.Context, pool *pgxpool.Pool, sql string, args ...any) pgx.Row {
	if r != nil && r.queryRowFn != nil {
		return r.queryRowFn(ctx, pool, sql, args...)
	}
	return pool.QueryRow(ctx, sql, args...)
}

func isReplicaFallbackErr(err error) bool {
	return IsTransientLockError(err) || IsSafePreExecRetryErr(err)
}

func (r *Reader) fallbackPool(ctx context.Context, pool *pgxpool.Pool, err error) (*pgxpool.Pool, bool) {
	if r == nil || err == nil || ctx.Err() != nil {
		return nil, false
	}
	if r.replica != nil && pool == r.replica && r.primary != nil && isReplicaFallbackErr(err) {
		log.Printf("WARN: replica read failed (%v), falling back to primary", err)
		return r.primary, true
	}
	if r.primary != nil && pool == r.primary && IsSafePreExecRetryErr(err) {
		return r.primary, true
	}
	return nil, false
}

type fallbackRows struct {
	reader      *Reader
	ctx         context.Context
	pool        *pgxpool.Pool
	sql         string
	args        []any
	rows        pgx.Rows
	rowsRead    int
	retried     bool
	fallbackErr error
}

var _ pgx.Rows = (*fallbackRows)(nil)

func (fr *fallbackRows) Close() {
	if fr.rows != nil {
		fr.rows.Close()
	}
}

func (fr *fallbackRows) Err() error {
	if fr.fallbackErr != nil {
		return fr.fallbackErr
	}
	if fr.rows == nil {
		return nil
	}
	return fr.rows.Err()
}

func (fr *fallbackRows) CommandTag() pgconn.CommandTag {
	if fr.rows == nil {
		return pgconn.CommandTag{}
	}
	return fr.rows.CommandTag()
}

func (fr *fallbackRows) FieldDescriptions() []pgconn.FieldDescription {
	if fr.rows == nil {
		return nil
	}
	return fr.rows.FieldDescriptions()
}

func (fr *fallbackRows) Next() bool {
	if fr.rows == nil {
		return false
	}
	if fr.rows.Next() {
		fr.rowsRead++
		return true
	}
	if fr.rowsRead == 0 && !fr.retried {
		if retryPool, ok := fr.reader.fallbackPool(fr.ctx, fr.pool, fr.rows.Err()); ok {
			fr.retried = true
			fr.rows.Close()
			nextRows, err := fr.reader.queryOn(fr.ctx, retryPool, fr.sql, fr.args...)
			if err != nil {
				fr.rows = nil
				fr.fallbackErr = err
				return false
			}
			fr.pool = retryPool
			fr.rows = nextRows
			if fr.rows == nil {
				return false
			}
			if fr.rows.Next() {
				fr.rowsRead++
				return true
			}
		}
	}
	return false
}

func (fr *fallbackRows) Scan(dest ...any) error {
	if fr.rows == nil {
		if fr.fallbackErr != nil {
			return fr.fallbackErr
		}
		return errors.New("rows closed")
	}
	return fr.rows.Scan(dest...)
}

func (fr *fallbackRows) Values() ([]any, error) {
	if fr.rows == nil {
		if fr.fallbackErr != nil {
			return nil, fr.fallbackErr
		}
		return nil, errors.New("rows closed")
	}
	return fr.rows.Values()
}

func (fr *fallbackRows) RawValues() [][]byte {
	if fr.rows == nil {
		return nil
	}
	return fr.rows.RawValues()
}

func (fr *fallbackRows) Conn() *pgx.Conn {
	if fr.rows == nil {
		return nil
	}
	return fr.rows.Conn()
}

// Query runs a read on the pool Pool hands out, so a read-only repository can
// hold a Reader where it held a pool.
func (r *Reader) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	pool := r.Pool(ctx)
	rows, err := r.queryOn(ctx, pool, sql, args...)
	if retryPool, ok := r.fallbackPool(ctx, pool, err); ok {
		return r.queryOn(ctx, retryPool, sql, args...)
	}
	if err == nil && rows != nil && r != nil && r.primary != nil {
		return &fallbackRows{
			reader: r,
			ctx:    ctx,
			pool:   pool,
			sql:    sql,
			args:   args,
			rows:   rows,
		}, nil
	}
	return rows, err
}

type fallbackRow struct {
	reader *Reader
	ctx    context.Context
	pool   *pgxpool.Pool
	sql    string
	args   []any
	row    pgx.Row
}

func (fr *fallbackRow) Scan(dest ...any) error {
	err := fr.row.Scan(dest...)
	if retryPool, ok := fr.reader.fallbackPool(fr.ctx, fr.pool, err); ok {
		return fr.reader.queryRowOn(fr.ctx, retryPool, fr.sql, fr.args...).Scan(dest...)
	}
	return err
}

// QueryRow is Query for a single row.
func (r *Reader) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	pool := r.Pool(ctx)
	return &fallbackRow{
		reader: r,
		ctx:    ctx,
		pool:   pool,
		sql:    sql,
		args:   args,
		row:    r.queryRowOn(ctx, pool, sql, args...),
	}
}

// Close closes the replica pool. The primary belongs to its owner.
func (r *Reader) Close() {
	if r != nil && r.replica != nil {
		r.replica.Close()
	}
}
