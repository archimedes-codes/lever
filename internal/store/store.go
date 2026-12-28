// Package store is lever's persistence seam.
//
// Two implementations satisfy Store: PG, over a pgxpool against PostgreSQL, and
// Disabled, used when LEVER_DATABASE_URL is unset so the server still boots and
// still serves the routes that need no database. That second implementation is
// the point of this package — it is what keeps every later card testable
// without a running Postgres, and what lets a developer run lever with `make
// run` on a machine with no database at all.
//
// Later features add methods here (pairing, settings sync) and implement them
// on PG, WITHOUT adding them to this interface: every method since 0002 lives on
// *PG alone, so Disabled gains no stub and "the server boots with no Postgres"
// holds by construction. Feature packages reach those through a narrow
// capability interface they declare themselves, or through *PG where the seam is
// structural, as the pairing and settings seams are. Feature packages must not
// import this package's pgx types.
package store

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"github.com/archimedes-codes/lever/internal/config"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ErrDisabled means a database operation was attempted while the store was
// disconnected, because LEVER_DATABASE_URL is unset. It is a real answer, not
// a bug: the routes that need a database report 503 with it.
var ErrDisabled = errors.New("store: database is disabled, set LEVER_DATABASE_URL to enable it")

// errNegativeTimeout means a statement timeout was handed to the pool builder as
// a negative duration. It is a PROGRAMMING error, not a state an operator can
// reach: config.Load rejects a negative LEVER_DATABASE_TIMEOUT at startup, so
// the only way to get here is a future caller of openPool that skips it.
//
// It is returned rather than panicked on because AGENTS.md forbids panic outside
// main, and because the alternative is worse than an error: a negative
// statement_timeout is one PostgreSQL rejects per connection, at an
// unpredictable moment, on whatever request happens to open the first pool
// connection.
var errNegativeTimeout = errors.New("store: statement timeout must not be negative")

// Store is the persistence seam the feature packages depend on.
//
// It is intentionally tiny today — connectivity and lifecycle only, and it has
// stayed four methods while every other subject in this package was added.
// Pairing and settings sync each put their methods on *PG ALONE rather than
// here: *PG satisfies auth.PairingStore, internal/web's SessionStore and
// cmd/lever's capability interfaces STRUCTURALLY, so no stub on Disabled is ever
// needed and "the server boots with no Postgres" holds by construction rather
// than by four ErrDisabled returns someone could forget to write. (This
// paragraph used to say settings sync would add methods to THIS interface; it
// predates 0002 and every method since, and the tree is the answer.) Handlers
// must not import pgx: everything they need is a method on this interface or on
// a narrow one they declare, which is what lets the server be constructed
// against Disabled in tests.
type Store interface {
	// Ping reports whether the underlying database is reachable. Disabled
	// returns an error wrapping ErrDisabled rather than pretending.
	Ping(ctx context.Context) error

	// Connected reports whether a database is configured and pooled. It does
	// not perform I/O; use Ping when the answer must be current.
	Connected() bool

	// Driver names the backing implementation for logging and /healthz output.
	Driver() string

	// Close releases resources. It is safe to call more than once.
	Close()
}

// Open returns the Store the rest of the program should use: a connected PG
// pool when cfg.DatabaseURL is set, and Disabled when it is not. A configured
// but unreachable database is an error — that is a misconfiguration worth
// failing loudly on, unlike an absent one.
//
// A nil logger falls back to slog.Default.
//
// The resolved logger is stored on the returned *PG, not kept local: a nil
// argument is turned into slog.Default() ONCE here so every method downstream can
// use p.logger with no nil check of its own. A call-site guard would work equally
// well and would put the same nil question at every future use site instead.
// Signature and behaviour for callers are unchanged.
func Open(ctx context.Context, cfg config.Config, logger *slog.Logger) (Store, error) {
	if !cfg.DatabaseConfigured() {
		if logger != nil {
			logger.Warn("store: LEVER_DATABASE_URL is unset, starting with the database disabled")
		}
		return NewDisabled(), nil
	}

	pool, err := openPool(ctx, cfg.DatabaseURL, cfg.DatabaseTimeout)
	if err != nil {
		return nil, err
	}
	snapshotPool, err := openSnapshotPool(ctx, pool)
	if err != nil {
		pool.Close()
		return nil, err
	}
	if logger != nil {
		logger.Info("store: connected to postgres", "driver", "postgres")
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &PG{pool: pool, snapshotPool: snapshotPool, logger: logger}, nil
}

// poolConfig returns the pool tuning lever uses: how many connections may exist,
// when they are recycled, and how idle ones are checked. It is a TUNING SOURCE,
// not the config handed to pgxpool — openPool copies five fields out of it onto a
// config built by ParseConfig, and that is the only thing it is for. It declares
// no query-execution timeout and must not start to: see the note below.
//
// What each value buys:
//
//   - MaxConns = 10 bounds how much load lever moves onto Postgres. lever is a
//     small control-plane service, so a higher ceiling only relocates an overload
//     from lever's goroutines to the database's.
//   - MinConns = 0 is what lets lever boot with no database: the pool opens
//     empty and connects lazily, so `make run` with LEVER_DATABASE_URL unset still
//     serves /healthz.
//   - MaxConnLifetime / MaxConnIdleTime recycle connections, so a stale
//     server-side session does not live forever behind a load balancer or a
//     connection reset that never reached lever.
//   - HealthCheckPeriod checks *IDLE* connections. It bounds nothing in flight,
//     and it is not a request timeout of any kind.
//
// NONE OF THE FOUR bounds a slow query. A database that accepts connections and
// then stalls hands out a connection from an idle pool and Bind/Execute waits for
// it; MaxConns=10 such queries pin every connection and every later request waits
// on the pool. The bound on that is PostgreSQL's own `statement_timeout`, set per
// session in openPool from LEVER_DATABASE_TIMEOUT (config.DatabaseTimeout) — the
// server enforces it, so it also covers the work a Go context deadline cannot
// reach. pgxpool has no query-execution timeout of its own: its only timeout fields
// are PingTimeout (the idle-connection ping at acquire time) and ConnectTimeout
// (on ConnConfig), and lever sets neither — an unset ConnectTimeout is clamped to
// 2 minutes by pgxpool itself.
func poolConfig() *pgxpool.Config {
	return &pgxpool.Config{
		// MaxConns is modest on purpose: lever is a small control-plane service,
		// and a ceiling that is too high just moves an overload onto Postgres.
		MaxConns:          10,
		MinConns:          0,
		MaxConnLifetime:   time.Hour,
		MaxConnIdleTime:   5 * time.Minute,
		HealthCheckPeriod: 1 * time.Minute,
	}
}

// openPool parses the connection string, applies the pool tuning, bounds every
// statement, connects and pings, so a bad URL or an unreachable host fails here
// rather than on the first user request.
//
// statementTimeout is cfg.DatabaseTimeout: zero means "set nothing" and leaves
// PostgreSQL's own unbounded default standing. The connection string is never
// included in an error: it holds a password.
func openPool(ctx context.Context, databaseURL string, statementTimeout time.Duration) (*pgxpool.Pool, error) {
	poolCfg, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		return nil, fmt.Errorf("store: parse database url: %w", redactURLErr(err))
	}

	tuning := poolConfig()
	poolCfg.MaxConns = tuning.MaxConns
	poolCfg.MinConns = tuning.MinConns
	poolCfg.MaxConnLifetime = tuning.MaxConnLifetime
	poolCfg.MaxConnIdleTime = tuning.MaxConnIdleTime
	poolCfg.HealthCheckPeriod = tuning.HealthCheckPeriod

	// The per-session statement bound, set after the tuning and before the pool
	// is built so it is part of the config every connection is created from.
	if err := applyStatementTimeout(poolCfg, statementTimeout); err != nil {
		return nil, fmt.Errorf("store: apply pool tuning: %w", err)
	}

	pool, err := pgxpool.NewWithConfig(ctx, poolCfg)
	if err != nil {
		return nil, fmt.Errorf("store: create database pool: %w", redactURLErr(err))
	}

	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("store: ping database: %w", redactURLErr(err))
	}
	return pool, nil
}

// openSnapshotPool clones the configured pool with one connection. Whole-
// corpus snapshot creation scans and rewrites the owner's corpus in one
// transaction; it must not consume one of the shared pool's ten connections
// while other tenants and the notification queue need capacity.
func openSnapshotPool(ctx context.Context, pool *pgxpool.Pool) (*pgxpool.Pool, error) {
	cfg := pool.Config().Copy()
	cfg.MaxConns = 1
	snapshotPool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("store: create snapshot database pool: %w", redactURLErr(err))
	}
	if err := snapshotPool.Ping(ctx); err != nil {
		snapshotPool.Close()
		return nil, fmt.Errorf("store: ping snapshot database: %w", redactURLErr(err))
	}
	return snapshotPool, nil
}

// applyStatementTimeout sets statement_timeout on a parsed pool config. It is a
// FUNCTION rather than a block inside openPool for one reason: openPool needs a
// real database and therefore an integration test, while this decision does not,
// and the rendering (5s -> "5000") is exactly the kind of thing that goes wrong
// silently. openPool calls it between the five tuning assignments and
// pgxpool.NewWithConfig.
//
// WHY A RUNTIME PARAM AT ALL, and why it works. statement_timeout is a PostgreSQL
// SESSION default, and pgx sends every entry of ConnConfig.RuntimeParams in the
// startup packet, when it assembles the pgproto3.StartupMessage from the
// ConnConfig. statement_timeout is NOT on the notRuntimeParams deny-list that
// pgconn's ParseConfig filters URL parameters through, so it survives ParseConfig
// and reaches the server as a session default on every new connection — which is
// why this bounds a query at all. A Go-side deadline could not: it cannot bound a
// pool acquire, and a ping stalled on a half-open connection has no query to cancel.
//
// The value is in MILLISECONDS because that is what PostgreSQL's statement_timeout
// accepts as a bare number. A negative duration is refused with errNegativeTimeout
// — config.Load already rejects one, so reaching that arm is a programming error,
// and this returns rather than panics because AGENTS.md forbids panic outside main.
// Zero sets NOTHING, so PostgreSQL's own unbounded default stands.
//
// WHY THERE IS NO FLOOR HERE, and where the floor lives instead. Milliseconds()
// TRUNCATES, so a positive duration below 1ms would render as "0" — and PostgreSQL
// reads statement_timeout = 0 as UNBOUNDED, so an operator who typed 500us would
// get no bound while config.Safe() reported "LEVER_DATABASE_TIMEOUT: 500us" on the
// boot line as though it were set. That is refused in config.Load's validator
// (keyDatabaseTimeout: a positive duration must be at least 1ms) rather than clamped
// here, and deliberately so. A clamp would substitute a different value for the one
// that was typed, inside the layer whose only job is to RENDER a duration — which
// is the decision this function's own doc argues against by keeping the function
// separate from openPool in the first place. Refusing at the boundary tells the
// operator their setting was not applied; clamping here would hide it.
//
// So this function keeps ONE precondition, stated here because it is not visible
// from the body: d is either exactly 0 (the early return above) or at least 1ms.
// The floor is config's to enforce; nothing clamps, and nothing should start to.
//
// The nil-ConnConfig check is not defensive noise: a *pgxpool.Config built as a
// bare literal has a nil ConnConfig — poolConfig() returns exactly such a literal
// — so the guard only ever passes on a ParseConfig result. It builds its own
// message rather than a sentinel because there is no second caller that could
// branch on it: openPool is the only caller and it only wraps. Same for the nil
// Config and the nil RuntimeParams map: pgx's ParseConfig always initialises the
// map — its Config literal carries RuntimeParams: make(map[string]string) — but a
// hand-built literal does not, and writing into a nil map is a panic in a
// goroutine that is serving a request.
func applyStatementTimeout(cfg *pgxpool.Config, d time.Duration) error {
	if d < 0 {
		return errNegativeTimeout
	}
	if d == 0 {
		return nil
	}
	if cfg == nil {
		return errors.New("store: apply statement timeout: pool config is missing")
	}
	if cfg.ConnConfig == nil {
		return errors.New("store: apply statement timeout: driver config is missing")
	}
	if cfg.ConnConfig.RuntimeParams == nil {
		return errors.New("store: apply statement timeout: runtime params are missing")
	}
	cfg.ConnConfig.RuntimeParams["statement_timeout"] =
		strconv.FormatInt(d.Milliseconds(), 10)
	return nil
}

// PG is the PostgreSQL Store over a pgxpool.
type PG struct {
	pool         *pgxpool.Pool
	snapshotPool *pgxpool.Pool

	// logger is where best-effort database failures get reported — the last_used_at
	// touch on the auth path, which fails open and must still be visible somewhere.
	//
	// It is never nil on a *PG built by Open: Open resolves a nil argument to
	// slog.Default() once, here rather than at each use site. That single
	// resolution is what lets a caller reach p.logger with no nil check, and it
	// matters because Open's own integration helper passes a nil logger. The zero
	// value of PG still has a nil logger and stays safe, because every method
	// short-circuits on pool == nil before it can reach the field.
	logger *slog.Logger
}

// Pool exposes the underlying pool to the migration runner and to the feature
// packages that will add queries in later cards. Handlers must not use it —
// they go through Store methods, per the dependency rule in ARCHITECTURE.md.
func (p *PG) Pool() *pgxpool.Pool { return p.pool }

// Ping reports whether the pooled database answers.
func (p *PG) Ping(ctx context.Context) error {
	if p.pool == nil {
		return ErrDisabled
	}
	if err := p.pool.Ping(ctx); err != nil {
		return fmt.Errorf("store: ping database: %w", err)
	}
	return nil
}

// Connected reports whether a pool exists.
func (p *PG) Connected() bool { return p.pool != nil }

// Driver returns "postgres", or "disabled" for a zero-value PG with no pool.
func (p *PG) Driver() string {
	if p.pool == nil {
		return "disabled"
	}
	return "postgres"
}

// Close releases every pooled connection. Safe to call repeatedly.
func (p *PG) Close() {
	if p.pool != nil {
		p.pool.Close()
	}
	if p.snapshotPool != nil {
		p.snapshotPool.Close()
	}
}

// Disabled is the Store used when no database is configured. It satisfies the
// interface so the server needs no "if db != nil" branches, and every operation
// that genuinely needs a database fails with ErrDisabled instead of succeeding
// vacuously.
type Disabled struct{}

// NewDisabled returns the no-database Store.
func NewDisabled() *Disabled { return &Disabled{} }

// Ping always reports ErrDisabled.
func (*Disabled) Ping(context.Context) error { return ErrDisabled }

// Connected is always false.
func (*Disabled) Connected() bool { return false }

// Driver is "disabled".
func (*Disabled) Driver() string { return "disabled" }

// Close is a no-op.
func (*Disabled) Close() {}

// redactURLErr strips a connection string out of a driver error. pgx and lib
// pq style errors can echo the URL back including the password, so any error
// that mentions one is replaced with a fixed message.
func redactURLErr(err error) error {
	if err == nil {
		return nil
	}
	msg := strings.ToLower(err.Error())
	for _, marker := range []string{"postgres://", "postgresql://", "password="} {
		if strings.Contains(msg, marker) {
			return errors.New("driver error (connection string redacted)")
		}
	}
	return err
}
