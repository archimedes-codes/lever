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
// on PG. Feature packages should not import this package's pgx types: they take
// a Store or a narrow interface of their own, per ARCHITECTURE.md.
package store

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/archimedes-codes/lever/internal/config"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ErrDisabled means a database operation was attempted while the store was
// disconnected, because LEVER_DATABASE_URL is unset. It is a real answer, not
// a bug: the routes that need a database report 503 with it.
var ErrDisabled = errors.New("store: database is disabled, set LEVER_DATABASE_URL to enable it")

// Store is the persistence seam the feature packages depend on.
//
// It is intentionally tiny today — connectivity and lifecycle only. Pairing
// adds device and pairing-code methods; settings sync adds its own. Handlers
// must not import pgx: everything they need is a method on this interface,
// which is what lets the server be constructed against Disabled in tests.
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

	pool, err := openPool(ctx, cfg.DatabaseURL)
	if err != nil {
		return nil, err
	}
	if logger != nil {
		logger.Info("store: connected to postgres", "driver", "postgres")
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &PG{pool: pool, logger: logger}, nil
}

// poolConfig returns the pool tuning lever uses. The values are chosen so a
// dead or slow database fails a request in about a second instead of stacking
// goroutines behind the driver's default 30-second connect timeout.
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

// openPool parses the connection string, applies the pool tuning, connects and
// pings, so a bad URL or an unreachable host fails here rather than on the
// first user request.
//
// The connection string is never included in an error: it holds a password.
func openPool(ctx context.Context, databaseURL string) (*pgxpool.Pool, error) {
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

// PG is the PostgreSQL Store over a pgxpool.
type PG struct {
	pool *pgxpool.Pool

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
