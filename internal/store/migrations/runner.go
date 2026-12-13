// Package migrations holds lever's SQL schema and a deliberately small runner.
//
// The .sql files in this directory are embedded into the binary, so a deployed
// lever carries its own schema and cannot drift from its code. Files apply in
// filename order, each inside its own transaction, and the name of every
// applied file is recorded in schema_migrations so re-running is a no-op.
//
// There is no external migration library here on purpose: the rules below are
// the whole feature, and they fit on one screen.
//
// DOWN MIGRATIONS ARE NOT SUPPORTED. See Down for what that means in practice,
// and ARCHITECTURE.md for the rollback story.
package migrations

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"sort"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed *.sql
var embedded embed.FS

// migrationName is the required filename shape: a four-digit sequence, an
// underscore, a lowercase name. Zero padding is what makes lexical order equal
// numeric order, which is what makes "apply in filename order" correct.
var migrationName = regexp.MustCompile(`^\d{4}_[a-z0-9_]+\.sql$`)

// DownUnsupported is returned by Down. lever has no down migrations.
//
// This is honest rather than convenient: a generated down for a schema holding
// device credentials risks destroying data nobody can restore, so each future
// card decides its own rollback — a reversible ALTER, or a forward-fixing
// migration — instead of the runner guessing on its behalf. ARCHITECTURE.md,
// section "Rolling back", states the policy and the three questions it answers.
//
// WHO REACHES THIS SENTINEL. Not `make migrate-down`: that target runs
// `./bin/lever -migrate down`, and cmd/lever/main.go's runMigrations refuses
// BEFORE the runner is reached — it returns this error before it even checks
// whether a database is configured, so the refusal carries no database error.
// migrations.Down has no production caller at all, so Down — and therefore this
// error — is reached only by a caller that calls it directly.
//
// The name is settled: TestDownIsExplicitlyUnsupported asserts it and
// ARCHITECTURE.md quotes it, so staticcheck's ST1012 preference for
// ErrDownUnsupported is declined here rather than paid for with a breaking
// rename of an API a later card is already written against.
var DownUnsupported = errors.New("migrations: lever has no down migrations; see ARCHITECTURE.md, section \"Rolling back\"") //nolint:staticcheck // ST1012: settled exported name, see above

// ErrNoPool means the runner was called without a database connection.
var ErrNoPool = errors.New("migrations: no database pool (is LEVER_DATABASE_URL set?)")

// schemaMigrationsDDL creates the bookkeeping table. It duplicates the
// definition in 0001_init.sql so the runner can create it before it reads it;
// both use IF NOT EXISTS, so the order in which they run does not matter.
const schemaMigrationsDDL = `CREATE TABLE IF NOT EXISTS schema_migrations (
    name        text        PRIMARY KEY,
    applied_at  timestamptz NOT NULL DEFAULT now()
)`

// Migration is one embedded .sql file.
type Migration struct {
	// Name is the filename, e.g. "0001_init.sql".
	Name string
	// SQL is the file content.
	SQL string
}

// Names returns the embedded migration filenames in apply order.
func Names() ([]string, error) {
	entries, err := fs.ReadDir(embedded, ".")
	if err != nil {
		return nil, fmt.Errorf("migrations: read embedded directory: %w", err)
	}

	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || !migrationName.MatchString(entry.Name()) {
			continue
		}
		names = append(names, entry.Name())
	}
	sort.Strings(names)
	return names, nil
}

// All returns every embedded migration with its SQL, in apply order.
func All() ([]Migration, error) {
	names, err := Names()
	if err != nil {
		return nil, err
	}

	out := make([]Migration, 0, len(names))
	for _, name := range names {
		sql, err := Read(name)
		if err != nil {
			return nil, err
		}
		out = append(out, Migration{Name: name, SQL: sql})
	}
	return out, nil
}

// Read returns the SQL for name.
func Read(name string) (string, error) {
	if !migrationName.MatchString(name) {
		return "", fmt.Errorf("migrations: %q is not a valid migration filename "+
			"(expected NNNN_name.sql)", name)
	}
	data, err := embedded.ReadFile(name)
	if err != nil {
		return "", fmt.Errorf("migrations: read %s: %w", name, err)
	}
	return string(data), nil
}

// Pending returns the names in all that are absent from applied, in apply
// order. It is pure, so the ordering and idempotence rules are testable without
// a database — which matters, because "re-running applies nothing" is the
// behaviour every boot depends on.
func Pending(all []string, applied []string) []string {
	done := make(map[string]bool, len(applied))
	for _, name := range applied {
		done[name] = true
	}

	pending := make([]string, 0, len(all))
	for _, name := range all {
		if !done[name] {
			pending = append(pending, name)
		}
	}
	sort.Strings(pending)
	return pending
}

// Applied returns the migration names recorded in schema_migrations. A database
// with no such table reads as "nothing applied yet", which is the right answer
// for a fresh one.
//
// The existence check is scoped to the SEARCH PATH, not to the whole database,
// and that scoping is the whole point of the query rather than a detail. pg_tables
// lists every schema, so an unqualified `tablename = 'schema_migrations'` matches
// a table belonging to ANY schema in the database — another service, an earlier
// run that used a different search_path, a restored dump. The check then answers
// "it exists", the read below goes through the search_path and does NOT find it,
// and Applied returns SQLSTATE 42P01 for a database that has nothing applied:
// the exact opposite of the contract in the first sentence. Measured, not
// theorised — see TestAppliedIgnoresASchemaMigrationsTableInAnotherSchema.
//
// current_schemas(false) is the search path itself, resolved by the server, so
// the check asks the same question the next statement answers: "is the table I
// am about to read reachable?". false drops the implicit pg_catalog, which cannot
// hold this table anyway.
func Applied(ctx context.Context, pool *pgxpool.Pool) ([]string, error) {
	if pool == nil {
		return nil, fmt.Errorf("migrations: applied: %w", ErrNoPool)
	}

	var exists bool
	if err := pool.QueryRow(ctx,
		`SELECT EXISTS (SELECT 1 FROM pg_tables
		              WHERE schemaname = ANY (current_schemas(false))
		                AND tablename = 'schema_migrations')`,
	).Scan(&exists); err != nil {
		return nil, fmt.Errorf("migrations: check for schema_migrations: %w", err)
	}
	if !exists {
		return nil, nil
	}

	rows, err := pool.Query(ctx, `SELECT name FROM schema_migrations ORDER BY name`)
	if err != nil {
		return nil, fmt.Errorf("migrations: read schema_migrations: %w", err)
	}
	defer rows.Close()

	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, fmt.Errorf("migrations: scan schema_migrations row: %w", err)
		}
		names = append(names, name)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("migrations: iterate schema_migrations: %w", err)
	}
	return names, nil
}

// Up applies every pending migration in filename order and returns the names it
// applied. Each migration runs in one transaction together with its
// bookkeeping row, so a migration lands completely or not at all and a crash
// mid-run cannot leave a recorded-but-partial schema.
//
// It is safe to call on every boot: with nothing pending it does nothing.
func Up(ctx context.Context, pool *pgxpool.Pool) ([]string, error) {
	if pool == nil {
		return nil, fmt.Errorf("migrations: up: %w", ErrNoPool)
	}

	if _, err := pool.Exec(ctx, schemaMigrationsDDL); err != nil {
		return nil, fmt.Errorf("migrations: create schema_migrations: %w", err)
	}

	applied, err := Applied(ctx, pool)
	if err != nil {
		return nil, err
	}
	all, err := Names()
	if err != nil {
		return nil, err
	}

	var ran []string
	for _, name := range Pending(all, applied) {
		sql, err := Read(name)
		if err != nil {
			return ran, err
		}
		if err := applyOne(ctx, pool, name, sql); err != nil {
			return ran, err
		}
		ran = append(ran, name)
	}
	return ran, nil
}

// applyOne runs one migration file plus its bookkeeping row in one transaction.
func applyOne(ctx context.Context, pool *pgxpool.Pool, name, sql string) error {
	tx, err := pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("migrations: begin %s: %w", name, err)
	}
	// Rollback after a successful commit fails harmlessly; discarding that error
	// is what keeps every early return below leak-free.
	defer func() { _ = tx.Rollback(ctx) }()

	// A migration file is a script of several statements. pgx sends a statement
	// with no arguments over the simple query protocol, which is the only
	// PostgreSQL protocol that accepts a multi-statement string, so the file is
	// executed as written. Migrations take no parameters by construction.
	if _, err := tx.Exec(ctx, sql); err != nil {
		return fmt.Errorf("migrations: apply %s: %w", name, err)
	}
	if _, err := tx.Exec(ctx,
		`INSERT INTO schema_migrations (name) VALUES ($1)`, name); err != nil {
		return fmt.Errorf("migrations: record %s: %w", name, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("migrations: commit %s: %w", name, err)
	}
	return nil
}

// Down refuses to act, because lever has no down migrations. It exists so
// `make migrate-down` prints a real explanation rather than a Makefile error a
// reader has to decode. See DownUnsupported for the reasoning.
func Down(context.Context, *pgxpool.Pool) error {
	return DownUnsupported
}

// Status is the gap between the embedded files and the database.
//
// It has NO production caller today: there is no `make migrate-status` target,
// no endpoint and no startup log line that reports it. It is the API a future
// migrate-status target or operator tooling would call, and it is exercised only
// by tests. Do not read its existence as a shipped surface.
type Status struct {
	// Applied lists the recorded migrations.
	Applied []string
	// Pending lists the embedded migrations not yet applied.
	Pending []string
}

// String renders the status as one loggable line.
func (s Status) String() string {
	return fmt.Sprintf("%d applied, %d pending (%s)",
		len(s.Applied), len(s.Pending), strings.Join(s.Pending, ", "))
}

// CheckStatus reports what Up would do right now.
func CheckStatus(ctx context.Context, pool *pgxpool.Pool) (Status, error) {
	if pool == nil {
		return Status{}, fmt.Errorf("migrations: status: %w", ErrNoPool)
	}
	applied, err := Applied(ctx, pool)
	if err != nil {
		return Status{}, err
	}
	all, err := Names()
	if err != nil {
		return Status{}, err
	}
	return Status{Applied: applied, Pending: Pending(all, applied)}, nil
}
