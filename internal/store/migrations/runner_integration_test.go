//go:build integration

package migrations

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// These tests need a real PostgreSQL. They are behind the `integration` build
// tag AND skip when LEVER_DATABASE_URL is unset, so plain `go test ./...`
// stays green with no database running. Run them with:
//
//	make test-integration
//
// which points LEVER_DATABASE_URL at the container `make db-up` starts.

// testPool connects to the database named by LEVER_DATABASE_URL, resets the
// schema, and returns the pool. Each test starts from an empty schema because
// these tests assert on what a migration run creates — leftover tables from an
// earlier run would make the assertions meaningless.
func testPool(t *testing.T) *pgxpool.Pool {
	t.Helper()

	url := os.Getenv("LEVER_DATABASE_URL")
	if url == "" {
		t.Skip("LEVER_DATABASE_URL is unset, skipping database-backed migration test")
	}

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		t.Fatalf("connect to the test database: %v", err)
	}
	t.Cleanup(pool.Close)

	if _, err := pool.Exec(ctx, `DROP SCHEMA public CASCADE; CREATE SCHEMA public;`); err != nil {
		t.Fatalf("reset schema: %v", err)
	}
	return pool
}

func TestUpAppliesTheBaseline(t *testing.T) {
	pool := testPool(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	ran, err := Up(ctx, pool)
	if err != nil {
		t.Fatalf("Up() returned an error: %v", err)
	}
	if len(ran) == 0 {
		t.Fatal("Up() applied nothing, want the baseline at minimum")
	}
	if ran[0] != "0001_init.sql" {
		t.Errorf("first applied migration = %q, want 0001_init.sql", ran[0])
	}

	// A migration file is a multi-statement script. "Every statement ran, not
	// just the first" is the property a hand-rolled runner is most likely to get
	// wrong, so it is asserted against a live database.
	for _, table := range []string{"schema_migrations", "devices", "pairing_codes"} {
		if !tableExists(ctx, t, pool, table) {
			t.Errorf("table %q does not exist after Up(), the migration did not fully apply", table)
		}
	}

	// And the partial index the auth hot path depends on.
	var indexed bool
	if err := pool.QueryRow(ctx,
		`SELECT EXISTS (SELECT 1 FROM pg_indexes WHERE indexname = 'devices_active_token_idx')`,
	).Scan(&indexed); err != nil {
		t.Fatalf("check index: %v", err)
	}
	if !indexed {
		t.Error("devices_active_token_idx is missing after Up()")
	}
}

func TestUpIsIdempotent(t *testing.T) {
	pool := testPool(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	if _, err := Up(ctx, pool); err != nil {
		t.Fatalf("first Up() returned an error: %v", err)
	}

	ran, err := Up(ctx, pool)
	if err != nil {
		t.Fatalf("second Up() returned an error: %v", err)
	}
	if len(ran) != 0 {
		t.Errorf("second Up() applied %v, want nothing", ran)
	}

	// A third run, because "safe to call on every boot" is the actual contract.
	if ran, err := Up(ctx, pool); err != nil || len(ran) != 0 {
		t.Errorf("third Up() = (%v, %v), want nothing applied and no error", ran, err)
	}
}

func TestAppliedAndStatusReflectTheDatabase(t *testing.T) {
	pool := testPool(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	applied, err := Applied(ctx, pool)
	if err != nil {
		t.Fatalf("Applied() on a fresh database returned an error: %v", err)
	}
	if len(applied) != 0 {
		t.Errorf("Applied() on a fresh database = %v, want empty", applied)
	}

	if _, err := Up(ctx, pool); err != nil {
		t.Fatalf("Up() returned an error: %v", err)
	}

	applied, err = Applied(ctx, pool)
	if err != nil {
		t.Fatalf("Applied() returned an error: %v", err)
	}
	if len(applied) == 0 {
		t.Fatal("Applied() after Up() is empty, want the baseline recorded")
	}

	status, err := CheckStatus(ctx, pool)
	if err != nil {
		t.Fatalf("CheckStatus() returned an error: %v", err)
	}
	if len(status.Pending) != 0 {
		t.Errorf("CheckStatus().Pending = %v after Up(), want empty", status.Pending)
	}
	if len(status.Applied) != len(applied) {
		t.Errorf("CheckStatus().Applied = %v, want %v", status.Applied, applied)
	}
}

func TestUpRollsBackAFailedMigration(t *testing.T) {
	// A migration that fails partway must leave no trace: not a partial schema,
	// and crucially not a schema_migrations row claiming it succeeded. That
	// transaction guarantee is the whole reason to have a runner at all.
	pool := testPool(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	// applyOne assumes schema_migrations exists, because Up creates it before
	// calling. Create it here so the INSERT failure below is the division by
	// zero and not a missing bookkeeping table.
	if _, err := pool.Exec(ctx, schemaMigrationsDDL); err != nil {
		t.Fatalf("create schema_migrations: %v", err)
	}

	const name = "9001_will_fail.sql"
	sql := `CREATE TABLE IF NOT EXISTS lever_test_rollback (id int);
	        INSERT INTO lever_test_rollback (id) VALUES (1);
	        SELECT 1 / 0;`

	if err := applyOne(ctx, pool, name, sql); err == nil {
		t.Fatal("applyOne() with a failing statement returned nil, want an error")
	}

	if tableExists(ctx, t, pool, "lever_test_rollback") {
		t.Error("the failed migration left its table behind, want the transaction rolled back")
	}

	var recorded bool
	if err := pool.QueryRow(ctx,
		`SELECT EXISTS (SELECT 1 FROM schema_migrations WHERE name = $1)`, name,
	).Scan(&recorded); err != nil {
		t.Fatalf("check schema_migrations: %v", err)
	}
	if recorded {
		t.Error("the failed migration was recorded in schema_migrations, want nothing recorded")
	}
}

func TestUpNeedsAPool(t *testing.T) {
	// The disabled-store path reaches the runner with no pool. It must return a
	// clear error naming the variable to set, not panic.
	if _, err := Up(t.Context(), nil); err == nil {
		t.Fatal("Up() with no pool returned nil, want ErrNoPool")
	}
	if _, err := Applied(t.Context(), nil); err == nil {
		t.Fatal("Applied() with no pool returned nil, want ErrNoPool")
	}
	if _, err := CheckStatus(t.Context(), nil); err == nil {
		t.Fatal("CheckStatus() with no pool returned nil, want ErrNoPool")
	}
}

func TestMigrationSequenceHasNoDuplicates(t *testing.T) {
	// Two files claiming the same sequence number means someone copied a
	// migration and forgot to renumber it. The runner applies by filename, so
	// the collision has to be caught here rather than silently misordered.
	names, err := Names()
	if err != nil {
		t.Fatalf("Names() returned an error: %v", err)
	}

	seen := map[string]bool{}
	for _, name := range names {
		prefix := strings.SplitN(name, "_", 2)[0]
		if seen[prefix] {
			t.Errorf("two migrations share the sequence %s: %v", prefix, names)
		}
		seen[prefix] = true
	}
}

// tableExists reports whether a table is present in the current schema.
func tableExists(ctx context.Context, t *testing.T, pool *pgxpool.Pool, table string) bool {
	t.Helper()
	var exists bool
	if err := pool.QueryRow(ctx,
		`SELECT EXISTS (SELECT 1 FROM pg_tables WHERE tablename = $1)`, table,
	).Scan(&exists); err != nil {
		t.Fatalf("check table %s: %v", table, err)
	}
	return exists
}
