//go:build integration

package migrations

import (
	"context"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// The live half of 0015. Each test uses its own private schema, never public
// or another package's schema, so a parallel integration run cannot drop the
// tables this file is asserting about.

const providerPacingTestSchema = "lever_provider_pacing_migration_test"

// providerPacingTestPool connects through LEVER_DATABASE_URL with search_path
// pinned to the private schema. An existing search_path query parameter is
// replaced rather than duplicated.
func providerPacingTestPool(t *testing.T) *pgxpool.Pool {
	t.Helper()

	rawURL := os.Getenv("LEVER_DATABASE_URL")
	if rawURL == "" {
		t.Skip("LEVER_DATABASE_URL is unset, skipping provider-pacing migration test")
	}

	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	pool, err := pgxpool.New(ctx, providerPacingTestURL(t, rawURL))
	if err != nil {
		t.Fatalf("connect to the test database: %v", err)
	}
	t.Cleanup(pool.Close)

	if _, err := pool.Exec(ctx,
		`DROP SCHEMA IF EXISTS `+providerPacingTestSchema+` CASCADE; CREATE SCHEMA `+providerPacingTestSchema); err != nil {
		t.Fatalf("recreate private schema %s: %v", providerPacingTestSchema, err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.WithoutCancel(ctx),
			`DROP SCHEMA IF EXISTS `+providerPacingTestSchema+` CASCADE`)
	})
	return pool
}

func providerPacingTestURL(t *testing.T, rawURL string) string {
	t.Helper()
	parsed, err := url.Parse(rawURL)
	if err != nil {
		t.Fatalf("parse LEVER_DATABASE_URL: %v", err)
	}
	q := parsed.Query()
	q.Set("search_path", providerPacingTestSchema)
	parsed.RawQuery = q.Encode()
	return parsed.String()
}

// applyProviderPacingLegacyMigrations records the real migrations through 0014,
// then leaves 0015, 0016 and 0017 pending. It deliberately does not call Up for
// the whole embedded set, so the test can prove which migrations a single Up()
// applies from that starting point: 0015 FIRST, then 0016 and 0017 in filename
// order — Up applies every PENDING migration, not just the one the test names.
func applyProviderPacingLegacyMigrations(ctx context.Context, t *testing.T, pool *pgxpool.Pool) {
	t.Helper()

	if _, err := pool.Exec(ctx, schemaMigrationsDDL); err != nil {
		t.Fatalf("create schema_migrations: %v", err)
	}
	names, err := Names()
	if err != nil {
		t.Fatalf("Names() returned an error: %v", err)
	}
	for _, name := range names {
		if name == notificationProviderPacingMigration {
			break
		}
		sql, err := Read(name)
		if err != nil {
			t.Fatalf("Read(%s) returned an error: %v", name, err)
		}
		if err := applyOne(ctx, pool, name, sql); err != nil {
			t.Fatalf("apply legacy migration %s: %v", name, err)
		}
	}
}

// TestProviderPacingMigrationCreatesTable proves that 0015 creates the
// notification_provider_pacing table with the exact column set, the primary
// key on pacing_key, the three explicitly nullable columns, the NOT NULL
// updated_at with its now() default, and the purge index over updated_at.
// Starting from migrations recorded through 0014, one Up() applies EVERY
// pending migration in filename order — 0015, then 0016 and 0017 — so the
// assertion checks the COMPLETE ran list, not only ran[0]. It also proves that
// a second Up() applies nothing.
func TestProviderPacingMigrationCreatesTable(t *testing.T) {
	pool := providerPacingTestPool(t)
	ctx := t.Context()
	applyProviderPacingLegacyMigrations(ctx, t, pool)

	ran, err := Up(ctx, pool)
	if err != nil {
		t.Fatalf("Up() returned an error: %v", err)
	}
	// Up applies every pending migration in filename order. With 0001..0014
	// recorded, the pending set is exactly 0015, 0016 and 0017 — the complete
	// expected list, in order. Checking only ran[0] would let 0016 or 0017
	// silently fail to apply (or apply out of order) without failing this test.
	wantRan := []string{
		notificationProviderPacingMigration, // 0015
		notificationQueueControlMigration,   // 0016
		syncSnapshotsMigration,              // 0017
	}
	if len(ran) != len(wantRan) {
		t.Fatalf("Up() ran %v, want the complete pending list %v: Up applies every pending "+
			"migration in filename order, not just 0015", ran, wantRan)
	}
	for i, want := range wantRan {
		if ran[i] != want {
			t.Errorf("Up() ran[%d] = %q, want %q: migrations apply in filename order", i, ran[i], want)
		}
	}

	// The table exists in the private schema's search path.
	var tableExists bool
	if err := pool.QueryRow(ctx,
		`SELECT EXISTS (SELECT 1 FROM information_schema.tables
		                  WHERE table_schema = $1 AND table_name = 'notification_provider_pacing')`,
		providerPacingTestSchema).Scan(&tableExists); err != nil {
		t.Fatalf("check table existence: %v", err)
	}
	if !tableExists {
		t.Fatal("notification_provider_pacing table does not exist after 0015")
	}

	// The exact column set: name, type, nullability and default.
	type columnExpectation struct {
		dataType   string
		isNullable string
		hasDefault bool
	}
	expected := map[string]columnExpectation{
		"pacing_key":     {dataType: "text", isNullable: "NO", hasDefault: false},
		"cooldown_until": {dataType: "timestamp with time zone", isNullable: "YES", hasDefault: false},
		"reserved_until": {dataType: "timestamp with time zone", isNullable: "YES", hasDefault: false},
		"reserve_token":  {dataType: "uuid", isNullable: "YES", hasDefault: false},
		"updated_at":     {dataType: "timestamp with time zone", isNullable: "NO", hasDefault: true},
	}
	rows, err := pool.Query(ctx,
		`SELECT column_name, data_type, is_nullable, column_default IS NOT NULL
		   FROM information_schema.columns
		  WHERE table_schema = $1 AND table_name = 'notification_provider_pacing'`,
		providerPacingTestSchema)
	if err != nil {
		t.Fatalf("read column metadata: %v", err)
	}
	defer rows.Close()

	got := map[string]columnExpectation{}
	for rows.Next() {
		var name, dataType, isNullable string
		var hasDefault bool
		if err := rows.Scan(&name, &dataType, &isNullable, &hasDefault); err != nil {
			t.Fatalf("scan column metadata: %v", err)
		}
		got[name] = columnExpectation{dataType: dataType, isNullable: isNullable, hasDefault: hasDefault}
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate column metadata: %v", err)
	}
	if len(got) != len(expected) {
		t.Errorf("got %d columns (%v), want %d", len(got), got, len(expected))
	}
	for name, want := range expected {
		column, ok := got[name]
		if !ok {
			t.Errorf("column %s is missing", name)
			continue
		}
		if column.dataType != want.dataType {
			t.Errorf("column %s data_type = %q, want %q", name, column.dataType, want.dataType)
		}
		if column.isNullable != want.isNullable {
			t.Errorf("column %s is_nullable = %q, want %q", name, column.isNullable, want.isNullable)
		}
		if column.hasDefault != want.hasDefault {
			t.Errorf("column %s has_default = %v, want %v", name, column.hasDefault, want.hasDefault)
		}
	}

	// The primary key is on pacing_key, and enforces uniqueness.
	var pkColumn string
	if err := pool.QueryRow(ctx,
		`SELECT a.attname FROM pg_index i
		   JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = ANY(i.indkey)
		  WHERE i.indrelid = 'notification_provider_pacing'::regclass AND i.indisprimary`,
	).Scan(&pkColumn); err != nil {
		t.Fatalf("read primary key column: %v", err)
	}
	if pkColumn != "pacing_key" {
		t.Errorf("primary key column = %q, want pacing_key", pkColumn)
	}

	// Two rows with the same pacing_key are rejected.
	if _, err := pool.Exec(ctx,
		`INSERT INTO notification_provider_pacing (pacing_key) VALUES ($1)`,
		"provider-a"); err != nil {
		t.Fatalf("insert first pacing row: %v", err)
	}
	if _, err := pool.Exec(ctx,
		`INSERT INTO notification_provider_pacing (pacing_key) VALUES ($1)`,
		"provider-a"); err == nil {
		t.Error("duplicate pacing_key insert succeeded, want primary key violation")
	}

	// A row inserted with only pacing_key gets NULL cooldown/reservation fields
	// and a non-NULL updated_at from the now() default.
	var cooldownSet, reservedSet, tokenSet, updatedSet bool
	if err := pool.QueryRow(ctx,
		`SELECT cooldown_until IS NOT NULL, reserved_until IS NOT NULL,
		        reserve_token IS NOT NULL, updated_at IS NOT NULL
		   FROM notification_provider_pacing WHERE pacing_key = $1`,
		"provider-a").Scan(&cooldownSet, &reservedSet, &tokenSet, &updatedSet); err != nil {
		t.Fatalf("read inserted pacing row: %v", err)
	}
	if cooldownSet || reservedSet || tokenSet {
		t.Errorf("new row has cooldown_set=%v reserved_set=%v token_set=%v, want all false (NULL)",
			cooldownSet, reservedSet, tokenSet)
	}
	if !updatedSet {
		t.Error("new row updated_at is NULL, want the now() default to fire")
	}

	// The purge index exists over updated_at.
	var indexExists bool
	if err := pool.QueryRow(ctx,
		`SELECT EXISTS (SELECT 1 FROM pg_indexes
		                  WHERE schemaname = $1 AND tablename = 'notification_provider_pacing'
		                    AND indexname = 'notification_provider_pacing_purge_idx')`,
		providerPacingTestSchema).Scan(&indexExists); err != nil {
		t.Fatalf("check purge index: %v", err)
	}
	if !indexExists {
		t.Error("notification_provider_pacing_purge_idx index does not exist")
	}

	// A second Up() applies nothing.
	ran, err = Up(ctx, pool)
	if err != nil {
		t.Fatalf("second Up() returned an error: %v", err)
	}
	if len(ran) != 0 {
		t.Errorf("second Up() ran %v, want no migrations", ran)
	}
}
