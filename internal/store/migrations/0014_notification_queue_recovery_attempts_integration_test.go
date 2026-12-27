//go:build integration

package migrations

import (
	"context"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// The live half of 0014. Each test uses its own private schema, never public
// or another package's schema, so a parallel integration run cannot drop the
// tables this file is asserting about.

const recoveryTestSchema = "lever_recovery_attempts_migration_test"

// recoveryTestPool connects through LEVER_DATABASE_URL with search_path pinned
// to the private schema. An existing search_path query parameter is replaced
// rather than duplicated.
func recoveryTestPool(t *testing.T) *pgxpool.Pool {
	t.Helper()

	rawURL := os.Getenv("LEVER_DATABASE_URL")
	if rawURL == "" {
		t.Skip("LEVER_DATABASE_URL is unset, skipping recovery-attempts migration test")
	}

	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	pool, err := pgxpool.New(ctx, recoveryTestURL(rawURL))
	if err != nil {
		t.Fatalf("connect to the test database: %v", err)
	}
	t.Cleanup(pool.Close)

	if _, err := pool.Exec(ctx,
		`DROP SCHEMA IF EXISTS `+recoveryTestSchema+` CASCADE; CREATE SCHEMA `+recoveryTestSchema); err != nil {
		t.Fatalf("recreate private schema %s: %v", recoveryTestSchema, err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.WithoutCancel(ctx),
			`DROP SCHEMA IF EXISTS `+recoveryTestSchema+` CASCADE`)
	})
	return pool
}

func recoveryTestURL(rawURL string) string {
	sep := "?"
	if strings.Contains(rawURL, "?") {
		sep = "&"
	}
	base := rawURL
	for {
		i := strings.Index(base, "search_path=")
		if i < 0 {
			break
		}
		start := i
		for start > 0 && base[start-1] != '?' && base[start-1] != '&' {
			start--
		}
		end := strings.IndexByte(base[i:], '&')
		if end < 0 {
			base = base[:start]
		} else {
			base = base[:start] + base[i+end:]
		}
	}
	base = strings.TrimRight(base, "?&")
	return base + sep + "search_path=" + recoveryTestSchema
}

// applyRecoveryLegacyMigrations records the real migrations through 0013, then
// leaves 0014 pending. It deliberately does not call Up for the whole embedded
// set, so the test can prove what 0014 does to rows that predate it.
func applyRecoveryLegacyMigrations(ctx context.Context, t *testing.T, pool *pgxpool.Pool) {
	t.Helper()

	if _, err := pool.Exec(ctx, schemaMigrationsDDL); err != nil {
		t.Fatalf("create schema_migrations: %v", err)
	}
	names, err := Names()
	if err != nil {
		t.Fatalf("Names() returned an error: %v", err)
	}
	for _, name := range names {
		if name == notificationQueueRecoveryAttemptsMigration {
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

type recoveryLegacyRow struct {
	id        string
	userID    string
	kind      string
	status    string
	attempts  int
	max       int
	createdAt time.Time
}

const (
	recoveryLegacyRowA = "00000000-0000-0000-0000-000000000001"
	recoveryLegacyRowB = "00000000-0000-0000-0000-000000000002"
	recoveryNewRow     = "00000000-0000-0000-0000-000000000003"
)

// seedRecoveryLegacyRows inserts queue rows using only the pre-0014 columns,
// with non-zero attempts values so the test can prove 0014 preserves them.
func seedRecoveryLegacyRows(ctx context.Context, t *testing.T, pool *pgxpool.Pool) []recoveryLegacyRow {
	t.Helper()

	if _, err := pool.Exec(ctx,
		`INSERT INTO users (id, oidc_subject) VALUES ($1, $2), ($3, $4)`,
		"recovery-legacy-user-a", "recovery-legacy-subject-a",
		"recovery-legacy-user-b", "recovery-legacy-subject-b",
	); err != nil {
		t.Fatalf("insert legacy users: %v", err)
	}

	rows := []recoveryLegacyRow{
		{
			id: recoveryLegacyRowA, userID: "recovery-legacy-user-a", kind: "question",
			status: "sending", attempts: 3, max: 8,
			createdAt: time.Date(2024, 1, 2, 3, 4, 5, 0, time.UTC),
		},
		{
			id: recoveryLegacyRowB, userID: "recovery-legacy-user-b", kind: "finished",
			status: "pending", attempts: 7, max: 8,
			createdAt: time.Date(2024, 2, 3, 4, 5, 6, 0, time.UTC),
		},
	}
	for _, row := range rows {
		if _, err := pool.Exec(ctx,
			`INSERT INTO notification_queue
			     (id, user_id, kind, status, attempts, max_attempts, created_at)
			     VALUES ($1, $2, $3, $4, $5, $6, $7)`,
			row.id, row.userID, row.kind, row.status, row.attempts, row.max, row.createdAt,
		); err != nil {
			t.Fatalf("insert legacy queue row %s: %v", row.id, err)
		}
	}
	return rows
}

// TestQueueRecoveryAttemptsMigrationBackfillsWithoutChangingRows proves that
// 0014 adds both counters as integer NOT NULL DEFAULT 0, preserves existing
// attempts values, and leaves new rows defaulting to zero.
func TestQueueRecoveryAttemptsMigrationBackfillsWithoutChangingRows(t *testing.T) {
	pool := recoveryTestPool(t)
	ctx := t.Context()
	applyRecoveryLegacyMigrations(ctx, t, pool)
	legacy := seedRecoveryLegacyRows(ctx, t, pool)

	ran, err := Up(ctx, pool)
	if err != nil {
		t.Fatalf("Up() returned an error: %v", err)
	}
	wantRan := []string{
		notificationQueueRecoveryAttemptsMigration,
		notificationProviderPacingMigration,
		notificationQueueControlMigration,
		syncSnapshotsMigration,
	}
	if !reflect.DeepEqual(ran, wantRan) {
		t.Fatalf("Up() ran %v, want exactly %v", ran, wantRan)
	}

	// Existing rows keep their attempts values and receive zero counters.
	rows, err := pool.Query(ctx,
		`SELECT id, attempts, send_attempts, infra_attempts
		   FROM notification_queue ORDER BY id`)
	if err != nil {
		t.Fatalf("read queue rows: %v", err)
	}
	defer rows.Close()

	got := map[string][3]int{}
	for rows.Next() {
		var id string
		var attempts, sendAttempts, infraAttempts int
		if err := rows.Scan(&id, &attempts, &sendAttempts, &infraAttempts); err != nil {
			t.Fatalf("scan queue row: %v", err)
		}
		got[id] = [3]int{attempts, sendAttempts, infraAttempts}
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate queue rows: %v", err)
	}
	if len(got) != len(legacy) {
		t.Fatalf("got %d rows, want %d", len(got), len(legacy))
	}
	for _, row := range legacy {
		counters, ok := got[row.id]
		if !ok {
			t.Fatalf("legacy row %s not found after migration", row.id)
		}
		if counters[0] != row.attempts {
			t.Errorf("row %s attempts = %d, want %d preserved by 0014", row.id, counters[0], row.attempts)
		}
		if counters[1] != 0 || counters[2] != 0 {
			t.Errorf("row %s send_attempts=%d infra_attempts=%d, want both 0 for a pre-existing row",
				row.id, counters[1], counters[2])
		}
	}

	// Both columns are integer NOT NULL DEFAULT 0 in the live catalog.
	for _, column := range []string{"send_attempts", "infra_attempts"} {
		var dataType, isNullable, columnDefault string
		if err := pool.QueryRow(ctx,
			`SELECT data_type, is_nullable, column_default FROM information_schema.columns
			  WHERE table_schema = $1 AND table_name = 'notification_queue' AND column_name = $2`,
			recoveryTestSchema, column).Scan(&dataType, &isNullable, &columnDefault); err != nil {
			t.Fatalf("read %s column metadata: %v", column, err)
		}
		if dataType != "integer" {
			t.Errorf("%s data_type = %q, want integer", column, dataType)
		}
		if isNullable != "NO" {
			t.Errorf("%s is_nullable = %q, want NO", column, isNullable)
		}
		if columnDefault != "0" {
			t.Errorf("%s column_default = %q, want 0", column, columnDefault)
		}
	}

	// A new row inserted without naming the counters defaults both to zero.
	if _, err := pool.Exec(ctx,
		`INSERT INTO notification_queue (id, user_id, kind)
		     VALUES ($1, $2, $3)`,
		recoveryNewRow, "recovery-legacy-user-a", "question"); err != nil {
		t.Fatalf("insert new queue row: %v", err)
	}
	var sendAttempts, infraAttempts int
	if err := pool.QueryRow(ctx,
		`SELECT send_attempts, infra_attempts FROM notification_queue WHERE id = $1`,
		recoveryNewRow).Scan(&sendAttempts, &infraAttempts); err != nil {
		t.Fatalf("read new row counters: %v", err)
	}
	if sendAttempts != 0 || infraAttempts != 0 {
		t.Errorf("new row send_attempts=%d infra_attempts=%d, want both default to 0",
			sendAttempts, infraAttempts)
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

// TestQueueRecoveryAttemptsMigrationFailureRollsBack proves the transaction
// guarantee: pre-create infra_attempts with any type after the legacy
// migrations so the second ALTER TABLE ... ADD COLUMN infra_attempts fails
// with SQLSTATE 42701 (duplicate_column) after the first ALTER has executed.
// The whole migration must roll back — send_attempts must not exist, the
// pre-existing infra_attempts column remains unchanged, and the 0014
// schema_migrations row is absent.
func TestQueueRecoveryAttemptsMigrationFailureRollsBack(t *testing.T) {
	pool := recoveryTestPool(t)
	ctx := t.Context()
	applyRecoveryLegacyMigrations(ctx, t, pool)
	seedRecoveryLegacyRows(ctx, t, pool)

	// Pre-create infra_attempts with a deliberately different type. The declared
	// type is irrelevant to the failure: ADD COLUMN infra_attempts fails with
	// 42701 regardless.
	if _, err := pool.Exec(ctx,
		`ALTER TABLE notification_queue ADD COLUMN infra_attempts text`); err != nil {
		t.Fatalf("pre-create infra_attempts column: %v", err)
	}
	if _, err := pool.Exec(ctx,
		`UPDATE notification_queue SET infra_attempts = 'pre-existing'`); err != nil {
		t.Fatalf("set pre-existing infra_attempts value: %v", err)
	}

	ran, err := Up(ctx, pool)
	if err == nil {
		t.Fatal("Up() returned nil, want duplicate_column failure on infra_attempts")
	}
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "42701" {
		t.Errorf("Up() error = %v, want SQLSTATE 42701 (duplicate_column)", err)
	}
	if len(ran) != 0 {
		t.Errorf("Up() ran %v before failing, want no completed migrations", ran)
	}

	// The first ALTER's send_attempts must not survive the rollback.
	var sendExists bool
	if err := pool.QueryRow(ctx,
		`SELECT EXISTS (SELECT 1 FROM information_schema.columns
		                   WHERE table_schema = $1 AND table_name = 'notification_queue'
		                     AND column_name = 'send_attempts')`,
		recoveryTestSchema).Scan(&sendExists); err != nil {
		t.Fatalf("check send_attempts column: %v", err)
	}
	if sendExists {
		t.Error("failed migration left send_attempts column behind, want rolled back")
	}

	// The pre-existing infra_attempts column remains unchanged.
	var infraType, infraValue string
	if err := pool.QueryRow(ctx,
		`SELECT data_type FROM information_schema.columns
		  WHERE table_schema = $1 AND table_name = 'notification_queue' AND column_name = 'infra_attempts'`,
		recoveryTestSchema).Scan(&infraType); err != nil {
		t.Fatalf("read pre-existing infra_attempts type: %v", err)
	}
	if infraType != "text" {
		t.Errorf("pre-existing infra_attempts data_type = %q, want text (unchanged)", infraType)
	}
	if err := pool.QueryRow(ctx,
		`SELECT infra_attempts FROM notification_queue WHERE id = $1`,
		recoveryLegacyRowA).Scan(&infraValue); err != nil {
		t.Fatalf("read pre-existing infra_attempts value: %v", err)
	}
	if infraValue != "pre-existing" {
		t.Errorf("pre-existing infra_attempts value = %q, want 'pre-existing' (unchanged)", infraValue)
	}

	// The 0014 schema_migrations row is absent.
	var recorded bool
	if err := pool.QueryRow(ctx,
		`SELECT EXISTS (SELECT 1 FROM schema_migrations WHERE name = $1)`,
		notificationQueueRecoveryAttemptsMigration).Scan(&recorded); err != nil {
		t.Fatalf("check schema_migrations: %v", err)
	}
	if recorded {
		t.Error("failed migration left 0014 bookkeeping behind")
	}
}
