//go:build integration

package migrations

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// The live half of 0013. Each test uses its own private schema, never public
// or another package's schema, so a parallel integration run cannot drop the
// tables this file is asserting about.

const instanceIDTestSchema = "lever_instance_id_migration_test"

// instanceIDTestPool connects through LEVER_DATABASE_URL with search_path
// pinned to the private schema. An existing search_path query parameter is
// replaced rather than duplicated.
func instanceIDTestPool(t *testing.T) *pgxpool.Pool {
	t.Helper()

	rawURL := os.Getenv("LEVER_DATABASE_URL")
	if rawURL == "" {
		t.Skip("LEVER_DATABASE_URL is unset, skipping instance-id migration test")
	}

	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	pool, err := pgxpool.New(ctx, instanceIDTestURL(rawURL))
	if err != nil {
		t.Fatalf("connect to the test database: %v", err)
	}
	t.Cleanup(pool.Close)

	if _, err := pool.Exec(ctx,
		`DROP SCHEMA IF EXISTS `+instanceIDTestSchema+` CASCADE; CREATE SCHEMA `+instanceIDTestSchema); err != nil {
		t.Fatalf("recreate private schema %s: %v", instanceIDTestSchema, err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.WithoutCancel(ctx),
			`DROP SCHEMA IF EXISTS `+instanceIDTestSchema+` CASCADE`)
	})
	return pool
}

func instanceIDTestURL(rawURL string) string {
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
	return base + sep + "search_path=" + instanceIDTestSchema
}

// applyInstanceIDLegacyMigrations records the real migrations through 0012, then leaves
// 0013 pending. It deliberately does not call Up for the whole embedded set.
func applyInstanceIDLegacyMigrations(ctx context.Context, t *testing.T, pool *pgxpool.Pool) {
	t.Helper()

	if _, err := pool.Exec(ctx, schemaMigrationsDDL); err != nil {
		t.Fatalf("create schema_migrations: %v", err)
	}
	names, err := Names()
	if err != nil {
		t.Fatalf("Names() returned an error: %v", err)
	}
	for _, name := range names {
		if name == notificationCredentialInstanceIDsMigration {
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

type instanceIDLegacyRow struct {
	userID     string
	channel    string
	sealed     string
	enabled    bool
	version    int64
	updatedAt  time.Time
	instanceID string
}

// seedInstanceIDLegacyRows inserts rows using only the pre-0013 columns.
func seedInstanceIDLegacyRows(ctx context.Context, t *testing.T, pool *pgxpool.Pool) []instanceIDLegacyRow {
	t.Helper()

	rows := []instanceIDLegacyRow{
		{
			userID: "instance-id-legacy-user-a", channel: "discord",
			sealed:  `{"url":"https://discord.example.com/hook-a","nested":{"keep":true}}`,
			enabled: true, version: 4, updatedAt: time.Date(2024, 1, 2, 3, 4, 5, 0, time.UTC),
		},
		{
			userID: "instance-id-legacy-user-a", channel: "slack",
			sealed:  `{"token":"sealed-b","user":"legacy-user"}`,
			enabled: false, version: 9, updatedAt: time.Date(2024, 2, 3, 4, 5, 6, 0, time.UTC),
		},
		{
			userID: "instance-id-legacy-user-b", channel: "pushover",
			sealed:  `{"token":"sealed-c","user":"legacy-user-b"}`,
			enabled: true, version: 12, updatedAt: time.Date(2024, 3, 4, 5, 6, 7, 0, time.UTC),
		},
	}

	if _, err := pool.Exec(ctx,
		`INSERT INTO users (id, oidc_subject) VALUES ($1, $2), ($3, $4)`,
		rows[0].userID, "instance-id-subject-a", rows[2].userID, "instance-id-subject-b",
	); err != nil {
		t.Fatalf("insert legacy users: %v", err)
	}
	for _, row := range rows {
		if _, err := pool.Exec(ctx,
			`INSERT INTO notification_credentials
			     (user_id, channel, credential, enabled, version, updated_at)
			     VALUES ($1, $2, $3::jsonb, $4, $5, $6)`,
			row.userID, row.channel, row.sealed, row.enabled, row.version, row.updatedAt,
		); err != nil {
			t.Fatalf("insert legacy credential (%s, %s): %v", row.userID, row.channel, err)
		}
	}
	return rows
}

func readInstanceIDRows(ctx context.Context, t *testing.T, pool *pgxpool.Pool) []instanceIDLegacyRow {
	t.Helper()

	rows, err := pool.Query(ctx,
		`SELECT user_id, channel, credential::text, enabled, version, updated_at, instance_id
		   FROM notification_credentials ORDER BY user_id, channel`)
	if err != nil {
		t.Fatalf("read notification credentials: %v", err)
	}
	defer rows.Close()

	var got []instanceIDLegacyRow
	var ids []string
	for rows.Next() {
		var row instanceIDLegacyRow
		var id string
		if err := rows.Scan(&row.userID, &row.channel, &row.sealed, &row.enabled, &row.version, &row.updatedAt, &id); err != nil {
			t.Fatalf("scan credential row: %v", err)
		}
		row.instanceID = id
		if id == "" {
			t.Fatal("instance_id is empty after migration")
		}
		got = append(got, row)
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate credential rows: %v", err)
	}
	if len(got) == 0 {
		t.Fatal("no credential rows found")
	}
	seen := map[string]bool{}
	for _, id := range ids {
		if seen[id] {
			t.Errorf("duplicate instance_id %q", id)
		}
		seen[id] = true
	}
	return got
}

func instanceIDJSONEqual(t *testing.T, got, want string) {
	t.Helper()
	var gotValue, wantValue any
	if err := json.Unmarshal([]byte(got), &gotValue); err != nil {
		t.Fatalf("got invalid JSON %q: %v", got, err)
	}
	if err := json.Unmarshal([]byte(want), &wantValue); err != nil {
		t.Fatalf("want invalid JSON %q: %v", want, err)
	}
	if !reflect.DeepEqual(gotValue, wantValue) {
		t.Errorf("sealed JSON changed: got %s, want %s", got, want)
	}
}

func TestInstanceIDMigrationBackfillsWithoutChangingRows(t *testing.T) {
	pool := instanceIDTestPool(t)
	ctx := t.Context()
	applyInstanceIDLegacyMigrations(ctx, t, pool)
	legacy := seedInstanceIDLegacyRows(ctx, t, pool)

	ran, err := Up(ctx, pool)
	if err != nil {
		t.Fatalf("Up() returned an error: %v", err)
	}
	// Up() now applies 0013 through 0017 in order: the legacy helper stops at 0012.
	wantRan := []string{
		notificationCredentialInstanceIDsMigration,
		notificationQueueRecoveryAttemptsMigration,
		notificationProviderPacingMigration,
		notificationQueueControlMigration,
		syncSnapshotsMigration,
	}
	if !reflect.DeepEqual(ran, wantRan) {
		t.Fatalf("Up() ran %v, want exactly %v", ran, wantRan)
	}

	got := readInstanceIDRows(ctx, t, pool)
	legacyInstanceID := ""
	for _, row := range got {
		if row.userID == legacy[0].userID && row.channel == legacy[0].channel {
			legacyInstanceID = row.instanceID
		}
	}
	if legacyInstanceID == "" {
		t.Fatal("could not read the first legacy row's instance_id")
	}
	if len(got) != len(legacy) {
		t.Fatalf("got %d rows, want %d", len(got), len(legacy))
	}
	byKey := map[string]instanceIDLegacyRow{}
	for _, row := range legacy {
		byKey[row.userID+"|"+row.channel] = row
	}
	for _, row := range got {
		want := byKey[row.userID+"|"+row.channel]
		instanceIDJSONEqual(t, row.sealed, want.sealed)
		if row.enabled != want.enabled || row.version != want.version || !row.updatedAt.Equal(want.updatedAt) {
			t.Errorf("row metadata changed for (%s, %s): got enabled=%v version=%d updated_at=%s, want enabled=%v version=%d updated_at=%s",
				row.userID, row.channel, row.enabled, row.version, row.updatedAt, want.enabled, want.version, want.updatedAt)
		}
	}

	var nullable string
	if err := pool.QueryRow(ctx,
		`SELECT is_nullable FROM information_schema.columns
		  WHERE table_schema = $1 AND table_name = 'notification_credentials' AND column_name = 'instance_id'`,
		instanceIDTestSchema).Scan(&nullable); err != nil {
		t.Fatalf("read instance_id nullability: %v", err)
	}
	if nullable != "NO" {
		t.Errorf("instance_id is_nullable = %q, want NO", nullable)
	}

	if _, err := pool.Exec(ctx,
		`INSERT INTO users (id, oidc_subject) VALUES ($1, $2)`,
		"instance-id-duplicate-user", "instance-id-duplicate-subject"); err != nil {
		t.Fatalf("insert duplicate-probe user: %v", err)
	}
	_, err = pool.Exec(ctx,
		`INSERT INTO notification_credentials
		     (user_id, channel, credential, enabled, version, updated_at, instance_id)
		     VALUES ($1, 'slack', $2::jsonb, true, 1, now(), $3)`,
		"instance-id-duplicate-user", `{"url":"https://discord.example.com/duplicate"}`, legacyInstanceID)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "23505" {
		t.Errorf("duplicate instance_id error = %v, want SQLSTATE 23505", err)
	}
	var duplicateConstraint string
	if err := pool.QueryRow(ctx,
		`SELECT conname FROM pg_constraint
		  WHERE conrelid = 'notification_credentials'::regclass AND contype = 'u'
		    AND conname = 'notification_credentials_instance_id_key'`).Scan(&duplicateConstraint); err != nil {
		t.Fatalf("read instance_id unique constraint: %v", err)
	}
	if duplicateConstraint != "notification_credentials_instance_id_key" {
		t.Errorf("unique constraint = %q, want notification_credentials_instance_id_key", duplicateConstraint)
	}

	ran, err = Up(ctx, pool)
	if err != nil {
		t.Fatalf("second Up() returned an error: %v", err)
	}
	if len(ran) != 0 {
		t.Errorf("second Up() ran %v, want no migrations", ran)
	}
}

func TestInstanceIDMigrationFailureRollsBack(t *testing.T) {
	pool := instanceIDTestPool(t)
	ctx := t.Context()
	applyInstanceIDLegacyMigrations(ctx, t, pool)
	seedInstanceIDLegacyRows(ctx, t, pool)

	// Force the backfill UPDATE to fail after the ADD COLUMN. A trigger raises
	// an exception before the row is updated, so the whole migration rolls back.
	if _, err := pool.Exec(ctx,
		`CREATE FUNCTION instance_id_fail_backfill() RETURNS trigger LANGUAGE plpgsql AS $$
		   BEGIN RAISE EXCEPTION 'forced backfill failure'; END;
		 $$`); err != nil {
		t.Fatalf("create failing function: %v", err)
	}
	if _, err := pool.Exec(ctx,
		`CREATE TRIGGER instance_id_fail_backfill BEFORE UPDATE ON notification_credentials
		   FOR EACH ROW EXECUTE FUNCTION instance_id_fail_backfill()`); err != nil {
		t.Fatalf("create failing trigger: %v", err)
	}

	ran, err := Up(ctx, pool)
	if err == nil {
		t.Fatal("Up() returned nil, want forced backfill failure")
	}
	if len(ran) != 0 {
		t.Errorf("Up() ran %v before failing, want no completed migrations", ran)
	}

	// The forced 0013 failure must stop Up() before 0014 is attempted: 0014 is
	// absent from the returned set and from schema_migrations.
	for _, name := range ran {
		if name == notificationQueueRecoveryAttemptsMigration {
			t.Errorf("Up() ran %s after the forced 0013 failure, want it to stop before 0014", name)
		}
	}
	var recoveryRecorded bool
	if err := pool.QueryRow(ctx,
		`SELECT EXISTS (SELECT 1 FROM schema_migrations WHERE name = $1)`,
		notificationQueueRecoveryAttemptsMigration).Scan(&recoveryRecorded); err != nil {
		t.Fatalf("check schema_migrations for 0014: %v", err)
	}
	if recoveryRecorded {
		t.Error("0014 was recorded in schema_migrations despite the forced 0013 failure")
	}

	var columnExists bool
	if err := pool.QueryRow(ctx,
		`SELECT EXISTS (SELECT 1 FROM information_schema.columns
		                   WHERE table_schema = $1 AND table_name = 'notification_credentials'
		                     AND column_name = 'instance_id')`,
		instanceIDTestSchema).Scan(&columnExists); err != nil {
		t.Fatalf("check instance_id column: %v", err)
	}
	if columnExists {
		t.Error("failed migration left instance_id column behind")
	}
	var recorded bool
	if err := pool.QueryRow(ctx,
		`SELECT EXISTS (SELECT 1 FROM schema_migrations WHERE name = $1)`,
		notificationCredentialInstanceIDsMigration).Scan(&recorded); err != nil {
		t.Fatalf("check schema_migrations: %v", err)
	}
	if recorded {
		t.Error("failed migration left 0013 bookkeeping behind")
	}
}
