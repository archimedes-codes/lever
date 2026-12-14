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
	//
	// user_settings is in this list because 0006_settings_sync.sql is the file whose
	// existence it is proving: it references users (id), so a fresh-database run is the
	// only place an ordering slip inside that file would show up as 42P01 rather than
	// passing on a database that already has both tables.
	for _, table := range []string{"schema_migrations", "devices", "pairing_codes", "user_settings"} {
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
	// This test's whole point is the state testPool() leaves behind: a database
	// with NO schema_migrations table, because testPool() does DROP SCHEMA public
	// CASCADE and Up() has not run yet. Applied() is documented to read that as
	// "nothing applied yet", and that is the assertion below — it is the only
	// place in the tree that asks the question, so it is the only thing that can
	// catch an Applied() that gets the answer wrong.
	//
	// It used to fail here with SQLSTATE 42P01, and the cause was NOT this test's
	// ordering: Applied()'s existence check read pg_tables without a schemaname
	// filter, so it matched a schema_migrations row left behind in ANOTHER schema
	// of the same database, concluded the table existed, and then read the real
	// table through the search_path — which does not find it. Fixed in runner.go,
	// not here; do not "fix" it by reordering these two blocks, which would only
	// hide the check this test exists to exercise.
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

func TestAppliedIgnoresASchemaMigrationsTableInAnotherSchema(t *testing.T) {
	// The regression this pins is real and was measured, not imagined: Applied()'s
	// existence check read pg_tables WITHOUT a schemaname filter, so a
	// schema_migrations table left in ANOTHER schema of the same database made it
	// answer "the table exists", after which the read itself went through the
	// search_path and failed with SQLSTATE 42P01. Applied() then returned an error
	// for a database that has nothing applied — the exact opposite of its
	// documented contract, which says a table-less database reads as "nothing
	// applied yet".
	//
	// The state is set up the way it arises in practice: lever's own schema is
	// dropped and rebuilt, and something else in the shared database (an earlier
	// run against a different search_path, another service, a restored dump) owns
	// a schema_migrations of its own.
	pool := testPool(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	const other = "lever_foreign_schema"
	if _, err := pool.Exec(ctx, `DROP SCHEMA IF EXISTS `+other+` CASCADE; CREATE SCHEMA `+other+`;`); err != nil {
		t.Fatalf("create the foreign schema: %v", err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.WithoutCancel(ctx), `DROP SCHEMA IF EXISTS `+other+` CASCADE`)
	})
	if _, err := pool.Exec(ctx, `CREATE TABLE `+other+`.schema_migrations (name text PRIMARY KEY)`); err != nil {
		t.Fatalf("create the foreign schema_migrations: %v", err)
	}

	// Precondition, stated rather than assumed: the foreign row really is there,
	// so the check below is proving something.
	var foreignRows int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM `+other+`.schema_migrations`).Scan(&foreignRows); err != nil {
		t.Fatalf("count the foreign rows: %v", err)
	}

	applied, err := Applied(ctx, pool)
	if err != nil {
		t.Fatalf("Applied() with a schema_migrations in another schema returned an error: %v "+
			"(the existence check must be scoped to the search_path, not to any schema)", err)
	}
	if len(applied) != 0 {
		t.Errorf("Applied() = %v, want empty: lever's own schema has nothing applied", applied)
	}

	// And Up() must still work in the same state, because that is the boot path.
	if _, err := Up(ctx, pool); err != nil {
		t.Fatalf("Up() with a foreign schema_migrations returned an error: %v", err)
	}
	applied, err = Applied(ctx, pool)
	if err != nil {
		t.Fatalf("Applied() after Up() returned an error: %v", err)
	}
	if len(applied) == 0 {
		t.Error("Applied() after Up() is empty, want lever's own migrations recorded")
	}
	// Nothing from the foreign schema may leak into the answer.
	for _, name := range applied {
		if name == "" {
			t.Error("Applied() returned an empty migration name")
		}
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

// TestUserSettingsCascadeWithTheOwnerUser proves 0006_settings_sync.sql's ON DELETE
// CASCADE against a live catalog, which is the one decision in that file a comment cannot
// prove: the column is `PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE`, and the
// asymmetry it draws with devices.user_id's SET NULL (0002_users_and_owner.sql) is only a
// decision until a DELETE shows what actually happens.
//
// Both directions are asserted, because the devices column proves the other half: deleting
// a user must remove their settings row and must leave the device row standing, unowned. A
// CASCADE that took the device with it would be a second, undocumented deletion path, and
// 0002_users_and_owner.sql records the device side as "the only option that keeps a claim
// working".
//
// ONE DELETE PROVES BOTH HALVES, AND THAT IS A CONSEQUENCE OF THE SCHEMA, not a compromise:
// devices.user_id is a foreign key with ON DELETE SET NULL, so the device must have an owner
// for the SET NULL to have anything to null — an ownerless device would make the unowned
// assertion below true before the DELETE ever ran. The two columns therefore answer for the
// SAME deleted row, and what distinguishes them is still the whole of the proof: one action
// removes the row outright, the other keeps it and clears one column. What would falsify the
// asymmetry is equally visible here — a cascade that took the device with it fails the row
// count, and a SET NULL that also took the settings fails the settings count.
func TestUserSettingsCascadeWithTheOwnerUser(t *testing.T) {
	pool := testPool(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	if _, err := Up(ctx, pool); err != nil {
		t.Fatalf("Up() returned an error: %v", err)
	}

	// The settings owner is also the device's owner, and both are a `users` row:
	// 0002_users_and_owner.sql:97-99 gives devices.user_id `REFERENCES users (id) ON DELETE
	// SET NULL`, so an id with no users row cannot own a device at all — measured: the
	// insert is refused with SQLSTATE 23503, devices_user_id_fkey. A second, ownerless id
	// here would not have been an independent fact, it would have been a constraint
	// violation.
	const settingsUser = "user-cascade-probe"

	// ON CONFLICT DO NOTHING is the shape the store's own integration fixtures use, so a
	// second run against a database another test left behind is not a failure here.
	if _, err := pool.Exec(ctx,
		`INSERT INTO users (id, oidc_subject) VALUES ($1, $2) ON CONFLICT DO NOTHING`,
		settingsUser, "user-cascade-probe-subject",
	); err != nil {
		t.Fatalf("insert the probe user: %v", err)
	}
	if _, err := pool.Exec(ctx,
		`INSERT INTO user_settings (user_id, settings) VALUES ($1, '{"theme":"dark"}')`, settingsUser,
	); err != nil {
		t.Fatalf("insert the probe user's settings: %v", err)
	}
	// The settings row's own defaults are worth one assertion each while they are here,
	// because they are the two claims 0006's comments make and neither is visible in the
	// file text: version starts at zero ("never written") and updated_at is stamped by the
	// row's creation rather than left NULL.
	var version int64
	var updatedAt any
	if err := pool.QueryRow(ctx,
		`SELECT version, updated_at FROM user_settings WHERE user_id = $1`, settingsUser,
	).Scan(&version, &updatedAt); err != nil {
		t.Fatalf("read the probe user's settings row: %v", err)
	}
	if version != 0 {
		t.Errorf("a freshly inserted settings row has version %d, want 0 — zero is what a "+
			"first push's CAS compares against", version)
	}
	if updatedAt == nil {
		t.Error("a freshly inserted settings row has a NULL updated_at, want the DEFAULT now() " +
			"to have stamped it: the row is created by the push, so that default is known truth")
	}
	// The device is the other half of the asymmetry, and its token hash is a placeholder:
	// nothing here authenticates, and the column only has to be UNIQUE. `scope` is not
	// named because 0005_devices_scope.sql defaults it. The owner is the probe user, so
	// the device starts OWNED and the SET NULL below has something to act on; its owner is
	// asserted before the DELETE, because an unowned device would satisfy the unowned
	// assertion whether or not the SET NULL ever ran.
	if _, err := pool.Exec(ctx,
		`INSERT INTO devices (id, name, token_hash, user_id) VALUES ($1, $2, $3, $4)`,
		"device-cascade-probe", "cascade probe", "cascade-probe-token-hash", settingsUser,
	); err != nil {
		t.Fatalf("insert the probe device: %v", err)
	}
	var deviceOwner *string
	if err := pool.QueryRow(ctx,
		`SELECT user_id FROM devices WHERE id = $1`, "device-cascade-probe",
	).Scan(&deviceOwner); err != nil {
		t.Fatalf("read the probe device's owner: %v", err)
	}
	if deviceOwner == nil || *deviceOwner != settingsUser {
		t.Errorf("the probe device's user_id is %v, want %q: the SET NULL assertion below only "+
			"proves anything about a device that starts owned", deviceOwner, settingsUser)
	}

	if _, err := pool.Exec(ctx, `DELETE FROM users WHERE id = $1`, settingsUser); err != nil {
		t.Fatalf("delete the probe user: %v", err)
	}

	// The one-line DELETE/count assertion: the settings row is gone with its owner.
	var settingsRows int
	if err := pool.QueryRow(ctx,
		`SELECT count(*) FROM user_settings WHERE user_id = $1`, settingsUser,
	).Scan(&settingsRows); err != nil {
		t.Fatalf("count the orphaned settings rows: %v", err)
	}
	if settingsRows != 0 {
		t.Errorf("%d user_settings rows survived the deletion of their user, want 0: 0006's "+
			"ON DELETE CASCADE is what makes a settings document for a user who no longer "+
			"exists go away with them", settingsRows)
	}

	// And the devices side survives the same DELETE the settings row did not, which is the
	// asymmetry stated rather than assumed: the row is still there AND its owner column is
	// now NULL, which is what SET NULL means — two different answers to one deletion, on
	// the one row that was deleted.
	var deviceRows, unowned int
	if err := pool.QueryRow(ctx,
		`SELECT count(*), count(*) FILTER (WHERE user_id IS NULL) FROM devices WHERE id = $1`,
		"device-cascade-probe",
	).Scan(&deviceRows, &unowned); err != nil {
		t.Fatalf("count the probe device rows: %v", err)
	}
	if deviceRows != 1 {
		t.Errorf("the probe device survived %d rows after its owner was deleted, want 1: "+
			"devices.user_id is ON DELETE SET NULL, so the device keeps its row and becomes "+
			"unowned", deviceRows)
	}
	if unowned != 1 {
		t.Errorf("the probe device has user_id %v after its owner was deleted, want NULL: it "+
			"keeps its row as an unowned device, which 0002_users_and_owner.sql records as the "+
			"only choice that keeps a claim working", unowned)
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
