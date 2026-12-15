//go:build integration

package migrations

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// 0010_control_commands.sql's cascade proof against a LIVE catalog, and the reason
// it is a live catalog rather than a text assertion is runner_integration_test.go's
// TestUserSettingsCascadeWithTheOwnerUser's own doc: a cascade is "the one decision
// in that file a comment cannot prove". The .sql says CASCADE three times; only a
// real DELETE shows what the server does with it.
//
// The testPool helper and the LEVER_DATABASE_URL skip guard are
// runner_integration_test.go's — the same file the cascade precedent lives in, so
// the helper is already in scope and is not redeclared here. These tests need a
// real PostgreSQL and skip when LEVER_DATABASE_URL is unset, so plain
// `go test ./...` stays green with no database running. Run them with:
//
//	make test-integration
//
// THREE ARMS AND ONE DELETE PER ARM. The ledger's three foreign keys are
// user_id -> users, target_id -> devices and controller_id -> devices, and each
// arm deletes the parent and counts the orphan: the user arm proves the ledger
// does not outlive the human it audits for, and the two device arms prove a
// command whose target or controller was retired does not survive the device.
//
// THE DEVICE ARMS ALSO PROVE THE ASYMMETRY, and that is the half a cascade test
// usually misses: deleting a USER must take the ledger rows with it AND leave the
// device rows standing, unowned — devices.user_id is ON DELETE SET NULL
// (0002_users_and_owner.sql), so a cascade that took the devices with it would be
// a second, undocumented deletion path. TestControlCommandsCascadeWithTheOwnerUser
// asserts both halves on the one DELETE, the same one-DELETE-two-halves technique
// TestUserSettingsCascadeWithTheOwnerUser uses for settings-versus-devices.

// controlFixture is one user-plus-two-devices world the cascade tests insert into,
// with the three ids the ledger row needs. It is a struct rather than three loose
// constants because the two device arms delete ONE device at a time and the
// assertions differ per arm.
type controlFixture struct {
	// user is the owning human, and the two devices are hers: 0002's devices.user_id
	// is ON DELETE SET NULL, so a device with no owner is a device that never paired.
	user string
	// target is the device the command is addressed to.
	target string
	// controller is the device that issued it.
	controller string
	// command is the ledger row's idempotency key.
	command string
}

// seedControlFixture inserts one user, two devices and one command row, and
// returns the ids. It fails the test rather than skipping on an error: a fixture
// that cannot be inserted is a schema regression, not a database being unavailable.
func seedControlFixture(ctx context.Context, t *testing.T, pool *pgxpool.Pool, suffix string) controlFixture {
	t.Helper()

	fx := controlFixture{
		user:       "user-cascade-probe-" + suffix,
		target:     "device-target-probe-" + suffix,
		controller: "device-controller-probe-" + suffix,
		command:    "cmd-cascade-probe-" + suffix,
	}

	// ON CONFLICT DO NOTHING is the shape the store's own integration fixtures use,
	// so a second run against a database another test left behind is not a failure
	// here. The users row needs oidc_subject (0004's key); the devices need name and
	// token_hash (0001), and scope is 0005's defaulted column so it is not named.
	if _, err := pool.Exec(ctx,
		`INSERT INTO users (id, oidc_subject) VALUES ($1, $2) ON CONFLICT DO NOTHING`,
		fx.user, fx.user+"-subject",
	); err != nil {
		t.Fatalf("insert the probe user: %v", err)
	}
	for _, device := range []string{fx.target, fx.controller} {
		if _, err := pool.Exec(ctx,
			`INSERT INTO devices (id, name, token_hash, user_id) VALUES ($1, $2, $3, $4)`,
			device, "cascade probe "+device, "cascade-probe-token-hash-"+device, fx.user,
		); err != nil {
			t.Fatalf("insert the probe device %s: %v", device, err)
		}
	}
	if _, err := pool.Exec(ctx,
		`INSERT INTO control_commands
		     (command_id, user_id, target_id, controller_id, verb)
		     VALUES ($1, $2, $3, $4, $5)`,
		fx.command, fx.user, fx.target, fx.controller, "status",
	); err != nil {
		t.Fatalf("insert the probe command: %v", err)
	}
	return fx
}

// countControlCommands returns how many ledger rows carry the given key.
func countControlCommands(ctx context.Context, t *testing.T, pool *pgxpool.Pool, commandID string) int {
	t.Helper()

	var count int
	if err := pool.QueryRow(ctx,
		`SELECT count(*) FROM control_commands WHERE command_id = $1`, commandID,
	).Scan(&count); err != nil {
		t.Fatalf("count the probe command rows: %v", err)
	}
	return count
}

// TestControlCommandsCascadeWithTheOwnerUser proves the user_id arm of
// 0010_control_commands.sql against a live catalog: deleting the human removes
// their command rows, and the device rows SURVIVE the same DELETE, unowned.
//
// The second half is the asymmetry 0006_settings_sync.sql section 2 states and
// TestUserSettingsCascadeWithTheOwnerUser proves for settings: devices.user_id is
// ON DELETE SET NULL, so "no owner" is a COLUMN VALUE for a device and the ABSENCE
// OF THE ROW for the ledger. A cascade that took the devices with it would be a
// second, undocumented deletion path, and the row count below is what would catch
// it.
func TestControlCommandsCascadeWithTheOwnerUser(t *testing.T) {
	pool := testPool(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	if _, err := Up(ctx, pool); err != nil {
		t.Fatalf("Up() returned an error: %v", err)
	}

	fx := seedControlFixture(ctx, t, pool, "user")
	if got := countControlCommands(ctx, t, pool, fx.command); got != 1 {
		t.Fatalf("the probe command has %d rows before the DELETE, want 1: the fixture did "+
			"not insert, so the cascade assertions below would prove nothing", got)
	}

	if _, err := pool.Exec(ctx, `DELETE FROM users WHERE id = $1`, fx.user); err != nil {
		t.Fatalf("delete the probe user: %v", err)
	}

	// The ledger row is gone with its owner: a command for a deleted human
	// authenticates nobody and audits nobody, so it must not survive them.
	if got := countControlCommands(ctx, t, pool, fx.command); got != 0 {
		t.Errorf("%d control_commands rows survived the deletion of their user, want 0: "+
			"0010's user_id ON DELETE CASCADE is what makes a command for a human who no "+
			"longer exists go away with them", got)
	}

	// AND THE DEVICES SURVIVE THE SAME DELETE THE LEDGER ROWS DID NOT, which is the
	// asymmetry stated rather than assumed: both rows are still there AND their
	// owner column is now NULL, which is what SET NULL means — two different
	// answers to one deletion, on the one row that was deleted.
	var deviceRows, unowned int
	if err := pool.QueryRow(ctx,
		`SELECT count(*), count(*) FILTER (WHERE user_id IS NULL) FROM devices
		  WHERE id = ANY($1)`,
		[]string{fx.target, fx.controller},
	).Scan(&deviceRows, &unowned); err != nil {
		t.Fatalf("count the probe device rows: %v", err)
	}
	if deviceRows != 2 {
		t.Errorf("%d probe device rows survived their owner's deletion, want 2: "+
			"devices.user_id is ON DELETE SET NULL, so the devices keep their rows and "+
			"become unowned — a cascade that took them would be a second, undocumented "+
			"deletion path", deviceRows)
	}
	if unowned != 2 {
		t.Errorf("%d probe devices have a non-NULL user_id after their owner was deleted, "+
			"want 2: they keep their rows as unowned devices, which 0002_users_and_owner.sql "+
			"records as the only choice that keeps a claim working", unowned)
	}
}

// TestControlCommandsCascadeWithTheTargetDevice proves the target_id arm: deleting
// the device the command is addressed to removes the command. A command with no
// target is a fact about a machine that no longer exists, and the ledger's row is
// meaningless without it — the test 0004_users_and_owner.sql states.
func TestControlCommandsCascadeWithTheTargetDevice(t *testing.T) {
	pool := testPool(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	if _, err := Up(ctx, pool); err != nil {
		t.Fatalf("Up() returned an error: %v", err)
	}

	fx := seedControlFixture(ctx, t, pool, "target")
	if got := countControlCommands(ctx, t, pool, fx.command); got != 1 {
		t.Fatalf("the probe command has %d rows before the DELETE, want 1", got)
	}

	if _, err := pool.Exec(ctx, `DELETE FROM devices WHERE id = $1`, fx.target); err != nil {
		t.Fatalf("delete the probe target device: %v", err)
	}

	if got := countControlCommands(ctx, t, pool, fx.command); got != 0 {
		t.Errorf("%d control_commands rows survived the deletion of their TARGET device, "+
			"want 0: 0010's target_id ON DELETE CASCADE is what makes a command for a device "+
			"that no longer exists go away with it", got)
	}

	// AND THE OTHER TWO ROWS SURVIVE: the controller device and the user are not the
	// target, so a cascade that took the whole ledger with one device would be a
	// broader deletion than the schema declares. Each is counted separately below —
	// the ledger row's disappearance is the target arm's whole assertion, and these
	// two prove the deletion did not reach further than the schema declares.
	var controllerRows int
	if err := pool.QueryRow(ctx,
		`SELECT count(*) FROM devices WHERE id = $1`, fx.controller,
	).Scan(&controllerRows); err != nil {
		t.Fatalf("count the probe controller device: %v", err)
	}
	if controllerRows != 1 {
		t.Errorf("the probe controller device has %d rows after the TARGET device was "+
			"deleted, want 1: only the target_id arm cascades, and a device deletion must "+
			"not take the ledger's other references with it", controllerRows)
	}
	var userRows int
	if err := pool.QueryRow(ctx,
		`SELECT count(*) FROM users WHERE id = $1`, fx.user,
	).Scan(&userRows); err != nil {
		t.Fatalf("count the probe user: %v", err)
	}
	if userRows != 1 {
		t.Errorf("the probe user has %d rows after a device was deleted, want 1: a device's "+
			"deletion cascades INTO the ledger, never out to the human", userRows)
	}
}

// TestControlCommandsCascadeWithTheControllerDevice proves the controller_id arm:
// deleting the device that ISSUED the command removes it. The controller's
// authority is bounded by its connection, and when the device is gone the record of
// whose authority it was is unresolvable — the same test 0004 states, applied to
// the third foreign key.
func TestControlCommandsCascadeWithTheControllerDevice(t *testing.T) {
	pool := testPool(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	if _, err := Up(ctx, pool); err != nil {
		t.Fatalf("Up() returned an error: %v", err)
	}

	fx := seedControlFixture(ctx, t, pool, "controller")
	if got := countControlCommands(ctx, t, pool, fx.command); got != 1 {
		t.Fatalf("the probe command has %d rows before the DELETE, want 1", got)
	}

	if _, err := pool.Exec(ctx, `DELETE FROM devices WHERE id = $1`, fx.controller); err != nil {
		t.Fatalf("delete the probe controller device: %v", err)
	}

	if got := countControlCommands(ctx, t, pool, fx.command); got != 0 {
		t.Errorf("%d control_commands rows survived the deletion of their CONTROLLER "+
			"device, want 0: 0010's controller_id ON DELETE CASCADE is what makes a command "+
			"whose issuer no longer exists go away with it", got)
	}

	// AND THE TARGET DEVICE SURVIVES, for the same reason the target arm proves the
	// controller survives: each arm cascades only into the ledger, and a device
	// deletion must not take the command's other references with it.
	var targetRows int
	if err := pool.QueryRow(ctx,
		`SELECT count(*) FROM devices WHERE id = $1`, fx.target,
	).Scan(&targetRows); err != nil {
		t.Fatalf("count the probe target device: %v", err)
	}
	if targetRows != 1 {
		t.Errorf("the probe target device has %d rows after the CONTROLLER device was "+
			"deleted, want 1: only the controller_id arm cascades", targetRows)
	}
}

// TestControlCommandsIdempotencyKeyIsThePrimaryKey proves the keyed-insert's
// conflict target exists in the LIVE catalog: the primary key is what
// `ON CONFLICT (command_id)` infers, and a second insert of the same key with the
// same content must be refused by the database rather than accepted as a second
// row.
//
// The store's RecordCommand turns that refusal into "return the original row", and
// the behaviour being proved here is the half the server owns: the conflict is the
// PRIMARY KEY, not an index the insert has to name. A duplicate with DIFFERENT
// content is store_control.go's ErrCommandConflict and is not this test's subject —
// the database cannot tell the two apart, and the comparison is Go's.
func TestControlCommandsIdempotencyKeyIsThePrimaryKey(t *testing.T) {
	pool := testPool(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	if _, err := Up(ctx, pool); err != nil {
		t.Fatalf("Up() returned an error: %v", err)
	}

	fx := seedControlFixture(ctx, t, pool, "key")

	// The same key again, with the same content: the database refuses it, because
	// command_id is the primary key and the ledger is keyed rather than queued.
	// This is the DO NOTHING arm's other half — the insert the store runs is the
	// one whose conflict the server resolves.
	_, err := pool.Exec(ctx,
		`INSERT INTO control_commands
		     (command_id, user_id, target_id, controller_id, verb)
		     VALUES ($1, $2, $3, $4, $5)`,
		fx.command, fx.user, fx.target, fx.controller, "status",
	)
	if err == nil {
		t.Fatal("a second insert of the same command_id was ACCEPTED: the ledger is keyed, " +
			"so command_id must be the primary key and a duplicate must be refused — " +
			"RecordCommand's whole retry story rests on the server refusing it")
	}

	// AND THE ROW IS STILL EXACTLY ONE, which is the at-most-once property the key
	// exists for: a refused insert leaves the original row standing rather than
	// half-writing a second one.
	if got := countControlCommands(ctx, t, pool, fx.command); got != 1 {
		t.Errorf("the probe command has %d rows after a refused duplicate, want 1: a keyed "+
			"ledger holds one row per key, and a second row under one key is the "+
			"at-least-once-without-dedupe failure the design refuses", got)
	}
}

// TestControlCommandsTableHasNoPayloadColumnAgainstTheCatalog is the never-store
// rule's LIVE half: the catalog's column list for control_commands is exactly the
// eight columns the ledger declares, so a payload column added by a hand-applied
// DDL or a restored dump shows up here rather than in a review.
//
// The file-text half is TestControlCommandsSQLCarriesNoPayloadColumn in
// 0010_control_commands_test.go; this is the half that reads the server's own
// answer, in the spirit of migrations_scope_test.go's header — a text assertion
// proves what the file DECLARES, and only the catalog proves what the database
// HOLDS.
//
// THE table_schema PREDICATE IS LOAD-BEARING, not a tidiness filter, and CI proved
// it the hard way: without it the query returned every column TWICE (16 rows for
// an 8-column table), because a shared database can hold control_commands in more
// than one schema and information_schema.columns lists each. That is exactly the
// hazard runner.go:153-171 already documents for the existence check — "a run that
// used a different search_path, a restored dump" — and current_schemas(false) is
// the same resolution this test now uses. It failed on CI's database and passed
// against a local one, which is the shape of a bug that only a real catalog shows.
func TestControlCommandsTableHasNoPayloadColumnAgainstTheCatalog(t *testing.T) {
	pool := testPool(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	if _, err := Up(ctx, pool); err != nil {
		t.Fatalf("Up() returned an error: %v", err)
	}

	rows, err := pool.Query(ctx,
		`SELECT column_name FROM information_schema.columns
		  WHERE table_name = 'control_commands'
		    AND table_schema = ANY (current_schemas(false))
		  ORDER BY ordinal_position`,
	)
	if err != nil {
		t.Fatalf("read the control_commands columns: %v", err)
	}
	defer rows.Close()

	want := []string{
		"command_id", "user_id", "target_id", "controller_id", "verb",
		"accepted_at", "delivered_at", "result_code",
	}
	var got []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatalf("scan a column name: %v", err)
		}
		got = append(got, name)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate the column names: %v", err)
	}

	if len(got) != len(want) {
		t.Fatalf("the live catalog declares %d columns for control_commands (%v), want the %d "+
			"of the ledger (%v): a column beyond this set is a payload column, and "+
			"store_control.go's never-store rule forbids prompts, tool arguments, command "+
			"output and raw error text in any of them", len(got), got, len(want), want)
	}
	for i, name := range want {
		if got[i] != name {
			t.Errorf("the live catalog declares %q at position %d, want %q", got[i], i, name)
		}
	}
}
