package migrations

import (
	"errors"
	"strings"
	"testing"
)

// The tests in this file need no database. The ones that do live in
// runner_integration_test.go behind the `integration` build tag.

func TestNamesAreEmbeddedAndOrdered(t *testing.T) {
	names, err := Names()
	if err != nil {
		t.Fatalf("Names() returned an error: %v", err)
	}
	if len(names) == 0 {
		t.Fatal("Names() found no migrations, want at least the baseline")
	}
	if names[0] != "0001_init.sql" {
		t.Errorf("first migration = %q, want 0001_init.sql", names[0])
	}

	for _, name := range names {
		if !migrationName.MatchString(name) {
			t.Errorf("migration %q does not match the required NNNN_name.sql pattern", name)
		}
	}
	for i := 1; i < len(names); i++ {
		if names[i-1] >= names[i] {
			t.Fatalf("Names() is not in ascending order: %v", names)
		}
	}
}

func TestAllCarriesSQL(t *testing.T) {
	all, err := All()
	if err != nil {
		t.Fatalf("All() returned an error: %v", err)
	}
	if len(all) == 0 {
		t.Fatal("All() returned no migrations")
	}
	for _, m := range all {
		if strings.TrimSpace(m.SQL) == "" {
			t.Errorf("migration %s has empty SQL", m.Name)
		}
	}
}

func TestReadRejectsUnknownOrMalformedNames(t *testing.T) {
	tests := []struct {
		name string
		file string
	}{
		{"not embedded", "9999_nope.sql"},
		{"no sequence", "init.sql"},
		{"two digit sequence", "1_init.sql"},
		{"uppercase name", "0001_Init.sql"},
		{"wrong extension", "0001_init.txt"},
		{"path escape", "../0001_init.sql"},
		{"empty", ""},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Read(tc.file); err == nil {
				t.Errorf("Read(%q) returned no error, want one", tc.file)
			}
		})
	}
}

func TestReadBaseline(t *testing.T) {
	sql, err := Read("0001_init.sql")
	if err != nil {
		t.Fatalf("Read() returned an error: %v", err)
	}

	// The baseline creates the concepts pairing needs and nothing more. If one
	// of these disappears, the pairing card's first query fails at runtime.
	for _, want := range []string{
		"CREATE TABLE IF NOT EXISTS devices",
		"CREATE TABLE IF NOT EXISTS pairing_codes",
		"CREATE TABLE IF NOT EXISTS schema_migrations",
		"token_hash",
		"revoked_at",
		"expires_at",
		"consumed_at",
	} {
		if !strings.Contains(sql, want) {
			t.Errorf("baseline migration is missing %q", want)
		}
	}

	// Schema only: no seeded rows, no feature behaviour smuggled in.
	lower := strings.ToLower(sql)
	for _, unwanted := range []string{"insert into devices", "insert into pairing_codes", "drop table"} {
		if strings.Contains(lower, unwanted) {
			t.Errorf("baseline migration contains %q, want schema only", unwanted)
		}
	}
}

func TestPending(t *testing.T) {
	full := []string{"0001_init.sql", "0002_devices.sql", "0003_notify.sql"}

	tests := []struct {
		name    string
		all     []string
		applied []string
		want    []string
	}{
		{"nothing applied yet", full, nil, full},
		{"first applied", full, []string{"0001_init.sql"}, []string{"0002_devices.sql", "0003_notify.sql"}},
		{"all applied", full, full, nil},
		{"applied out of order", full, []string{"0003_notify.sql", "0001_init.sql"}, []string{"0002_devices.sql"}},
		{"unknown applied name is ignored", full, []string{"9999_ghost.sql"}, full},
		{"no migrations at all", nil, nil, nil},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := Pending(tc.all, tc.applied)
			if len(got) != len(tc.want) {
				t.Fatalf("Pending(%v, %v) = %v, want %v", tc.all, tc.applied, got, tc.want)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Fatalf("Pending(%v, %v) = %v, want %v", tc.all, tc.applied, got, tc.want)
				}
			}
			for i := 1; i < len(got); i++ {
				if got[i-1] >= got[i] {
					t.Errorf("Pending() is not filename-ordered: %v", got)
				}
			}
		})
	}
}

func TestPendingIsIdempotent(t *testing.T) {
	// Up runs on every boot, so a second Pending with the first run's output
	// folded into applied must be empty. This is the property that makes
	// "run migrations at startup" safe.
	all, err := Names()
	if err != nil {
		t.Fatalf("Names() returned an error: %v", err)
	}

	first := Pending(all, nil)
	if len(first) == 0 {
		t.Fatal("Pending() with nothing applied returned nothing, want every migration")
	}

	second := Pending(all, append([]string{}, first...))
	if len(second) != 0 {
		t.Errorf("Pending() after applying everything = %v, want empty", second)
	}
}

const provisioningMigration = "0004_users_provisioning_and_sessions.sql"

func TestProvisioningMigrationIsDiscovered(t *testing.T) {
	// The migration must be picked up by the embed + regex filter, not merely
	// present on disk: a file that Names() skips is a file Up() never applies,
	// and a fresh database would then have no scoped subject key at all.
	names, err := Names()
	if err != nil {
		t.Fatalf("Names() returned an error: %v", err)
	}
	found := false
	for _, name := range names {
		if name == provisioningMigration {
			found = true
		}
	}
	if !found {
		t.Fatalf("Names() = %v, want it to include %s", names, provisioningMigration)
	}

	if len(names) != 6 {
		t.Errorf("Names() has %d migrations (%v), want 6 — the schema is 0001..0006, and a "+
			"file that is not in that run means a card landed out of order. Six is the "+
			"expected count, not an anomaly: 0006_settings_sync.sql is the sixth file and "+
			"the assertion moves with every card that adds a migration", len(names), names)
	}
}

func TestReadProvisioningMigration(t *testing.T) {
	sql, err := Read(provisioningMigration)
	if err != nil {
		t.Fatalf("Read(%s) returned an error: %v", provisioningMigration, err)
	}

	// Each of these is a separate failure with a different blast radius, which is
	// why they are listed rather than folded into one "contains DDL" check.
	for _, want := range []struct {
		what, needle string
	}{
		{"the configured namespace label column", "oidc_issuer_label"},
		{"the label is NOT NULL, because a nullable column does not dedupe in a unique index", "NOT NULL DEFAULT ''"},
		{"the raw iss claim, kept for audit", "oidc_issuer"},
		{"the bare-subject constraint 0002 created", "DROP CONSTRAINT IF EXISTS users_oidc_subject_key"},
		{"the replacement composite key", "users_subject_idx"},
		{"the key covers label then subject", "(oidc_issuer_label, oidc_subject)"},
		{"the sessions table", "CREATE TABLE IF NOT EXISTS sessions"},
		{"the session id is stored hashed, never in the clear", "id_hash"},
		{"a session for a deleted user does not outlive them", "ON DELETE CASCADE"},
		{"the expiry sweep's index", "sessions_expiry_idx"},
	} {
		if !strings.Contains(sql, want.needle) {
			t.Errorf("%s is missing %s: %q", provisioningMigration, want.what, want.needle)
		}
	}

	// THE ONE THAT CANNOT BE GOT WRONG. The replacement key is inferred by
	// `ON CONFLICT (oidc_issuer_label, oidc_subject)`, and PostgreSQL infers a
	// PARTIAL index only when the query's WHERE clause implies the index's —
	// which the store's upsert has no reason to spell. A `WHERE oidc_issuer_label
	// IS NOT NULL` here is not redundant with NOT NULL, it is a query that fails
	// at runtime with "no unique or exclusion constraint matching" instead of
	// deduping. Grep the statement rather than the file: the index is the only
	// place a WHERE could hide.
	idx := strings.Index(sql, "CREATE UNIQUE INDEX IF NOT EXISTS users_subject_idx")
	if idx < 0 {
		t.Fatalf("%s has no `CREATE UNIQUE INDEX IF NOT EXISTS users_subject_idx`, "+
			"so ON CONFLICT (oidc_issuer_label, oidc_subject) has nothing to infer",
			provisioningMigration)
	}
	stmt := sql[idx:]
	if end := strings.Index(stmt, ";"); end >= 0 {
		stmt = stmt[:end]
	}
	if strings.Contains(stmt, "WHERE") {
		t.Errorf("the users_subject_idx index is partial:\n%s\n\nA partial unique index is "+
			"not inferable by ON CONFLICT, so this is a runtime failure, not a redundancy", stmt)
	}
}

func TestProvisioningMigrationDoesNotWidenTheBaseline(t *testing.T) {
	// 0001 is pinned and 0002 is already applied on deployed databases, so this
	// migration may reshape `users` but must not rewrite either file. The
	// constraint removal belongs HERE, which is what makes these two assertions
	// the other half of TestReadProvisioningMigration's DROP CONSTRAINT check.
	for name, forbidden := range map[string][]string{
		"0001_init.sql":            {"oidc_issuer_label", "sessions"},
		"0002_users_and_owner.sql": {"oidc_issuer_label", "users_subject_idx", "DROP CONSTRAINT"},
	} {
		sql, err := Read(name)
		if err != nil {
			t.Fatalf("Read(%s) returned an error: %v", name, err)
		}
		for _, needle := range forbidden {
			if strings.Contains(sql, needle) {
				t.Errorf("%s was widened with %q; the scoped key belongs in %s alone",
					name, needle, provisioningMigration)
			}
		}
	}

	// The bare UNIQUE stays exactly where 0002 put it — as inline `UNIQUE` on the
	// column — and is removed by 0004 rather than being edited out here.
	baseline, err := Read("0002_users_and_owner.sql")
	if err != nil {
		t.Fatalf("Read(0002_users_and_owner.sql) returned an error: %v", err)
	}
	if !strings.Contains(baseline, "oidc_subject  text        NOT NULL UNIQUE") {
		t.Error("0002_users_and_owner.sql no longer declares `oidc_subject ... NOT NULL UNIQUE` " +
			"in place; 0004 drops the constraint that declaration creates, so editing it here " +
			"silently strands that DROP")
	}
}

func TestProvisioningMigrationReshapesUsersBeforeSessionsReferencesIt(t *testing.T) {
	// PostgreSQL resolves a REFERENCES target at statement time, so an ordering
	// slip here fails the whole file on a FRESH database with 42P01 rather than
	// on a live one that already has both tables. Same class of mistake 0002's
	// header warns about, so it gets a test rather than a comment.
	sql, err := Read(provisioningMigration)
	if err != nil {
		t.Fatalf("Read(%s) returned an error: %v", provisioningMigration, err)
	}

	order := []struct{ what, needle string }{
		{"the label column", "ADD COLUMN IF NOT EXISTS oidc_issuer_label"},
		{"the bare-subject constraint drop", "DROP CONSTRAINT IF EXISTS users_oidc_subject_key"},
		{"the composite unique index", "CREATE UNIQUE INDEX IF NOT EXISTS users_subject_idx"},
		{"the sessions table", "CREATE TABLE IF NOT EXISTS sessions"},
	}
	prev := -1
	for _, step := range order {
		at := strings.Index(sql, step.needle)
		if at < 0 {
			t.Fatalf("%s is missing %s: %q", provisioningMigration, step.what, step.needle)
		}
		if at < prev {
			t.Errorf("%s places %s (%q) before %s; `sessions.user_id` references "+
				"`users (id)`, and an ALTER naming a table or constraint that is not "+
				"ready fails on a fresh database",
				provisioningMigration, step.what, step.needle, order[0].what)
		}
		prev = at
	}
}

func TestProvisioningMigrationKeepsItsRationale(t *testing.T) {
	// This file is mostly rationale comments and the DDL comes last, in the house
	// style 0002 and 0003 set. The comments are not decoration: the irreversible
	// statement is a constraint drop with no rollback, and three of the decisions
	// below look like mistakes unless the reason is on the page.
	sql, err := Read(provisioningMigration)
	if err != nil {
		t.Fatalf("Read(%s) returned an error: %v", provisioningMigration, err)
	}
	for _, want := range []string{
		// Why NOT NULL is load-bearing rather than tidiness.
		"NULLs",
		// The divergence from the research, which keyed on the raw iss claim.
		"iss",
		// Why the two-phase dance 0002 describes does not apply to this constraint
		// class, and why doing the retrofit now is free.
		"NOT VALID",
		// Why CASCADE here and SET NULL on the two owner columns is deliberate.
		"SET NULL",
		// Why the hash is described as a construction and not as a call: internal
		// /store must never import internal/auth.
		"hashToken",
	} {
		if !strings.Contains(sql, want) {
			t.Errorf("%s does not record %q, which a reader needs in order not to "+
				"\"simplify\" the schema the wrong way", provisioningMigration, want)
		}
	}
}

func TestDownIsExplicitlyUnsupported(t *testing.T) {
	// The runner must refuse rather than pretend: a silently successful
	// "migrate-down" would be worse than an error, because an operator would
	// believe the schema had reverted.
	if err := Down(t.Context(), nil); err == nil {
		t.Fatal("Down() returned nil, want DownUnsupported")
	} else if !errors.Is(err, DownUnsupported) {
		t.Errorf("Down() = %v, want DownUnsupported", err)
	}
	if !strings.Contains(DownUnsupported.Error(), "ARCHITECTURE.md") {
		t.Errorf("DownUnsupported = %q, want it to point at the documentation", DownUnsupported)
	}
}

func TestStatusString(t *testing.T) {
	s := Status{Applied: []string{"0001_init.sql"}, Pending: []string{"0002_x.sql", "0003_y.sql"}}
	got := s.String()
	for _, want := range []string{"1 applied", "2 pending", "0002_x.sql", "0003_y.sql"} {
		if !strings.Contains(got, want) {
			t.Errorf("Status.String() = %q, want it to contain %q", got, want)
		}
	}

	empty := Status{}.String()
	if !strings.Contains(empty, "0 applied") || !strings.Contains(empty, "0 pending") {
		t.Errorf("empty Status.String() = %q, want zero counts", empty)
	}
}

func TestMigrationNamePattern(t *testing.T) {
	tests := []struct {
		name string
		file string
		want bool
	}{
		{"baseline", "0001_init.sql", true},
		{"users and owner columns", "0002_users_and_owner.sql", true},
		{"provisioning and sessions", "0004_users_provisioning_and_sessions.sql", true},
		{"later", "0042_settings_sync.sql", true},
		{"digits in name", "0003_add_idx2.sql", true},
		{"too short", "1_init.sql", false},
		{"no underscore", "0001init.sql", false},
		{"uppercase", "0001_INIT.sql", false},
		{"hyphen", "0001_init-x.sql", false},
		{"go file", "runner.go", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := migrationName.MatchString(tc.file); got != tc.want {
				t.Errorf("migrationName.MatchString(%q) = %v, want %v", tc.file, got, tc.want)
			}
		})
	}
}

// settingsSyncMigration is the file 0006 adds. It is named rather than discovered here for
// the same reason TestReadProvisioningMigration names its own: these assertions are about
// WHAT THIS FILE DECLARES, and the scope-shaped ones — a column that must not be added, a
// dimension that must stay on one table — are where migrations_scope_test.go enumerates
// Names() instead, because a test that reads one named file cannot see the next card's.
const settingsSyncMigration = "0006_settings_sync.sql"

func TestReadSettingsSyncMigration(t *testing.T) {
	sql, err := Read(settingsSyncMigration)
	if err != nil {
		t.Fatalf("Read(%s) returned an error: %v", settingsSyncMigration, err)
	}

	// Each of these is a separate failure with a different blast radius, which is why they
	// are listed rather than folded into one "contains DDL" check. The two column-shape
	// needles carry their internal spacing on purpose: `jsonb       NOT NULL` and
	// `bigint      NOT NULL DEFAULT 0` are the DDL's own alignment, so reflowing the
	// CREATE TABLE block fails here rather than silently.
	for _, want := range []struct {
		what, needle string
	}{
		{"the table, created additively so a re-run applies nothing", "CREATE TABLE IF NOT EXISTS user_settings"},
		{"the owner is the key, so one document per user is the whole shape", "PRIMARY KEY"},
		{"the owner is the users row, not a free-text id", "REFERENCES users (id)"},
		{"settings for a deleted user do not outlive them", "ON DELETE CASCADE"},
		{"the blob cannot be NULL, because jsonb_set on NULL discards the write and reports UPDATE 1", "jsonb       NOT NULL"},
		{"version 0 means \"never written\", which is what a CAS compares against", "bigint      NOT NULL DEFAULT 0"},
		{"the row's own timestamp, whose default is known truth on a row the first push creates", "timestamptz NOT NULL DEFAULT now()"},
	} {
		if !strings.Contains(sql, want.needle) {
			t.Errorf("%s is missing %s: %q", settingsSyncMigration, want.what, want.needle)
		}
	}

	// THE FORBIDDEN SET, AND THE REASONS ARE NOT SYMMETRIC.
	//
	// "FOR UPDATE" is the retired concurrency instinct, and this table is the place it
	// would come back: a push that reads the version and then writes it looks exactly like
	// a read-modify-write. It is not one — the CAS is `UPDATE ... WHERE user_id = $1 AND
	// version = $2`, where zero rows is the loss signal and PostgreSQL re-evaluates the
	// WHERE clause against the newest committed tuple version (EvalPlanQual), the argument
	// store_pairing.go already makes about claimSQL. A row lock held across a device's
	// network latency is the objection lever already levels at caching and at SERIALIZABLE.
	//
	// "DROP TABLE" is the no-down-migration footer made executable: migrations.Down returns
	// DownUnsupported, so a drop here would be a table lever cannot take back, and the
	// reset path is a DELETE, not DDL.
	//
	// "ADD COLUMN" is the shape guard. This file's subject is a NEW TABLE, and a migration
	// that grows one instead widens a file another card owns — ARCHITECTURE.md, "Do not
	// widen a file for a new feature" — and would also put a second scope-column candidate
	// in the tree, which migrations_scope_test.go counts across every embedded migration
	// and pins to 0005_devices_scope.sql alone.
	//
	// "DEFAULT 'lever:device'" is 0005's constant. `devices.scope` is ADR 0005's credential
	// permission and its default is byte-identical to auth.ScopeDevice and to store's
	// defaultDeviceScope; a second copy of that string under a settings table is a second
	// spelling of a constant three packages share, which is the drift ADR 0005's
	// constant-duplication bullet exists to prevent. It is also, structurally, the `scope`
	// column this file must not have.
	for _, unwanted := range []string{
		"FOR UPDATE",
		"DROP TABLE",
		"ADD COLUMN",
		"DEFAULT 'lever:device'",
	} {
		if strings.Contains(sql, unwanted) {
			t.Errorf("%s contains %q, which the design rejects; see the comment above the "+
				"forbidden set for the reason each one fails:\n%s",
				settingsSyncMigration, unwanted, sql)
		}
	}
}
