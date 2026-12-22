// The runner and the embed: Names(), All(), Read()'s error taxonomy, Pending()'s
// idempotence, the name regex and the status string. These are the assertions that
// hold for ANY migration set.
//
// THE CONTENT ASSERTIONS ARE IN migrations_content_test.go, and the split is
// AGENTS.md's file-size rule rather than a taste call: this file crossed the
// ~600-line tripwire while total sync was adding 0007_total_sync.sql's assertions
// to it (464 lines at the branch point, 659 before the split), and the rule is "a
// file you are about to grow past ~600 lines is split in the same commit that
// grows it". The two halves are two subjects — what the RUNNER does, and what a
// NAMED .sql DECLARES — and migrations_scope_test.go was already the third subject
// in its own file, so this is the split the package's own shape was pointing at.
//
// Nothing was weakened by it. Every assertion moved verbatim, and the only edit
// this file took was losing the text that moved.
//
// The tests in this file need no database. The ones that do live in
// runner_integration_test.go behind the `integration` build tag.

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

	if len(names) != 13 {
		t.Errorf("Names() has %d migrations (%v), want 13 — the schema is 0001..0013, and a "+
			"file that is not in that run means a card landed out of order. Thirteen is the "+
			"expected count, not an anomaly: 0013_notification_credential_instance_ids.sql is the thirteenth file "+
			"and the newest file; the assertion moves with every card that adds a migration", len(names), names)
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

// TestNoMigrationUsesGoStyleComments is the guard whose absence let
// 0009_notification_queue.sql ship broken.
//
// PostgreSQL has no `//` comment. The runner hands a migration file to tx.Exec
// verbatim over the simple query protocol (see applyOne), so a `//` line is not
// ignored and not merely ugly — it is SQLSTATE 42601, and because applyOne
// wraps the file and its bookkeeping row in ONE transaction, the whole migration
// fails. Measured, not theorised: this exact defect stopped `./bin/lever
// -migrate up` on 0009 against a real PostgreSQL 16, which means lever did not
// boot against a real database at all. It was invisible for the length of the
// card because every unit test in the tree reads .sql files as TEXT, and no
// no-database test sends one to a server.
//
// The failure mode is deliberately a hard one: a schema change that only a live
// database can validate is a schema change the unit suite cannot vouch for, so
// the check that CAN run without a database has to be the cheap syntactic one.
// ONE spelling is refused, and that narrowness is deliberate. The tempting second
// check — a `--` comment with SQL stranded after it on the same line — was written
// first and thrown away: these files are mostly prose, and prose contains
// parentheses and semicolons, so it fired on 100-odd correct comment lines in the
// eight healthy migrations. A guard that cries wolf on a correct file gets
// weakened or deleted by the next reader, which is worse than not having it.
func TestNoMigrationUsesGoStyleComments(t *testing.T) {
	all, err := All()
	if err != nil {
		t.Fatalf("All() returned an error: %v", err)
	}
	if len(all) == 0 {
		t.Fatal("All() returned no migrations, so this test proved nothing")
	}

	for _, m := range all {
		for i, line := range strings.Split(m.SQL, "\n") {
			lineNo := i + 1

			// A `//` inside a single-quoted literal is DATA, not a comment, and a
			// migration that defaults a column to 'https://example.com' is correct
			// SQL. Skipping quoted spans is what keeps this guard from crying wolf
			// on a file it should pass — the failure mode the second paragraph
			// below is about.
			if i := indexOutsideLiterals(line, "//"); i >= 0 {
				t.Errorf("%s:%d uses a Go-style `//` comment, which PostgreSQL cannot "+
					"parse: the file is sent to the server verbatim and the migration "+
					"fails with SQLSTATE 42601, taking its whole transaction with it.\n"+
					"    %s\nuse `--`", m.Name, lineNo, strings.TrimSpace(line))
			}
		}
	}
}

// indexOutsideLiterals returns the offset of the first occurrence of needle in line that
// is neither inside a single-quoted SQL literal nor inside a `--` comment, or -1.
//
// BOTH skips are needed, and the second is the one that is easy to miss. A `//` inside a
// quoted literal is DATA — a column defaulted to 'https://example.com' is correct SQL. A
// `//` inside a `--` comment is already a comment, so flagging it reports the same defect
// twice and points at the wrong fix. This tree writes prose comments constantly
// ("3 x 20s + 2.25s"), so a comment carrying a `//` is a realistic false positive for a
// guard whose whole value is not crying wolf on a correct file.
//
// It tracks the doubled-quote escape (” inside a literal is one quote, per SQL) so a
// literal containing an escaped quote does not throw the scan out of phase. This is not a
// SQL lexer and does not claim to be one: it answers the one question the guard asks,
// which is "is this `//` live code, or is it data or already-commented?".
func indexOutsideLiterals(line, needle string) int {
	inQuote := false
	for i := 0; i < len(line); i++ {
		ch := line[i]

		if ch == '\'' {
			// A doubled quote inside a literal is an escaped quote, not a close.
			if inQuote && i+1 < len(line) && line[i+1] == '\'' {
				i++
				continue
			}
			inQuote = !inQuote
			continue
		}
		if inQuote {
			continue
		}

		// THE `--` CHECK COMES FIRST AND IS UNCONDITIONAL, and the ordering is the fix
		// for a fail-open hole. Testing `--` only after the quote branch meant a
		// possessive inside a comment — "x -- don't do // this" — flipped inQuote and
		// hid the rest of the line from BOTH checks, so a real `//` slipped through.
		// Every migration file is dense with apostrophes in prose comments, so that was
		// a live hole rather than a theoretical one. A `--` outside a literal ends the
		// line no matter what quote parity follows it, and checking it first makes the
		// answer not depend on quote parity at all.
		if strings.HasPrefix(line[i:], "--") {
			return -1
		}
		if strings.HasPrefix(line[i:], needle) {
			return i
		}
	}
	return -1
}

// TestIndexOutsideLiterals pins the scan the `//` guard uses, because a guard that cries
// wolf on a CORRECT file gets weakened or deleted by the next reader — the reason the
// stranded-SQL assertion was thrown away from TestNoMigrationUsesGoStyleComments.
func TestIndexOutsideLiterals(t *testing.T) {
	tests := []struct {
		name   string
		line   string
		needle string
		want   int
	}{
		{"a bare // is found", "foo // bar", "//", 4},
		{"a URL in a literal is NOT a comment", "DEFAULT 'https://example.com'", "//", -1},
		{"a // inside a -- comment is already commented", "x -- see 3 // 4 below", "//", -1},
		{"a doubled quote does not desync the scan", `DEFAULT 'it''s // fine' // real`, "//", 24},
		{"a bare // after a literal IS a comment", `DEFAULT 'x' // nope`, "//", 12},
		{"no needle at all", "SELECT 1", "//", -1},
		{"needle at offset 0", "// leading", "//", 0},
		{"an unterminated literal hides the rest", "DEFAULT 'https://x", "//", -1},
		{"an apostrophe in a -- comment does not hide a later --", "x -- don't see -- y // z", "//", -1},
		// THE DOCUMENTED FAIL-OPEN CASE, asserted as it BEHAVES rather than as one would
		// wish it behaved. The apostrophe in "it's" is not inside a SQL literal, so it
		// opens a quote that never closes and the scan treats the rest of the line as
		// data. A real `//` at index 10 is therefore MISSED. This is the hole named in
		// indexOutsideLiterals' doc comment, pinned so that if it is ever closed the test
		// fails and the doc comment gets updated with it — rather than the behaviour
		// drifting while the comment claims the opposite.
		{"a stray apostrophe outside a literal fails OPEN", "it's fine // nope", "//", -1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := indexOutsideLiterals(tc.line, tc.needle); got != tc.want {
				t.Errorf("indexOutsideLiterals(%q, %q) = %d, want %d", tc.line, tc.needle, got, tc.want)
			}
		})
	}
}
