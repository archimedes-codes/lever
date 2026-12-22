// The embedded migration FILES' content: what each shipped .sql declares, and
// what it must never contain.
//
// SPLIT OUT OF migrations_test.go, and the split is AGENTS.md's file-size rule
// rather than a taste call. That file crossed the ~600-line tripwire while this
// card was adding 0007_total_sync.sql's assertions to it (464 lines at the branch
// point, 659 before this split), and the rule is "a file you are about to grow
// past ~600 lines is split in the same commit that grows it … the split is part
// of the change, while the reason for it is still obvious". The reason is obvious
// here and it is not only a line count: the two halves are two subjects.
//
//   - migrations_test.go owns the RUNNER and the EMBED: Names(), All(), Read()'s
//     error taxonomy, Pending()'s idempotence, the name regex, the status string.
//     Those assertions hold for ANY migration set and would not change if the
//     schema grew ten tables.
//   - This file owns WHAT A NAMED MIGRATION DECLARES. Every assertion below reads
//     one file out of the embed by name and checks its DDL: the needles carry the
//     DDL's own column alignment, the forbidden sets are four-word phrases, and
//     every one of them would break if the .sql were reflowed.
//
// A third subject already had its own file before this split — migrations_scope_test.go
// enumerates Names() for the scope-column census — which is the in-tree precedent
// for splitting this way: AGENTS.md, "a split file gets a split test file".
//
// THE CONSTANTS AND THE HELPER MOVED WITH THE TESTS THAT READ THEM, and nothing
// here is exported: both files are in package migrations, so totalSyncMigration,
// settingsSyncMigration and stripSQLComments are visible from migrations_test.go
// exactly as they were before the split. No assertion was weakened, reordered or
// reworded; the only edit migrations_test.go took is the text that used to live
// here.
//
// These tests need no database, which is why they are not behind the integration
// build tag: Read() and Names() work off the embedded FS. The ones that do need
// Postgres live in runner_integration_test.go.
package migrations

import (
	"strings"
	"testing"
)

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

// totalSyncMigration is the file 0007 adds. Named rather than discovered here for the same
// reason settingsSyncMigration is: these assertions are about WHAT THIS FILE DECLARES. The
// discovery-and-count assertion lives in TestTotalSyncMigrationIsDiscovered, which
// enumerates Names() the way migrations_scope_test.go does.
const totalSyncMigration = "0007_total_sync.sql"

func TestReadTotalSyncMigration(t *testing.T) {
	sql, err := Read(totalSyncMigration)
	if err != nil {
		t.Fatalf("Read(%s) returned an error: %v", totalSyncMigration, err)
	}
	if strings.TrimSpace(sql) == "" {
		t.Fatalf("Read(%s) returned empty SQL", totalSyncMigration)
	}

	// Each of these is a separate failure with a different blast radius, which is why
	// they are listed rather than folded into one "contains DDL" check. The column-shape
	// needles carry their internal spacing on purpose: `bytea       NOT NULL` and
	// `bigint      NOT NULL` are the DDL's own alignment, so reflowing the CREATE TABLE
	// blocks fails here rather than silently.
	for _, want := range []struct {
		what, needle string
	}{
		{"the records table, created additively so a re-run applies nothing", "CREATE TABLE IF NOT EXISTS sync_records"},
		{"the sequence table the writer upserts into existence", "CREATE TABLE IF NOT EXISTS sync_record_versions"},
		{"the wrapped recovery key table", "CREATE TABLE IF NOT EXISTS sync_vault_keys"},
		{"the payload is opaque bytes, not a JSON container (section 1)", "payload    bytea       NOT NULL"},
		{"the version is a bigint a client echoes back, never a smaller int", "version    bigint      NOT NULL"},
		{"the sequence default 1 is what a first upsert allocates from (section 4)", "next_ver   bigint      NOT NULL DEFAULT 1"},
		{"the owner is the users row, not a free-text id", "REFERENCES users (id)"},
		{"sync records for a deleted user do not outlive them (section 6)", "ON DELETE CASCADE"},
		// The two columns the browser's decrypt path needs (section 11). They are
		// pinned here rather than only in ADR 0007 because a column that is missing
		// from this file is not a schema bug a test would otherwise see: the table
		// applies cleanly, the device half works (a device holds its own salt), and
		// the BROWSER silently cannot derive a key — which is the defect this card
		// closed, and the reason the needles carry the DDL's own alignment.
		{
			"the per-user salt, NOT NULL because a row without one has no derivation input",
			"kdf_salt       bytea       NOT NULL",
		},
		{
			"the KDF generation, defaulted to 1 so a v1 row is unambiguous rather than NULL",
			"kdf_version    smallint    NOT NULL DEFAULT 1",
		},
		{
			"a salt is not a secret, which is why it is stored in the clear",
			"IS NOT A SECRET",
		},
		{
			"the iteration count's home is kdf_params, and there is no third column for it",
			"NO third `kdf_iterations` column",
		},
		{
			"the file was extended in place because no deployment had applied it — and that " +
				"privilege does not repeat",
			"THE PRIVILEGE DOES NOT REPEAT",
		},
	} {
		if !strings.Contains(sql, want.needle) {
			t.Errorf("%s is missing %s: %q", totalSyncMigration, want.what, want.needle)
		}
	}
}

func TestTotalSyncMigrationIsDiscovered(t *testing.T) {
	// The file must be picked up by the embed + regex filter, not merely present on
	// disk: a file that Names() skips is a file Up() never applies, and a deployed
	// lever would then have no sync tables at all while believing it had them.
	//
	// THE SUBJECT STRADDLES THE SPLIT AND STAYS HERE. It reads Names() — the embed —
	// but the assertion is "0007 is in the embed, and the embed's last file is not
	// it any more", which is about this file's position rather than about the
	// runner's behaviour.
	// TestNamesAreEmbeddedAndOrdered in migrations_test.go is the runner half and
	// asserts only that the list is non-empty, ascending and starts with the
	// baseline, and the COUNT of migrations is pinned there and in
	// migrations_email_test.go rather than here, so this test moves with the schema
	// without having to know how many files exist.
	names, err := Names()
	if err != nil {
		t.Fatalf("Names() returned an error: %v", err)
	}
	found := false
	for _, name := range names {
		if name == totalSyncMigration {
			found = true
		}
	}
	if !found {
		t.Fatalf("Names() = %v, want it to include %s", names, totalSyncMigration)
	}

	// THE COUNT IS PINNED IN migrations_test.go's runner half AND IN
	// migrations_email_test.go, and not here: this test's subject is 0007's
	// identity, and a per-file count assertion would have to be edited by every
	// card that adds a migration for no additional proof. What IS pinned here is
	// the ORDER — 0007 is no longer the last file, and the assertion that says so
	// is the one that catches a migration landing out of sequence.
	if names[len(names)-1] == totalSyncMigration {
		t.Errorf("Names() still ends with %q: 0007_total_sync.sql was the newest migration "+
			"until a card added one, and a newest-file assertion that has not moved is a "+
			"card that landed out of order — the full list is %v", totalSyncMigration, names)
	}

	// THE POSITIVE HALF OF THE SAME PIN, added by the card that owns 0014: the
	// newest-file assertion in the sibling files now points at
	// notificationQueueRecoveryAttemptsMigration, and this test is the sixth place that
	// fact is covered. Without the positive half, a migration that landed out of
	// order could satisfy the negative assertion (0007 is not last) while every
	// newest-file pin pointed at the wrong file — the negative says only "not
	// 0007", and the positive says exactly which file IS last.
	if names[len(names)-1] != notificationQueueRecoveryAttemptsMigration {
		t.Errorf("Names() ends with %q, want %q last: 0014_notification_queue_recovery_attempts.sql is the "+
			"newest migration until a card adds one, and a newest-file assertion that has not "+
			"moved is a card that landed out of order — the full list is %v",
			names[len(names)-1], notificationQueueRecoveryAttemptsMigration, names)
	}
}

func TestTotalSyncMigrationIsAdditive(t *testing.T) {
	// The first ADDITIVE-ONLY check in this package: there is no tree-wide
	// migration lint, and adding one is a separate card. migrations.Down returns
	// DownUnsupported, so a destructive statement here is a table lever cannot take
	// back.
	//
	// THE NEEDLES ARE FOUR-WORD PHRASES, NOT BARE WORDS, AND THAT IS LOAD-BEARING:
	// this migration's own section 12 comment SAYS "no ALTER, no DROP, no
	// renaming", so strings.Contains(sql, "DROP") would fail on a correctly-written
	// file. TestReadSettingsSyncMigration already hit exactly this and works
	// around it with the same phrase-shaped forbidden set ("DROP TABLE",
	// "ADD COLUMN", …); this test matches that convention. The header comment may
	// name the forbidden shapes in prose — that is the deliverable — but no
	// statement may use them.
	sql, err := Read(totalSyncMigration)
	if err != nil {
		t.Fatalf("Read(%s) returned an error: %v", totalSyncMigration, err)
	}
	for _, unwanted := range []string{
		"DROP TABLE",
		"ALTER TABLE",
		"RENAME",
		"ADD COLUMN",
	} {
		if strings.Contains(sql, unwanted) {
			t.Errorf("%s contains %q, and this migration is additive-only: section 12 "+
				"states it in as many words, and migrations.Down refuses any way back\n%s",
				totalSyncMigration, unwanted, sql)
		}
	}

	// And no statement may touch user_settings: the settings seam is shipped,
	// tested and ADR'd (0006), and total sync adds tables BESIDE it. The word
	// appears in section 12's prose to say exactly that, so the check is scoped to
	// the statements, not the file.
	code := stripSQLComments(sql)
	if strings.Contains(code, "user_settings") {
		t.Errorf("%s touches user_settings in a statement, which the design forbids: the "+
			"settings seam is untouched and total sync adds tables beside it (section 12)\n%s",
			totalSyncMigration, code)
	}
}

func TestTotalSyncMigrationNamesTheThreeTables(t *testing.T) {
	// Three tables, each in its own CREATE TABLE IF NOT EXISTS. A table declared in
	// prose only — a comment naming it, a DDL missing — would apply cleanly and
	// leave the sync routes answering 503 on a database that believes it has the
	// schema. The needle carries the statement's own spacing so a reflowed block
	// fails here rather than silently.
	//
	// THE FOURTH ASSERTION IS sync_vault_keys' COLUMN SET, and it is here rather
	// than in TestReadTotalSyncMigration because it is the same kind of claim: a
	// column this table must have, spelled the way the DDL spells it. A browser
	// cannot derive a vault key without kdf_salt and cannot tell which KDF produced
	// a row without kdf_version (section 11), and neither absence would fail
	// anything else in this package — the table applies, the device half works, and
	// the browser silently cannot unlock.
	sql, err := Read(totalSyncMigration)
	if err != nil {
		t.Fatalf("Read(%s) returned an error: %v", totalSyncMigration, err)
	}
	for _, want := range []string{
		"CREATE TABLE IF NOT EXISTS sync_records",
		"CREATE TABLE IF NOT EXISTS sync_record_versions",
		"CREATE TABLE IF NOT EXISTS sync_vault_keys",
		"kdf_params     text        NOT NULL",
		"kdf_version    smallint    NOT NULL DEFAULT 1",
		"kdf_salt       bytea       NOT NULL",
		"wrapped_key    bytea       NOT NULL",
	} {
		if !strings.Contains(sql, want) {
			t.Errorf("%s is missing %q: the table this migration exists to create is not "+
				"declared as DDL", totalSyncMigration, want)
		}
	}
}

// stripSQLComments removes SQL line comments (`-- …` through end of line) so a
// forbidden-phrase check can run over the statements alone. This migration's
// section comments NAME the forbidden shapes in prose — "no ALTER, no DROP, no
// renaming" is section 12's whole point — so a file-text check would fail on a
// correctly-written file, the same trap the four-word needles in
// TestTotalSyncMigrationIsAdditive exist to dodge.
func stripSQLComments(sql string) string {
	var b strings.Builder
	for _, line := range strings.Split(sql, "\n") {
		if i := strings.Index(line, "--"); i >= 0 {
			line = line[:i]
		}
		b.WriteString(line)
		b.WriteByte('\n')
	}
	return b.String()
}
