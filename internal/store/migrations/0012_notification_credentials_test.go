// The content assertions for 0012_notification_credentials.sql: what the file
// declares, and what it must never contain. This file mirrors
// migrations_content_test.go's convention — the needles carry the DDL's own
// alignment, the forbidden sets are phrase-shaped, and every assertion reads
// the embedded file by name rather than trusting a comment.
//
// The discovery-and-count pins live in the sibling files that already pin the
// count (migrations_test.go's runner half, migrations_email_test.go,
// migrations_queue_test.go, 0010_control_commands_test.go and
// 0011_pairing_code_scope_test.go); this file pins THIS migration's identity,
// its DDL, and the newest-file assertion now owned by 0013.

package migrations

import (
	"strings"
	"testing"
)

// notificationCredentialsMigration is the filename, spelled here so the tests
// below read as one vocabulary — the same reason pairingCodeScopeMigration and
// totalSyncMigration are constants rather than literals.
const notificationCredentialsMigration = "0012_notification_credentials.sql"

// TestNotificationCredentialsMigrationIsDiscovered is the acceptance criterion
// a file that is present but skipped fails: runner.go's migrationName regex is
// `^\d{4}_[a-z0-9_]+\.sql$` and Names() reads the embed through it, so a
// filename one character off is silently absent from the run and Up() never
// applies it. The table then does not exist and every credential write fails
// with 42P01 — a filename nobody looked at.
func TestNotificationCredentialsMigrationIsDiscovered(t *testing.T) {
	names, err := Names()
	if err != nil {
		t.Fatalf("Names() returned an error: %v", err)
	}

	found := false
	for _, name := range names {
		if name == notificationCredentialsMigration {
			found = true
		}
	}
	if !found {
		t.Fatalf("Names() = %v, want it to include %s — a file Names() skips is a file "+
			"Up() never applies, and the migrationName regex is %q",
			names, notificationCredentialsMigration, migrationName)
	}

	// THE NEWEST-FILE PIN. 0014 is the newest migration today, and this
	// assertion is the one that catches a card that lands out of order. The
	// COUNT is pinned in the five sibling files rather than here, so this test
	// moves with the schema without having to know how many files exist.
	if names[len(names)-1] != notificationQueueRecoveryAttemptsMigration {
		t.Errorf("Names() ends with %q, want %q last: 0014_notification_queue_recovery_attempts.sql is the "+
			"newest migration until a card adds one, and a newest-file assertion that has not "+
			"moved is a card that landed out of order — the full list is %v",
			names[len(names)-1], notificationQueueRecoveryAttemptsMigration, names)
	}
}

// TestReadNotificationCredentialsMigration pins the DDL's own shape: the
// composite primary key, the foreign key with its cascade, the channel CHECK,
// the opaque jsonb credential, the enabled flag, the version and the
// timestamp. Each needle carries the CREATE TABLE block's internal spacing on
// purpose, so a reflowed block fails here rather than silently.
func TestReadNotificationCredentialsMigration(t *testing.T) {
	sql, err := Read(notificationCredentialsMigration)
	if err != nil {
		t.Fatalf("Read(%s) returned an error: %v", notificationCredentialsMigration, err)
	}
	if strings.TrimSpace(sql) == "" {
		t.Fatalf("Read(%s) returned empty SQL", notificationCredentialsMigration)
	}

	for _, want := range []struct {
		what, needle string
	}{
		{"the table, created additively so a re-run applies nothing", "CREATE TABLE IF NOT EXISTS notification_credentials"},
		// The composite key is the address every statement uses. It is declared
		// as a table-level PRIMARY KEY rather than inline, because the key has
		// two columns and an inline declaration could name only one.
		{"the composite primary key (user_id, channel)", "PRIMARY KEY (user_id, channel)"},
		{"the owner is the users row, not a free-text id", "REFERENCES users (id)"},
		{"credentials for a deleted user do not outlive them", "ON DELETE CASCADE"},
		// The channel CHECK admits exactly the three channels notifycred knows.
		// It is the schema's second CHECK after 0009's status CHECK, and it is
		// load-bearing: a channel value the cipher cannot open is data nobody
		// can serve.
		{"the channel CHECK admits the three known channels", "CHECK (channel IN ('discord', 'slack', 'pushover'))"},
		// The opaque credential. The needles carry the block's own alignment.
		{"the credential is opaque jsonb, never NULL", "credential jsonb       NOT NULL"},
		{"the enabled flag is a real column, not a deleted row", "enabled    boolean     NOT NULL"},
		{"the CAS version is a bigint with no default", "version    bigint      NOT NULL"},
		{"the timestamp is the database's clock, NOT NULL with no default", "updated_at timestamptz NOT NULL"},
	} {
		if !strings.Contains(sql, want.needle) {
			t.Errorf("%s is missing %s: %q", notificationCredentialsMigration, want.what, want.needle)
		}
	}

	// THE FORBIDDEN SET, with the reasons, in the house style. The header names
	// some of these shapes in prose ("no index beyond the primary key"), so the
	// check runs over the STATEMENTS, not the file — stripSQLComments is the
	// technique migrations_content_test.go and migrations_email_test.go already
	// use for exactly this trap.
	statements := strings.ToUpper(stripSQLComments(sql))
	for _, unwanted := range []string{
		// No destructive statement: migrations.Down refuses any way back, so a
		// drop here is a table lever cannot take back.
		"DROP TABLE",
		"DROP COLUMN",
		"ALTER TABLE",
		"RENAME",
		"ADD COLUMN",
		// No second index: the keyset walk is a range scan over the table's OWN
		// primary-key index, and a duplicate index would be permanent write
		// amplification (migrations.Down is DownUnsupported, so there is no
		// rollback to reach for).
		"CREATE INDEX",
		"CREATE UNIQUE INDEX",
		// No locking clause: the CAS is the conditional UPDATE's zero-row
		// result, per claimSQL's documented mechanism. A FOR UPDATE here would
		// hold a row lock across the website's round trip.
		"FOR UPDATE",
		"FOR SHARE",
		"SKIP LOCKED",
		// No plaintext-shaped column: this table stores ciphertext and an
		// integer version, and a column named for a secret would put a secret
		// in the schema rather than in the cipher.
		"TOKEN",
		"PASSWORD",
		"WEBHOOK",
	} {
		if strings.Contains(statements, unwanted) {
			t.Errorf("%s's DDL contains %q, which the design rejects; see the comment above the "+
				"forbidden set for the reason:\n%s",
				notificationCredentialsMigration, unwanted, sql)
		}
	}
}

// TestNotificationCredentialsMigrationIsAdditive pins the additive-only rule
// the same way TestTotalSyncMigrationIsAdditive does: no statement may reshape
// an earlier file's table, because Up() runs on every boot and a second ADD
// COLUMN of the same name fails at boot with 42701.
func TestNotificationCredentialsMigrationIsAdditive(t *testing.T) {
	sql, err := Read(notificationCredentialsMigration)
	if err != nil {
		t.Fatalf("Read(%s) returned an error: %v", notificationCredentialsMigration, err)
	}
	statements := strings.ToUpper(stripSQLComments(sql))
	for _, unwanted := range []string{
		"DROP TABLE",
		"ALTER TABLE",
		"RENAME",
		"ADD COLUMN",
	} {
		if strings.Contains(statements, unwanted) {
			t.Errorf("%s contains %q, and this migration is additive-only: migrations.Down "+
				"refuses any way back\n%s", notificationCredentialsMigration, unwanted, sql)
		}
	}

	// And no statement may touch an earlier feature's table: the credentials
	// table is created BESIDE user_settings, the queue and the pairing tables,
	// never instead of them. The users table is the ONE table this file may
	// name, as the REFERENCES target of the owner column.
	code := stripSQLComments(sql)
	for _, other := range []string{"user_settings", "notification_queue", "pairing_codes", "devices", "sessions"} {
		if strings.Contains(code, other) {
			t.Errorf("%s touches %s in a statement, which the design forbids: this migration "+
				"creates one new table and references only users(id)\n%s",
				notificationCredentialsMigration, other, code)
		}
	}
}

// TestNotificationCredentialsMigrationNamesTheKeyObligation pins the header's
// most load-bearing sentences: the store never imports the cipher, and the
// key is decoded in the composition root. A header that loses those sentences
// invites the next reader to "simplify" the store into parsing the credential,
// which is the dependency edge ARCHITECTURE.md forbids.
func TestNotificationCredentialsMigrationKeepsItsRationale(t *testing.T) {
	sql, err := Read(notificationCredentialsMigration)
	if err != nil {
		t.Fatalf("Read(%s) returned an error: %v", notificationCredentialsMigration, err)
	}
	for _, want := range []string{
		// The dependency boundary, stated in as many words as the file needs.
		"MUST NEVER IMPORT THE CIPHER",
		// The no-down-migration footer, which every file in this package carries.
		"NO down migration",
		// The reason the composite key has two halves, which a reader could
		// otherwise "simplify" into one row per user.
		"One row per user PER CHANNEL",
		// The reason enabled is a column and not a deleted row.
		"preserve the sealed bytes",
	} {
		if !strings.Contains(sql, want) {
			t.Errorf("%s does not record %q, which a reader needs in order not to "+
				"\"simplify\" the schema the wrong way", notificationCredentialsMigration, want)
		}
	}
}

// TestNoMigrationUsesGoStyleComments is the package-wide guard in
// migrations_test.go; this test is the cheap local form of the same check for
// this one file, so a broken 0012 fails here with its own name in the message
// rather than only inside the package sweep.
func TestNotificationCredentialsMigrationHasNoGoStyleComments(t *testing.T) {
	sql, err := Read(notificationCredentialsMigration)
	if err != nil {
		t.Fatalf("Read(%s) returned an error: %v", notificationCredentialsMigration, err)
	}
	for i, line := range strings.Split(sql, "\n") {
		if at := indexOutsideLiterals(line, "//"); at >= 0 {
			t.Errorf("%s:%d uses a Go-style `//` comment, which PostgreSQL cannot parse: the "+
				"file is sent to the server verbatim and the migration fails with SQLSTATE 42601\n"+
				"    %s\nuse `--`",
				notificationCredentialsMigration, i+1, strings.TrimSpace(line))
		}
	}
}
