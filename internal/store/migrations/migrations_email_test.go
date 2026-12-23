// 0008_users_email.sql's content and discovery pins.
//
// It mirrors migrations_content_test.go's treatment of 0007 for the reason that
// file's own header gives: a migration is the artefact a future reader consults,
// and the comments in it are the argument for each shape as much as the DDL is.
// A needle over the comments is therefore not decoration — it is what stops a
// later card "cleaning up" the paragraph that explains why there is no unique
// index on email.
//
// The column-shape needles carry the DDL's own internal spacing on purpose, per
// migrations_content_test.go's note at its 0007 block: `email  text` and
// `email_verified  boolean` are the alignment this file's DDL uses, so reflowing
// the ALTERs fails here rather than silently. The house spelling for a
// single-column add on an existing table is 0003's two-line wrap — the table on
// one line, the ADD COLUMN wrapped beneath it — and one needle pins that shape.

package migrations

import (
	"strings"
	"testing"
)

// usersEmailMigration is the filename, spelled here so the three tests below and
// the count pins in the sibling files read as one vocabulary.
const usersEmailMigration = "0008_users_email.sql"

// TestReadUsersEmailMigration pins the two columns and the four arguments the
// file has to carry.
func TestReadUsersEmailMigration(t *testing.T) {
	sql, err := Read(usersEmailMigration)
	if err != nil {
		t.Fatalf("Read(%s) returned an error: %v", usersEmailMigration, err)
	}
	if strings.TrimSpace(sql) == "" {
		t.Fatalf("Read(%s) returned empty SQL", usersEmailMigration)
	}

	for _, want := range []struct {
		what, needle string
	}{
		{
			"the address itself, nullable with no default",
			"ADD COLUMN IF NOT EXISTS email text",
		},
		{
			"the verification flag, a real boolean rather than text",
			"ADD COLUMN IF NOT EXISTS email_verified boolean",
		},
		{
			"the house spelling for a single-column add: the table on its own line and " +
				"the ADD COLUMN wrapped beneath it, which is 0003's shape",
			"ALTER TABLE users\n    ADD COLUMN IF NOT EXISTS email text",
		},
		{
			"why there is no UNIQUE: OIDC Core §5.1 forbids relying on it",
			"MUST NOT rely upon this value being unique",
		},
		{
			"why there is no UNIQUE: a shared mailbox is a legal address",
			"shared mailboxes",
		},
		{
			"the normalisation happens once, in stringAsBool, and never in SQL",
			"never in SQL",
		},
		{
			"this is a NEW file and not an edit of 0002 or 0004, per 0007's own footnote",
			"THE PRIVILEGE DOES NOT REPEAT",
		},
		{
			"NULL means \"the provider sent no claim\", and a default would be a lie",
			"which is a lie about data the column cannot know",
		},
		{
			"no down migration exists, so both columns are permanent",
			"DownUnsupported",
		},
	} {
		if !strings.Contains(sql, want.needle) {
			t.Errorf("%s is missing %s: %q", usersEmailMigration, want.what, want.needle)
		}
	}
}

// TestUsersEmailMigrationIsDiscovered is the acceptance criterion a file that is
// present but skipped fails.
//
// runner.go's migrationName regex is `^\d{4}_[a-z0-9_]+\.sql$` and Names() reads
// the embed through it, so a filename one character off — a capital, a dash, a
// fifth digit — is silently absent from the run and Up() never applies it. The
// table then has no `email` column, every login fails on the widened upsert, and
// the cause is a filename nobody looked at.
func TestUsersEmailMigrationIsDiscovered(t *testing.T) {
	names, err := Names()
	if err != nil {
		t.Fatalf("Names() returned an error: %v", err)
	}

	found := false
	for _, name := range names {
		if name == usersEmailMigration {
			found = true
		}
	}
	if !found {
		t.Fatalf("Names() = %v, want it to include %s — a file Names() skips is a file "+
			"Up() never applies, and the migrationName regex is %q",
			names, usersEmailMigration, migrationName)
	}

	// The count is pinned HERE and in migrations_test.go's runner half, and both
	// move with every card that adds a migration.
	//
	// BOTH NUMBERS AND BOTH OF THIS BLOCK'S TWO EXPECTATIONS MOVE TOGETHER, and this
	// block has moved three times for the same reason: 0008 used to be the newest
	// file, then 0009_notification_queue.sql was, then 0010_control_commands.sql
	// was. `names[len(names)-1] != usersEmailMigration` was the assertion that
	// caught a migration landing out of order while 0008 held that position. The
	// assertion is still real and it STILL has to move — its own error string says a
	// newest-file assertion that has not moved is a card that landed out of
	// order — so it now points at the file that owns "last" today, whose constant is
	// declared in 0013_notification_credential_instance_ids_test.go and REUSED here rather than
	// spelled a second time in this package. 0013 is that file today;
	// 0012_notification_credentials.sql owned it until this card landed, and the pin moves
	// again for exactly the reason it moved from 0009 to 0010 to 0011 to 0012 to 0013.
	if len(names) != 13 {
		t.Errorf("Names() has %d migrations (%v), want 13 — the schema is 0001..0013", len(names), names)
	}
	if names[len(names)-1] != notificationCredentialInstanceIDsMigration {
		t.Errorf("Names() ends with %q, want %q last: 0013_notification_credential_instance_ids.sql is the newest "+
			"migration until a card adds one, and a newest-file assertion that has not moved "+
			"is a card that landed out of order — the full list is %v",
			names[len(names)-1], notificationCredentialInstanceIDsMigration, names)
	}
}

// TestUsersEmailMigrationIsAdditive keeps this file honest about what it can
// destroy. migrations.Down returns DownUnsupported, so anything destructive here
// is a shape lever cannot take back.
func TestUsersEmailMigrationIsAdditive(t *testing.T) {
	sql, err := Read(usersEmailMigration)
	if err != nil {
		t.Fatalf("Read(%s) returned an error: %v", usersEmailMigration, err)
	}

	for _, forbidden := range []string{"DROP TABLE", "DROP COLUMN", "ALTER COLUMN", " SET DEFAULT ", "RENAME"} {
		if strings.Contains(strings.ToUpper(sql), forbidden) {
			t.Errorf("%s contains %q: migrations.Down refuses, so a destructive statement "+
				"here is permanent", usersEmailMigration, forbidden)
		}
	}

	// No UNIQUE and no index on email, and the reason is the file's own section 3 rather than a
	// preference: a uniqueness constraint turns a shared mailbox or a +alias into a login failure,
	// and OIDC Core §5.1 tells an RP not to rely on the value's uniqueness in the first place.
	//
	// THE CHECK IS OVER STATEMENTS, NOT OVER THE FILE, using the same stripSQLComments
	// migrations_content_test.go's 0007 block already has: this file's section 3 has to SAY
	// "unique" and "index" in order to argue against them, and a file-text check would fail on a
	// correctly-written file.
	statements := strings.ToUpper(stripSQLComments(sql))
	for _, forbidden := range []string{"UNIQUE", "CREATE INDEX"} {
		if strings.Contains(statements, forbidden) {
			t.Errorf("%s's DDL contains %q: email must carry no uniqueness constraint and no "+
				"index (0002_users_and_owner.sql's rule — no index without a reader)",
				usersEmailMigration, forbidden)
		}
	}
}
