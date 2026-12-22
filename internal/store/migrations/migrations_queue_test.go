// 0009_notification_queue.sql's content and discovery pins.
//
// It mirrors migrations_email_test.go's treatment of 0008 for that file's own
// stated reason: a migration is the artefact a future reader consults, and the
// comments in it are the argument for each shape as much as the DDL is. A needle
// over the comments is therefore not decoration — it is what stops a later card
// "tidying" away the paragraph that explains why there is no `to` column, or why
// a `text` status with a CHECK is here when this schema has never had one.
//
// THE FORBIDDEN LIST IS WRITTEN OUT HERE RATHER THAN COPIED, AND THE ONE IT MUST
// NOT BE COPIED FROM IS ITS NEIGHBOUR. migrations_email_test.go's
// TestUsersEmailMigrationIsAdditive forbids {"UNIQUE", "CREATE INDEX"} and that is
// CORRECT FOR 0008, which adds two columns and no index at all. Copied here it
// would make this test assert the absence of the very two partial indexes the
// presence list above asserts, and the test would fail on a correct file — the
// worst kind, because the fix would look like deleting an index.
//
// The absence list that IS specific to this file is two entries long and each has
// a reason: `SKIP LOCKED` belongs to the Go statement and not to the DDL, and
// `UNIQUE` is the one constraint the queue must never have, because two rows for
// one (user, kind) are two legitimate notifications rather than a duplicate.

package migrations

import (
	"strings"
	"testing"
)

// notificationQueueMigration is the filename, spelled here so the three tests
// below and the count pins in the two sibling files read as one vocabulary —
// usersEmailMigration's own comment states the reason it is a constant rather
// than three literals.
const notificationQueueMigration = "0009_notification_queue.sql"

// TestReadNotificationQueueMigration pins the table, the two indexes, the two
// CHECK constraints and the four arguments the file has to carry.
//
// The DDL needles carry the file's own internal spacing on purpose, per
// migrations_content_test.go's note at its 0007 block: the column block aligns
// its types, so reflowing CREATE TABLE fails here rather than silently. The two
// index needles use the house spelling for a multi-column partial index — the
// name on one line and the table and columns wrapped beneath it — which is
// 0001_init.sql's pairing_codes_live_idx shape.
func TestReadNotificationQueueMigration(t *testing.T) {
	sql, err := Read(notificationQueueMigration)
	if err != nil {
		t.Fatalf("Read(%s) returned an error: %v", notificationQueueMigration, err)
	}
	if strings.TrimSpace(sql) == "" {
		t.Fatalf("Read(%s) returned empty SQL", notificationQueueMigration)
	}

	for _, want := range []struct {
		what, needle string
	}{
		{
			"the table itself, and idempotently — Up() re-runs are a no-op",
			"CREATE TABLE IF NOT EXISTS notification_queue",
		},
		{
			"the owner column, cascading on the session side of 0006's asymmetry",
			"user_id           text        NOT NULL REFERENCES users (id) ON DELETE CASCADE",
		},
		{
			"the row carries NO address: user_id and kind and nothing a dump could read",
			"kind              text        NOT NULL",
		},
		{
			"the status column and its default, the first non-timestamp state in the schema",
			"status            text        NOT NULL DEFAULT 'pending'",
		},
		{
			"the lease column, nullable with no default: NULL means not leased",
			"locked_until      timestamptz,",
		},
		{
			"the single terminal stamp, shared by both terminal states",
			"finalized_at      timestamptz,",
		},
		{
			"the attempt cap's default, which queueMaxAttempts in internal/store mirrors and\nwhich NO statement compares against — the worker's cap is notify.QueueMaxAttempts",
			"max_attempts      integer     NOT NULL DEFAULT 8",
		},
		{
			"THE STATUS VOCABULARY, which is the schema's first CHECK",
			"CHECK (status IN ('pending', 'sending', 'sent', 'dead'))",
		},
		{
			"THE TIE between the terminal states and the terminal stamp, which is what makes a\nparked row purgable rather than permanent",
			"CHECK ((status IN ('sent', 'dead')) = (finalized_at IS NOT NULL))",
		},
		{
			"the house spelling for a partial index: the name on its own line and the table\nwrapped beneath it, which is 0001_init.sql's pairing_codes_live_idx shape",
			"CREATE INDEX IF NOT EXISTS notification_queue_due_idx\n    ON notification_queue (not_before, id)\n    WHERE status = 'pending';",
		},
		{
			// THE LEASE INDEX'S READER IS THE CLAIM'S SECOND PREDICATE ARM, and the
			// comment has to name it rather than the stuck-row sweeper that never
			// existed: `locked_until` had three writers and no reader until the claim
			// grew `OR (status = 'sending' AND locked_until … < now())`.
			"the lease index, whose reader is the claim's EXPIRED-LEASE arm rather than a\nsweeper that never existed",
			"CREATE INDEX IF NOT EXISTS notification_queue_lease_idx\n    ON notification_queue (locked_until)\n    WHERE status = 'sending';",
		},
		{
			"NO down migration exists, so the table is permanent",
			"DownUnsupported",
		},
		{
			"the at-rest argument for having no `to` column: a dump must not yield an address",
			"pg_dump, a snapshot, a WAL archive",
		},
		{
			"the mutability argument, which sends the reader to ADR 0008 rather than\nrestating the address rule",
			"ADR 0008's section 5 makes `users.email` the first",
		},
		{
			"the SKIP LOCKED ban is SCOPED rather than bypassed, and the scoping is named",
			"IS SCOPED, NOT BYPASSED",
		},
		{
			// A needle over a comment line carries the leading `-- `, so a reader
			// meeting a failure here is looking at a line of the file rather than at
			// a paraphrase of it.
			"the invariant that replaces the ban, stated as one sentence",
			"-- WORKERS AT ONCE",
		},
		{
			"why `kind` carries no CHECK: the gate is notify.Kind.Valid(), and a CHECK is a\nsecond place to update when a third kind lands",
			"notify.Kind.Valid()",
		},
		{
			"why one index is REFUSED: a dead-letter inspector would be its reader and there is none",
			"dead-letter",
		},
		{
			"the ADR this file lands, so the argument is findable from the schema",
			"docs/decisions/0009-notification-queue-and-deployment-scoped-channels.md",
		},
		{
			"the research doc it cites, which it must not edit",
			"docs/research/notifications-v2-queue-and-channels.md",
		},
	} {
		if !strings.Contains(sql, want.needle) {
			t.Errorf("%s is missing %s: %q", notificationQueueMigration, want.what, want.needle)
		}
	}
}

// TestNotificationQueueMigrationIsDiscovered is the acceptance criterion a file
// that is present but skipped fails.
//
// runner.go's migrationName regex is `^\d{4}_[a-z0-9_]+\.sql$` and Names() reads
// the embed through it, so a filename one character off — a capital, a dash, a
// fifth digit — is silently absent from the run and Up() never applies it. The
// table then does not exist, every enqueue fails with 42P01, and the cause is a
// filename nobody looked at.
//
// THE COUNT IS PINNED HERE AND IN migrations_test.go's runner half, and both move
// with every card that adds a migration. NEITHER IS FINDABLE BY GREPPING FOR
// "migration count" — there is no test named for the count and no constant for it,
// the two integer literals are the whole pin — which is why this comment says so.
func TestNotificationQueueMigrationIsDiscovered(t *testing.T) {
	names, err := Names()
	if err != nil {
		t.Fatalf("Names() returned an error: %v", err)
	}

	found := false
	for _, name := range names {
		if name == notificationQueueMigration {
			found = true
		}
	}
	if !found {
		t.Fatalf("Names() = %v, want it to include %s — a file Names() skips is a file "+
			"Up() never applies, and the migrationName regex is %q",
			names, notificationQueueMigration, migrationName)
	}

	if len(names) != 14 {
		t.Errorf("Names() has %d migrations (%v), want 14 — the schema is 0001..0014, and a "+
			"file that is not in that run means a card landed out of order", len(names), names)
	}
	if names[len(names)-1] != notificationQueueRecoveryAttemptsMigration {
		t.Errorf("Names() ends with %q, want %q last: 0014_notification_queue_recovery_attempts.sql is the newest "+
			"migration until a card adds one, and the newest migration applies last",
			names[len(names)-1], notificationQueueRecoveryAttemptsMigration)
	}
}

// TestNotificationQueueMigrationIsAdditive keeps this file honest about what it
// can destroy. migrations.Down returns DownUnsupported, so anything destructive
// here is a shape lever cannot take back — and unlike 0008's two nullable columns,
// this file CREATES the table, so a destructive statement in it is a table lever
// would have to forward-fix with an 0010.
func TestNotificationQueueMigrationIsAdditive(t *testing.T) {
	sql, err := Read(notificationQueueMigration)
	if err != nil {
		t.Fatalf("Read(%s) returned an error: %v", notificationQueueMigration, err)
	}

	// THE CHECK IS OVER STATEMENTS, NOT OVER THE FILE — the stripSQLComments
	// technique migrations_email_test.go's additive test names. This file's sections
	// have to SAY "DROP", "RENAME", "UNIQUE" and "SKIP LOCKED" in order to argue
	// against them or to cite the ban they scope, and a file-text check would fail on
	// a correctly-written file.
	statements := strings.ToUpper(stripSQLComments(sql))

	// Nothing here may destroy, and none of the four is expressible in a CREATE
	// TABLE anyway — which is the point: a card that appended an ALTER to this file
	// instead of writing an 0010 would fail here rather than in production, per
	// 0008's section 4 ("THE PRIVILEGE DOES NOT REPEAT").
	for _, forbidden := range []string{"DROP TABLE", "DROP COLUMN", "ALTER COLUMN", "RENAME"} {
		if strings.Contains(statements, forbidden) {
			t.Errorf("%s's DDL contains %q: migrations.Down refuses, so a destructive "+
				"statement here is permanent", notificationQueueMigration, forbidden)
		}
	}

	// SKIP LOCKED IS THE CLAIM STATEMENT'S, NOT THIS FILE'S. The DDL that creates the
	// table has no business naming a locking clause, and one appearing here would
	// mean someone moved the claim into a migration or added a trigger — either of
	// which changes what the three forbidden-token pins in internal/store read as.
	if strings.Contains(statements, "SKIP LOCKED") {
		t.Errorf("%s's DDL contains \"SKIP LOCKED\": the token belongs to "+
			"ClaimNotifications in store_notify_queue.go and nowhere else (0009's section 6 "+
			"scopes the ban; it does not put the clause in the schema)", notificationQueueMigration)
	}

	// AND NO UNIQUE, which is the constraint the queue must never earn. Two rows for
	// one (user_id, kind) are TWO LEGITIMATE NOTIFICATIONS — a session can ask a
	// question twice — so an insert-time dedupe index would silently drop the second
	// one. The research names unique_key as one of the things hand-rolling gives up,
	// and this is the constraint that would have to be added to give it up.
	if strings.Contains(statements, "UNIQUE") {
		t.Errorf("%s's DDL contains \"UNIQUE\": two rows for one (user, kind) are two "+
			"notifications rather than a duplicate, so a dedupe constraint here would drop a "+
			"message a user is owed", notificationQueueMigration)
	}

	// NO THIRD INDEX, and the absence is a decision rather than an oversight:
	// 0009's section 5 refuses an index over the parked rows because the only
	// candidate reader — a dead-letter inspector — does not exist in this card.
	// Counted rather than listed, so adding a third index fails with a count and the
	// argument is one edit away.
	if got := strings.Count(statements, "CREATE INDEX"); got != 2 {
		t.Errorf("%s declares %d indexes, want exactly 2 (the due index and the lease "+
			"index): 0009's section 5 refuses an index over the parked rows, because the only "+
			"reader a dead-letter index would serve does not exist in this card",
			notificationQueueMigration, got)
	}
}

// TestNotificationQueueSQLIsNotTheClaim pins the division of labour between this
// file and store_notify_queue.go from the MIGRATION side, and the reason it lives
// here rather than only in the store's own test is that this is the file a reader
// opens first.
//
// A migration that names a locking clause, a placeholder or a queue status in a
// default it then contradicts is a migration that has quietly become part of the
// worker. It has not become one, and this is the pin that says so.
func TestNotificationQueueSQLIsNotTheClaim(t *testing.T) {
	sql, err := Read(notificationQueueMigration)
	if err != nil {
		t.Fatalf("Read(%s) returned an error: %v", notificationQueueMigration, err)
	}

	statements := strings.ToUpper(stripSQLComments(sql))

	// No bound parameter anywhere: migrations take none by construction, and
	// applyOne sends the file over the SIMPLE query protocol, which cannot carry
	// arguments at all.
	if strings.Contains(statements, "$1") {
		t.Errorf("%s contains a bound parameter: applyOne sends the file over the simple "+
			"query protocol, which cannot carry arguments", notificationQueueMigration)
	}
	// And no trigger, function or rule: the state machine is six statements in Go and
	// it stays six, so a reader of this file knows where the transitions are.
	for _, unwanted := range []string{"CREATE TRIGGER", "CREATE FUNCTION", "CREATE RULE", "CREATE VIEW"} {
		if strings.Contains(statements, unwanted) {
			t.Errorf("%s's DDL contains %q: the queue's state machine is six methods in "+
				"store_notify_queue.go, and moving a transition into the schema would put it "+
				"outside every test that pins it", notificationQueueMigration, unwanted)
		}
	}
}
