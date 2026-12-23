// 0010_control_commands.sql's content and discovery pins.
//
// It mirrors migrations_queue_test.go's treatment of 0009 for that file's own
// stated reason: a migration is the artefact a future reader consults, and the
// comments in it are the argument for each shape as much as the DDL is. A needle
// over the comments is therefore not decoration — it is what stops a later card
// "tidying" away the paragraph that explains why there is no worker, why the
// three cascades are CASCADE rather than SET NULL, or why no column here may
// hold a prompt.
//
// THE FORBIDDEN LISTS ARE WRITTEN OUT HERE RATHER THAN COPIED, and the copy
// trap is the one migrations_queue_test.go's header names for 0009: a list
// lifted from a neighbouring file asserts the presence or absence of shapes
// that are correct THERE. This file's list is specific to the ledger:
//
//   - `SKIP LOCKED` and `FOR UPDATE` belong to a queue's claim and to nothing
//     here — the ledger has no worker, and a locking clause in its DDL would mean
//     a trigger or a queue-shaped view was smuggled into the schema.
//   - `UNIQUE` appears in this file's DDL exactly ZERO times beyond the PRIMARY
//     KEY, which is the opposite of 0009's rule (two rows for one user+kind are
//     two legitimate notifications) and the same as 0001's: the command_id IS the
//     key, and a second unique constraint would be a dedupe dimension the design
//     never chose.
//   - `DEFAULT` appears on exactly ONE column, accepted_at. Every other column
//     either has no default or is a PRIMARY KEY, and a second default would be a
//     second place a value the design says is unknown gets invented.

package migrations

import (
	"strings"
	"testing"
)

// controlCommandsMigration is the filename, spelled here so the tests below read
// as one vocabulary — notificationQueueMigration's own comment states the reason
// the filename is a constant rather than three literals.
const controlCommandsMigration = "0010_control_commands.sql"

// TestReadControlCommandsMigration pins the table, the eight columns, the one
// index and the arguments the file has to carry.
//
// The DDL needles carry the file's own internal spacing on purpose, per
// migrations_queue_test.go's note: the column block aligns its types, so
// reflowing CREATE TABLE fails here rather than silently.
func TestReadControlCommandsMigration(t *testing.T) {
	sql, err := Read(controlCommandsMigration)
	if err != nil {
		t.Fatalf("Read(%s) returned an error: %v", controlCommandsMigration, err)
	}
	if strings.TrimSpace(sql) == "" {
		t.Fatalf("Read(%s) returned empty SQL", controlCommandsMigration)
	}

	for _, want := range []struct {
		what, needle string
	}{
		{
			"the table itself",
			"CREATE TABLE IF NOT EXISTS control_commands (",
		},
		{
			"the client-issued idempotency key: text, the primary key, and NOT a server-generated uuid —\nthe Controller mints the key before the POST and it must survive a restart",
			"command_id    text        PRIMARY KEY,",
		},
		{
			"the owner column, cascading with the human: a command for a deleted user authenticates nobody",
			"user_id       text        NOT NULL REFERENCES users (id) ON DELETE CASCADE,",
		},
		{
			"the target column, cascading with the device the command is addressed to",
			"target_id     text        NOT NULL REFERENCES devices (id) ON DELETE CASCADE,",
		},
		{
			"the controller column, cascading with the device whose authority the command recorded",
			"controller_id text        NOT NULL REFERENCES devices (id) ON DELETE CASCADE,",
		},
		{
			"the verb: a fixed vocabulary member, never a prompt's text",
			"verb          text        NOT NULL,",
		},
		{
			"the acceptance stamp, the database's clock and never a Go one",
			"accepted_at   timestamptz NOT NULL DEFAULT now(),",
		},
		{
			"the handover stamp, nullable with no default: NULL means never delivered, which is\nthe accepted-vs-delivered distinction the audit trail exists for",
			"delivered_at  timestamptz,",
		},
		{
			"the normalized outcome code, nullable and never free text",
			"result_code   text",
		},
		{
			"the one index, covering the audit read's (user_id, accepted_at DESC) exactly",
			"CREATE INDEX IF NOT EXISTS control_commands_user_idx\n    ON control_commands (user_id, accepted_at DESC);",
		},
		{
			"the not-a-queue argument, which is the file's whole subject and the reason Task 3 must\nnot read this table as a queue",
			"deliberately NOT a queue",
		},
		{
			"the unknown-not-pending rule: an unacknowledged command is UNKNOWN, and nothing here\npromises delivery",
			"UNACKNOWLEDGED COMMAND IS UNKNOWN",
		},
		{
			"the OpenClaw precedent and its caveat, which travels with the feature",
			"confirms acceptance, not successful completion",
		},
		{
			"the E2EE cost the never-store rule buys, stated rather than hidden",
			"did the attacker get to run",
		},
		{
			"the no-down comment, so the table's permanence is arguable from the file",
			"DownUnsupported",
		},
		{
			"the index's standing rule: an index a query needs, added when the query exists",
			"0002_users_and_owner.sql's standing rule",
		},
	} {
		if !strings.Contains(sql, want.needle) {
			t.Errorf("%s is missing %s: %q", controlCommandsMigration, want.what, want.needle)
		}
	}
}

// TestControlCommandsMigrationIsDiscovered is the acceptance criterion a file
// that is present but skipped fails.
//
// runner.go's migrationName regex is `^\d{4}_[a-z0-9_]+\.sql$` and Names() reads
// the embed through it, so a filename one character off — a capital, a dash, a
// fifth digit — is silently absent from the run and Up() never applies it. The
// table then does not exist, every RecordCommand fails with 42P01, and the cause
// is a filename nobody looked at.
//
// THE COUNT IS PINNED HERE AND IN THE THREE SIBLING FILES, and every one of them
// moves with every card that adds a migration. NEITHER IS FINDABLE BY GREPPING
// FOR "migration count" — there is no test named for the count and no constant
// for it, the integer literals are the whole pin — which is why this comment says
// so.
func TestControlCommandsMigrationIsDiscovered(t *testing.T) {
	names, err := Names()
	if err != nil {
		t.Fatalf("Names() returned an error: %v", err)
	}

	found := false
	for _, name := range names {
		if name == controlCommandsMigration {
			found = true
		}
	}
	if !found {
		t.Fatalf("Names() = %v, want it to include %s — a file Names() skips is a file "+
			"Up() never applies, and the migrationName regex is %q",
			names, controlCommandsMigration, migrationName)
	}

	if len(names) != 13 {
		t.Errorf("Names() has %d migrations (%v), want 13 — the schema is 0001..0013, and a "+
			"file that is not in that run means a card landed out of order", len(names), names)
	}
	if names[len(names)-1] != notificationCredentialInstanceIDsMigration {
		t.Errorf("Names() ends with %q, want %q last: 0013_notification_credential_instance_ids.sql is the newest; the newest migration applies last",
			names[len(names)-1], notificationCredentialInstanceIDsMigration)
	}
}

// TestControlCommandsMigrationIsAdditive keeps this file honest about what it can
// destroy. migrations.Down returns DownUnsupported, so anything destructive here
// is a shape lever cannot take back — and this file CREATES the table, so a
// destructive statement in it is a table lever would have to forward-fix with an
// 0011.
func TestControlCommandsMigrationIsAdditive(t *testing.T) {
	sql, err := Read(controlCommandsMigration)
	if err != nil {
		t.Fatalf("Read(%s) returned an error: %v", controlCommandsMigration, err)
	}

	// THE CHECK IS OVER STATEMENTS, NOT OVER THE FILE — the stripSQLComments
	// technique migrations_email_test.go's additive test names. This file's
	// sections have to SAY "DROP" and "RENAME" in order to argue against them,
	// and a file-text check would fail on a correctly-written file.
	statements := strings.ToUpper(stripSQLComments(sql))

	for _, forbidden := range []string{"DROP TABLE", "DROP COLUMN", "ALTER COLUMN", "RENAME"} {
		if strings.Contains(statements, forbidden) {
			t.Errorf("%s's DDL contains %q: migrations.Down refuses, so a destructive "+
				"statement here is permanent", controlCommandsMigration, forbidden)
		}
	}

	// THE QUEUE TOKENS BELONG TO 0009'S CLAIM AND TO NOTHING HERE. The ledger has
	// no worker and no claim, so a locking clause in its DDL would mean a trigger
	// or a queue-shaped view was smuggled into the schema — the same reasoning
	// migrations_queue_test.go gives for refusing SKIP LOCKED in 0009's DDL, read
	// from the other side.
	for _, unwanted := range []string{"SKIP LOCKED", "FOR UPDATE", "FOR SHARE"} {
		if strings.Contains(statements, unwanted) {
			t.Errorf("%s's DDL contains %q: the ledger has no claim and no worker, so a "+
				"locking clause here is schema for a queue this table decided not to be",
				controlCommandsMigration, unwanted)
		}
	}

	// NO TRIGGER, FUNCTION, RULE OR VIEW: the ledger's whole behaviour is the
	// three statements in store_control.go, and moving any of it into the schema
	// would put it outside every test that pins it.
	for _, unwanted := range []string{"CREATE TRIGGER", "CREATE FUNCTION", "CREATE RULE", "CREATE VIEW"} {
		if strings.Contains(statements, unwanted) {
			t.Errorf("%s's DDL contains %q: the ledger's behaviour is three methods in "+
				"store_control.go, and a trigger or view here would be a second place the "+
				"state machine lives", controlCommandsMigration, unwanted)
		}
	}

	// NO BOUND PARAMETER ANYWHERE: migrations take none by construction, and
	// applyOne sends the file over the SIMPLE query protocol, which cannot carry
	// arguments at all.
	if strings.Contains(statements, "$1") {
		t.Errorf("%s contains a bound parameter: applyOne sends the file over the simple "+
			"query protocol, which cannot carry arguments", controlCommandsMigration)
	}

	// EXACTLY ONE INDEX, counted rather than listed, so a second one fails with a
	// count and the argument is one edit away: 0010's section 4 refuses an index
	// whose only candidate reader does not exist, and no statement in the tree
	// reads delivered_at or result_code yet.
	if got := strings.Count(statements, "CREATE INDEX"); got != 1 {
		t.Errorf("%s declares %d indexes, want exactly 1 (control_commands_user_idx): no "+
			"statement in the tree reads delivered_at or result_code, and 0010's section 4 "+
			"refuses an index whose reader does not exist", controlCommandsMigration, got)
	}

	// AND EXACTLY ONE DEFAULT, on accepted_at and nowhere else: every other column
	// either has no default or is a PRIMARY KEY, and a second default would be a
	// second place a value the design says is unknown — delivered_at, result_code —
	// gets invented.
	if got := strings.Count(statements, "DEFAULT"); got != 1 {
		t.Errorf("%s declares %d DEFAULTs, want exactly 1 (accepted_at DEFAULT now()): a "+
			"default on delivered_at or result_code would invent a fact the column exists to "+
			"leave unknown", controlCommandsMigration, got)
	}
}

// TestControlCommandsSQLCarriesNoPayloadColumn is the never-store rule's schema
// half: the table's column SET is pinned by name, so a payload column — a prompt,
// an argument list, command output, a raw error — fails here rather than in a
// review comment.
//
// The pin is the COLUMN LIST of the CREATE TABLE block, not the file text: this
// file's comments necessarily SAY "prompt", "command output" and "raw error text"
// in order to argue the rule, and a file-text check would fail on a
// correctly-written file. The block is recovered by walking from CREATE TABLE to
// its terminating semicolon, the same statement-recovery technique
// migrations_scope_test.go's devicesTableDDL uses.
func TestControlCommandsSQLCarriesNoPayloadColumn(t *testing.T) {
	sql, err := Read(controlCommandsMigration)
	if err != nil {
		t.Fatalf("Read(%s) returned an error: %v", controlCommandsMigration, err)
	}

	// The block is the CREATE TABLE statement, found by walking back from the
	// table name to the statement's start and forward to its terminating
	// semicolon — the same statement-recovery technique
	// migrations_scope_test.go's devicesTableDDL uses. The walk-back is what makes
	// the anchor work whether the declaration carries IF NOT EXISTS or not (the
	// DDL does), and the walk-forward is what keeps the index statement below out
	// of the column count.
	tableAt := strings.Index(sql, "control_commands (")
	if tableAt < 0 {
		t.Fatalf("%s has no control_commands table, so the column set cannot be pinned",
			controlCommandsMigration)
	}
	createAt := strings.LastIndex(sql[:tableAt], "CREATE TABLE")
	if createAt < 0 {
		t.Fatalf("%s has no CREATE TABLE before the control_commands table, so the column "+
			"set cannot be pinned", controlCommandsMigration)
	}
	end := strings.Index(sql[tableAt:], ";")
	if end < 0 {
		t.Fatalf("%s's CREATE TABLE block has no terminating semicolon", controlCommandsMigration)
	}
	block := sql[createAt : tableAt+end]

	// The eight columns, in the order the file declares them. A ninth column is a
	// payload column until its card argues otherwise, and the argument lives in
	// store_control.go's header — which is why the failure message names it.
	want := []string{
		"command_id", "user_id", "target_id", "controller_id", "verb",
		"accepted_at", "delivered_at", "result_code",
	}
	var got []string
	for _, line := range strings.Split(block, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "--") {
			continue
		}
		if strings.HasPrefix(trimmed, "CREATE TABLE") || strings.HasPrefix(trimmed, ")") {
			continue
		}
		// A column line is `<name> <type> …`; the first word is the name. The
		// CONSTRAINT keyword is the one exception this schema does not have — 0010
		// declares no named constraint — so a CONSTRAINT line would fail the
		// column-count assertion below rather than slip through.
		fields := strings.Fields(trimmed)
		if len(fields) < 2 {
			continue
		}
		got = append(got, fields[0])
	}

	if len(got) != len(want) {
		t.Fatalf("%s declares %d columns (%v), want the %d of the ledger (%v): a column "+
			"beyond this set is a payload column, and store_control.go's never-store rule "+
			"forbids prompts, tool arguments, command output and raw error text in any of "+
			"them", controlCommandsMigration, len(got), got, len(want), want)
	}
	for i, name := range want {
		if got[i] != name {
			t.Errorf("%s declares %q at position %d, want %q", controlCommandsMigration, got[i], i, name)
		}
	}
}
