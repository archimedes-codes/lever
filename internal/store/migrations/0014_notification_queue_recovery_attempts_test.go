// Content and discovery pins for 0014_notification_queue_recovery_attempts.sql.
//
// The migration adds two durable counters to the notification queue: send_attempts
// for the provider budget and infra_attempts for pre-send infrastructure backoff.
// Unlike 0013, which forbids DEFAULT, this file's whole subject is DEFAULT 0 — the
// forbidden set below is written for THIS migration and must not be copied from
// 0013's.
//
// 0014 is NOT the newest file: 0015, 0016 and 0017 landed after it. The discovery
// test asserts the negative historical fact (0014 is present and is not last),
// preserving valid history while the positive newest-file pin lives in
// 0017_sync_snapshots_test.go.

package migrations

import (
	"strings"
	"testing"
)

// notificationQueueRecoveryAttemptsMigration is the filename shared by the
// discovery, content, and live-database tests for this migration.
const notificationQueueRecoveryAttemptsMigration = "0014_notification_queue_recovery_attempts.sql"

// TestNotificationQueueRecoveryAttemptsMigrationIsDiscovered pins the filename
// and its position in the embedded list. 0014 is no longer the newest migration
// — 0015, 0016 and 0017 took the later slots — so this test asserts the negative
// historical fact: 0014 is present and is NOT last.
func TestNotificationQueueRecoveryAttemptsMigrationIsDiscovered(t *testing.T) {
	names, err := Names()
	if err != nil {
		t.Fatalf("Names() returned an error: %v", err)
	}

	found := false
	for _, name := range names {
		if name == notificationQueueRecoveryAttemptsMigration {
			found = true
		}
	}
	if !found {
		t.Fatalf("Names() = %v, want it to include %s", names, notificationQueueRecoveryAttemptsMigration)
	}
	if names[len(names)-1] == notificationQueueRecoveryAttemptsMigration {
		t.Errorf("Names() still ends with %q: 0017_sync_snapshots.sql took the newest slot — full list is %v",
			notificationQueueRecoveryAttemptsMigration, names)
	}
}

// TestReadNotificationQueueRecoveryAttemptsMigration pins the exact executable
// sequence: precisely two ALTER TABLE statements, each adding one counter column
// as integer NOT NULL DEFAULT 0. Comments are allowed and encouraged, but the
// two statements below are the migration's whole schema effect.
func TestReadNotificationQueueRecoveryAttemptsMigration(t *testing.T) {
	sql, err := Read(notificationQueueRecoveryAttemptsMigration)
	if err != nil {
		t.Fatalf("Read(%s) returned an error: %v", notificationQueueRecoveryAttemptsMigration, err)
	}
	if strings.TrimSpace(sql) == "" {
		t.Fatalf("Read(%s) returned empty SQL", notificationQueueRecoveryAttemptsMigration)
	}

	statements := strings.Split(stripSQLComments(sql), ";")
	var code []string
	for _, statement := range statements {
		if trimmed := strings.TrimSpace(statement); trimmed != "" {
			code = append(code, trimmed)
		}
	}
	if len(code) != 2 {
		t.Fatalf("%s declares %d statements (%q), want exactly 2",
			notificationQueueRecoveryAttemptsMigration, len(code), code)
	}

	for i, want := range []string{
		"ALTER TABLE notification_queue ADD COLUMN send_attempts integer NOT NULL DEFAULT 0",
		"ALTER TABLE notification_queue ADD COLUMN infra_attempts integer NOT NULL DEFAULT 0",
	} {
		if code[i] != want {
			t.Errorf("statement %d = %q, want %q", i+1, code[i], want)
		}
	}
}

// TestNotificationQueueRecoveryAttemptsMigrationForbiddenSet pins what the file
// must never contain. Unlike 0013's set — which forbids DEFAULT because that
// migration backfills without defaults — this file's required DEFAULT 0 clauses
// mean DEFAULT itself is NOT forbidden. The set is specific to this migration:
//
//   - Destructive or additive-violating statements: DownUnsupported means a
//     drop here is permanent.
//   - CONCURRENTLY: an ALTER TABLE ... ADD COLUMN does not take CONCURRENTLY
//     (PostgreSQL rejects it), and the runner has no concurrent-migration mode.
//   - Bound parameters: applyOne sends the file over the simple query protocol.
//   - A trailing comment: a migration file must end on DDL, not a comment —
//     a statement scanner reads a trailing comment as an unfinished file.
func TestNotificationQueueRecoveryAttemptsMigrationForbiddenSet(t *testing.T) {
	sql, err := Read(notificationQueueRecoveryAttemptsMigration)
	if err != nil {
		t.Fatalf("Read(%s) returned an error: %v", notificationQueueRecoveryAttemptsMigration, err)
	}

	statements := strings.ToUpper(stripSQLComments(sql))
	for _, unwanted := range []string{
		"DROP TABLE",
		"DROP COLUMN",
		"ALTER COLUMN",
		"RENAME",
		"CONCURRENTLY",
		"$1",
		"$2",
		"CREATE INDEX",
		"CREATE TRIGGER",
		"CREATE FUNCTION",
	} {
		if strings.Contains(statements, unwanted) {
			t.Errorf("%s contains %q, which this migration forbids; see the test's doc comment\n%s",
				notificationQueueRecoveryAttemptsMigration, unwanted, sql)
		}
	}

	// The file must end on the second ALTER's semicolon, not on a comment.
	trimmed := strings.TrimRight(sql, " \t\r\n")
	if !strings.HasSuffix(trimmed, ";") {
		t.Errorf("%s ends on %q, want it to end on the final DDL statement's semicolon: "+
			"a migration file must not end on a comment — a statement scanner reads a "+
			"trailing comment as an unfinished file",
			notificationQueueRecoveryAttemptsMigration, trimmed[max(0, len(trimmed)-40):])
	}
}

// TestNotificationQueueRecoveryAttemptsMigrationKeepsSQLCommentStyle pins the
// package-wide rule locally as well: PostgreSQL receives this file verbatim.
func TestNotificationQueueRecoveryAttemptsMigrationKeepsSQLCommentStyle(t *testing.T) {
	sql, err := Read(notificationQueueRecoveryAttemptsMigration)
	if err != nil {
		t.Fatalf("Read(%s) returned an error: %v", notificationQueueRecoveryAttemptsMigration, err)
	}
	for i, line := range strings.Split(sql, "\n") {
		if at := indexOutsideLiterals(line, "//"); at >= 0 {
			t.Errorf("%s:%d uses a Go-style `//` comment; use `--` instead",
				notificationQueueRecoveryAttemptsMigration, i+1)
		}
	}
}

// TestNotificationQueueRecoveryAttemptsMigrationLeaves0013And0009Unchanged pins
// the historical boundary: adding recovery counters must not rewrite 0013 or
// 0009. Both files are forward-only and already applied on deployed databases.
func TestNotificationQueueRecoveryAttemptsMigrationLeaves0013And0009Unchanged(t *testing.T) {
	for name, forbidden := range map[string][]string{
		notificationCredentialInstanceIDsMigration: {"send_attempts", "infra_attempts"},
		notificationQueueMigration:                 {"send_attempts", "infra_attempts"},
	} {
		sql, err := Read(name)
		if err != nil {
			t.Fatalf("Read(%s) returned an error: %v", name, err)
		}
		for _, needle := range forbidden {
			if strings.Contains(sql, needle) {
				t.Errorf("%s now contains %s; the recovery counters belong in %s, not in historical %s",
					name, needle, notificationQueueRecoveryAttemptsMigration, name)
			}
		}
	}
}
