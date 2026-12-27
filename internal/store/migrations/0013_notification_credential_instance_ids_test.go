// Content and discovery pins for 0013_notification_credential_instance_ids.sql.
//
// The migration adds an instance-wide identifier to every notification
// credential row. Unlike 0012, which is pinned in place, this file is new and
// may carry an explanatory header; the statement list below is what the
// migration must declare, in order, with no parameters or concurrency clause.
//
// 0013 is NOT the newest file: 0014, 0015, 0016 and 0017 landed after it. The
// discovery test asserts the negative historical fact (0013 is present and is
// not last), preserving valid history while the positive newest-file pin lives
// in 0017_sync_snapshots_test.go.

package migrations

import (
	"strings"
	"testing"
)

// notificationCredentialInstanceIDsMigration is the filename shared by the
// discovery, content, and live-database tests for this migration.
const notificationCredentialInstanceIDsMigration = "0013_notification_credential_instance_ids.sql"

// TestNotificationCredentialInstanceIDsMigrationIsDiscovered pins the filename
// and its position in the embedded migration list. 0013 is no longer the
// newest migration — 0014 took that slot — so this test asserts the negative
// historical fact: 0013 is present and is NOT last.
func TestNotificationCredentialInstanceIDsMigrationIsDiscovered(t *testing.T) {
	names, err := Names()
	if err != nil {
		t.Fatalf("Names() returned an error: %v", err)
	}

	found := false
	for _, name := range names {
		if name == notificationCredentialInstanceIDsMigration {
			found = true
		}
	}
	if !found {
		t.Fatalf("Names() = %v, want it to include %s", names, notificationCredentialInstanceIDsMigration)
	}
	// 0013 was the newest migration until 0014 landed; the negative assertion
	// preserves that history while the positive newest-file pin lives in
	// 0017_sync_snapshots_test.go.
	if names[len(names)-1] == notificationCredentialInstanceIDsMigration {
		t.Errorf("Names() ends with %q, want a later migration last: 0013_notification_credential_instance_ids.sql "+
			"was the newest migration until 0014 took the slot — the full list is %v",
			names[len(names)-1], names)
	}
}

// TestReadNotificationCredentialInstanceIDsMigration pins the exact executable
// sequence. Comments are allowed and encouraged, but the four statements below
// are the migration's whole schema effect.
func TestReadNotificationCredentialInstanceIDsMigration(t *testing.T) {
	sql, err := Read(notificationCredentialInstanceIDsMigration)
	if err != nil {
		t.Fatalf("Read(%s) returned an error: %v", notificationCredentialInstanceIDsMigration, err)
	}
	if strings.TrimSpace(sql) == "" {
		t.Fatalf("Read(%s) returned empty SQL", notificationCredentialInstanceIDsMigration)
	}

	statements := strings.Split(stripSQLComments(sql), ";")
	var code []string
	for _, statement := range statements {
		if trimmed := strings.TrimSpace(statement); trimmed != "" {
			code = append(code, trimmed)
		}
	}
	if len(code) != 4 {
		t.Fatalf("%s declares %d statements (%q), want exactly 4",
			notificationCredentialInstanceIDsMigration, len(code), code)
	}

	for i, want := range []string{
		"ALTER TABLE notification_credentials ADD COLUMN instance_id uuid",
		"UPDATE notification_credentials SET instance_id = gen_random_uuid() WHERE instance_id IS NULL",
		"ALTER TABLE notification_credentials ADD CONSTRAINT notification_credentials_instance_id_key UNIQUE (instance_id)",
		"ALTER TABLE notification_credentials ALTER COLUMN instance_id SET NOT NULL",
	} {
		if code[i] != want {
			t.Errorf("statement %d = %q, want %q", i+1, code[i], want)
		}
	}

	upper := strings.ToUpper(stripSQLComments(sql))
	for _, unwanted := range []string{"DEFAULT", "CONCURRENTLY", "$1", "$2"} {
		if strings.Contains(upper, unwanted) {
			t.Errorf("%s contains %q; the migration must be parameter-free and must not use DEFAULT or CONCURRENTLY",
				notificationCredentialInstanceIDsMigration, unwanted)
		}
	}
}

// TestNotificationCredentialInstanceIDsMigrationKeepsSQLCommentStyle pins the
// package-wide rule locally as well: PostgreSQL receives this file verbatim.
func TestNotificationCredentialInstanceIDsMigrationKeepsSQLCommentStyle(t *testing.T) {
	sql, err := Read(notificationCredentialInstanceIDsMigration)
	if err != nil {
		t.Fatalf("Read(%s) returned an error: %v", notificationCredentialInstanceIDsMigration, err)
	}
	for i, line := range strings.Split(sql, "\n") {
		if at := indexOutsideLiterals(line, "//"); at >= 0 {
			t.Errorf("%s:%d uses a Go-style `//` comment; use `--` instead",
				notificationCredentialInstanceIDsMigration, i+1)
		}
	}
}

// TestNotificationCredentialInstanceIDsMigrationLeaves0012Unchanged pins the
// historical boundary: adding instance identity must not rewrite 0012.
func TestNotificationCredentialInstanceIDsMigrationLeaves0012Unchanged(t *testing.T) {
	sql, err := Read(notificationCredentialsMigration)
	if err != nil {
		t.Fatalf("Read(%s) returned an error: %v", notificationCredentialsMigration, err)
	}
	if strings.Contains(strings.ToLower(sql), "instance_id") {
		t.Errorf("%s now contains instance_id; the instance-id migration belongs in %s, not in historical 0012",
			notificationCredentialsMigration, notificationCredentialInstanceIDsMigration)
	}
}
