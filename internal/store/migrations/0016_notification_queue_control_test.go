// Content and discovery pins for 0016_notification_queue_control.sql.
package migrations

import (
	"strings"
	"testing"
)

// notificationQueueControlMigration is the 0016 migration in the embedded set.
// It is NOT the newest file: 0017_sync_snapshots.sql owns the newest slot, and
// the positive newest-file pins point at syncSnapshotsMigration (declared in
// 0017_sync_snapshots_test.go).
const notificationQueueControlMigration = "0016_notification_queue_control.sql"

func TestNotificationQueueControlMigrationIsDiscovered(t *testing.T) {
	names, err := Names()
	if err != nil {
		t.Fatalf("Names() returned an error: %v", err)
	}
	found := false
	for _, name := range names {
		if name == notificationQueueControlMigration {
			found = true
		}
	}
	if !found {
		t.Fatalf("Names() = %v, want it to include %s", names, notificationQueueControlMigration)
	}
	if names[len(names)-1] == notificationQueueControlMigration {
		t.Errorf("Names() still ends with %q: 0017_sync_snapshots.sql took the newest slot — full list is %v",
			notificationQueueControlMigration, names)
	}
}

func TestReadNotificationQueueControlMigration(t *testing.T) {
	sql, err := Read(notificationQueueControlMigration)
	if err != nil {
		t.Fatalf("Read(%s) returned an error: %v", notificationQueueControlMigration, err)
	}
	for _, want := range []string{
		"CREATE TABLE IF NOT EXISTS notification_queue_control",
		"id            smallint    PRIMARY KEY CHECK (id = 1)",
		"paused_at     timestamptz,",
		"paused_reason text,",
		"updated_at    timestamptz NOT NULL DEFAULT now()",
		"INSERT INTO notification_queue_control (id)",
		"ON CONFLICT (id) DO NOTHING",
	} {
		if !strings.Contains(sql, want) {
			t.Errorf("%s is missing %q:\n%s", notificationQueueControlMigration, want, sql)
		}
	}
	statements := strings.ToUpper(stripSQLComments(sql))
	for _, forbidden := range []string{"DROP TABLE", "DROP COLUMN", "ALTER COLUMN", "RENAME", "$1"} {
		if strings.Contains(statements, forbidden) {
			t.Errorf("%s contains forbidden token %q:\n%s", notificationQueueControlMigration, forbidden, sql)
		}
	}
	trimmed := strings.TrimRight(sql, " \t\r\n")
	if !strings.HasSuffix(trimmed, ";") {
		t.Errorf("%s must end on DDL semicolon, ends on %q", notificationQueueControlMigration, trimmed[max(0, len(trimmed)-40):])
	}
	for i, line := range strings.Split(sql, "\n") {
		if indexOutsideLiterals(line, "//") >= 0 {
			t.Errorf("%s:%d uses Go-style // comment; use -- instead", notificationQueueControlMigration, i+1)
		}
	}
}
