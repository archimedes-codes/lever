// Content and discovery pins for 0015_notification_provider_pacing.sql.
//
// 0015 is NOT the newest file: 0016_notification_queue_control.sql and
// 0017_sync_snapshots.sql landed after it and own the later slots, with the
// positive newest-file pins in 0017_sync_snapshots_test.go. This file's
// discovery test therefore asserts the NEGATIVE historical fact — 0015 is
// present and is not last — which preserves valid history rather than
// weakening the newest-file pin.
package migrations

import (
	"strings"
	"testing"
)

const notificationProviderPacingMigration = "0015_notification_provider_pacing.sql"

func TestNotificationProviderPacingMigrationIsDiscovered(t *testing.T) {
	names, err := Names()
	if err != nil {
		t.Fatalf("Names() returned an error: %v", err)
	}
	found := false
	for _, name := range names {
		if name == notificationProviderPacingMigration {
			found = true
		}
	}
	if !found {
		t.Fatalf("Names() = %v, want it to include %s", names, notificationProviderPacingMigration)
	}
	if names[len(names)-1] == notificationProviderPacingMigration {
		t.Errorf("Names() still ends with %q: 0016 and 0017 took the later slots — full list is %v",
			notificationProviderPacingMigration, names)
	}
}

func TestReadNotificationProviderPacingMigration(t *testing.T) {
	sql, err := Read(notificationProviderPacingMigration)
	if err != nil {
		t.Fatalf("Read(%s) returned an error: %v", notificationProviderPacingMigration, err)
	}
	for _, want := range []string{
		"CREATE TABLE IF NOT EXISTS notification_provider_pacing",
		"pacing_key     text        PRIMARY KEY",
		"cooldown_until timestamptz,",
		"reserved_until timestamptz,",
		"reserve_token  uuid,",
		"updated_at     timestamptz NOT NULL DEFAULT now()",
		"CREATE INDEX IF NOT EXISTS notification_provider_pacing_purge_idx",
		"ON notification_provider_pacing (updated_at)",
	} {
		if !strings.Contains(sql, want) {
			t.Errorf("%s is missing %q:\n%s", notificationProviderPacingMigration, want, sql)
		}
	}
	statements := strings.ToUpper(stripSQLComments(sql))
	for _, forbidden := range []string{"DROP TABLE", "DROP COLUMN", "ALTER COLUMN", "RENAME", "-INFINITY", "$1"} {
		if strings.Contains(statements, forbidden) {
			t.Errorf("%s contains forbidden token %q:\n%s", notificationProviderPacingMigration, forbidden, sql)
		}
	}
	trimmed := strings.TrimRight(sql, " \t\r\n")
	if !strings.HasSuffix(trimmed, ";") {
		t.Errorf("%s must end on DDL semicolon, ends on %q", notificationProviderPacingMigration, trimmed[max(0, len(trimmed)-40):])
	}
	for i, line := range strings.Split(sql, "\n") {
		if indexOutsideLiterals(line, "//") >= 0 {
			t.Errorf("%s:%d uses Go-style // comment; use -- instead", notificationProviderPacingMigration, i+1)
		}
	}
}
