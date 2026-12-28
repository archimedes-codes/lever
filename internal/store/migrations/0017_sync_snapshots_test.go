// Content and discovery pins for 0017_sync_snapshots.sql.
//
// The migration creates the two snapshot tables (metadata and records) and the
// two indexes the replacement cleanup and the owner audit need. Unlike 0013,
// which forbids DEFAULT, this file's metadata table carries created_at's
// DEFAULT now() — the forbidden set below is written for THIS migration and
// must not be copied from 0013's.

package migrations

import (
	"strings"
	"testing"
)

// syncSnapshotsMigration is the filename shared by the discovery, content and
// live-database tests for this migration. It is the newest migration in the
// embedded set, so the package's positive newest-file pins point at this
// constant.
const syncSnapshotsMigration = "0017_sync_snapshots.sql"

// TestSyncSnapshotsMigrationIsDiscovered pins the filename and its position as
// the newest migration in the embedded list.
func TestSyncSnapshotsMigrationIsDiscovered(t *testing.T) {
	names, err := Names()
	if err != nil {
		t.Fatalf("Names() returned an error: %v", err)
	}
	found := false
	for _, name := range names {
		if name == syncSnapshotsMigration {
			found = true
		}
	}
	if !found {
		t.Fatalf("Names() = %v, want it to include %s", names, syncSnapshotsMigration)
	}
	if names[len(names)-1] != syncSnapshotsMigration {
		t.Errorf("Names() ends with %q, want %q last — 0017_sync_snapshots.sql is the newest "+
			"migration, and a newest-file assertion that has not moved is a card that landed "+
			"out of order — full list is %v",
			names[len(names)-1], syncSnapshotsMigration, names)
	}
}

// TestReadSyncSnapshotsMigration pins the DDL the file must declare. The
// needles carry the DDL's own column alignment, so reflowing a CREATE TABLE
// block fails here rather than silently.
func TestReadSyncSnapshotsMigration(t *testing.T) {
	sql, err := Read(syncSnapshotsMigration)
	if err != nil {
		t.Fatalf("Read(%s) returned an error: %v", syncSnapshotsMigration, err)
	}
	if strings.TrimSpace(sql) == "" {
		t.Fatalf("Read(%s) returned empty SQL", syncSnapshotsMigration)
	}

	for _, want := range []string{
		"CREATE TABLE IF NOT EXISTS sync_snapshot_meta",
		"CREATE TABLE IF NOT EXISTS sync_snapshot_records",
		// The metadata row: one per user, opaque id, boundary and digest.
		"user_id       text        NOT NULL REFERENCES users (id) ON DELETE CASCADE",
		"snapshot_id   text        NOT NULL",
		"base_version  bigint      NOT NULL",
		"record_count  bigint      NOT NULL",
		"digest        text        NOT NULL",
		"created_at    timestamptz NOT NULL DEFAULT now()",
		"PRIMARY KEY (user_id)",
		"UNIQUE (snapshot_id)",
		// The records rows: keyed by (user_id, snapshot_id, ordinal).
		"PRIMARY KEY (user_id, snapshot_id, ordinal)",
		"ordinal     bigint      NOT NULL",
		"record_id   text        NOT NULL",
		"payload     bytea       NOT NULL",
		"version     bigint      NOT NULL",
		"updated_at  timestamptz NOT NULL",
		// The two explicit indexes.
		"CREATE INDEX IF NOT EXISTS sync_snapshot_records_snapshot_idx",
		"ON sync_snapshot_records (snapshot_id)",
		"CREATE INDEX IF NOT EXISTS sync_snapshot_meta_owner_idx",
		"ON sync_snapshot_meta (user_id, created_at)",
		// The header's no-vault-key claim, pinned as text so a future edit that
		// copies vault-key material into a snapshot fails here.
		"NEVER sync_vault_keys",
	} {
		if !strings.Contains(sql, want) {
			t.Errorf("%s is missing %q:\n%s", syncSnapshotsMigration, want, sql)
		}
	}

	// The records table must never reference sync_vault_keys in a statement:
	// snapshots contain sync_records only.
	statements := stripSQLComments(sql)
	for _, stmt := range strings.Split(statements, ";") {
		if strings.Contains(stmt, "sync_vault_keys") {
			t.Errorf("%s references sync_vault_keys in a statement; snapshots contain "+
				"sync_records only, never vault-key material:\n%s",
				syncSnapshotsMigration, stmt)
		}
	}
}

// TestSyncSnapshotsMigrationForbiddenSet pins what the file must never
// contain: destructive statements (DownUnsupported makes a drop permanent),
// bound parameters (applyOne sends the file over the simple query protocol),
// and a trailing comment (a statement scanner reads it as an unfinished file).
func TestSyncSnapshotsMigrationForbiddenSet(t *testing.T) {
	sql, err := Read(syncSnapshotsMigration)
	if err != nil {
		t.Fatalf("Read(%s) returned an error: %v", syncSnapshotsMigration, err)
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
		"CREATE TRIGGER",
		"CREATE FUNCTION",
	} {
		if strings.Contains(statements, unwanted) {
			t.Errorf("%s contains %q, which this migration forbids; see the test's doc comment\n%s",
				syncSnapshotsMigration, unwanted, sql)
		}
	}

	// The file must end on the last index's semicolon, not on a comment.
	trimmed := strings.TrimRight(sql, " \t\r\n")
	if !strings.HasSuffix(trimmed, ";") {
		t.Errorf("%s must end on DDL semicolon, ends on %q: a migration file must not end on "+
			"a comment — a statement scanner reads a trailing comment as an unfinished file",
			syncSnapshotsMigration, trimmed[max(0, len(trimmed)-40):])
	}
}

// TestSyncSnapshotsMigrationKeepsSQLCommentStyle pins the package-wide rule
// locally as well: PostgreSQL receives this file verbatim.
func TestSyncSnapshotsMigrationKeepsSQLCommentStyle(t *testing.T) {
	sql, err := Read(syncSnapshotsMigration)
	if err != nil {
		t.Fatalf("Read(%s) returned an error: %v", syncSnapshotsMigration, err)
	}
	for i, line := range strings.Split(sql, "\n") {
		if at := indexOutsideLiterals(line, "//"); at >= 0 {
			t.Errorf("%s:%d uses a Go-style `//` comment; use `--` instead",
				syncSnapshotsMigration, i+1)
		}
	}
}

// TestSyncSnapshotsMigrationLeavesEarlierFilesUnchanged pins the historical
// boundary: the snapshot tables must not appear in any earlier migration, and
// no earlier migration may be widened to carry them.
func TestSyncSnapshotsMigrationLeavesEarlierFilesUnchanged(t *testing.T) {
	for _, name := range []string{
		totalSyncMigration,
		notificationQueueControlMigration,
	} {
		sql, err := Read(name)
		if err != nil {
			t.Fatalf("Read(%s) returned an error: %v", name, err)
		}
		for _, needle := range []string{"sync_snapshot_meta", "sync_snapshot_records"} {
			if strings.Contains(sql, needle) {
				t.Errorf("%s now contains %s; the snapshot tables belong in %s, not in historical %s",
					name, needle, syncSnapshotsMigration, name)
			}
		}
	}
}
