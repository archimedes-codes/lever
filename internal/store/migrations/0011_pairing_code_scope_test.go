// 0011_pairing_code_scope.sql's shape and discovery pins.
//
// It follows 0010_control_commands_test.go's shape for the reason that file's own header gives:
// a migration is the artefact a future reader consults, and the comments in it carry the argument
// for each shape as much as the DDL does. The census lives in migrations_scope_test.go and is not
// restated here — this file pins WHAT THIS ONE FILE declares, and the census pins that no SECOND
// file declares the same dimension on the same table.
//
// THE FORBIDDEN LISTS ARE WRITTEN OUT HERE RATHER THAN COPIED, per the copy trap
// migrations_queue_test.go's header names for 0009: a list lifted from a neighbouring file asserts
// shapes that are correct THERE. This file's list is specific to a one-statement additive ALTER:
//
//   - The destructive tokens are checked over STATEMENTS rather than over the file, because
//     migrations_scope_test.go's header records the convention this repo keeps — a column appears
//     as DDL or never in prose — and because 0011's own header has to SAY "down migration" and
//     "forward-fixing" in order to argue the permanence. The technique is the one
//     TestControlCommandsMigrationIsAdditive and migrations_email_test.go's additive test both
//     use: stripSQLComments over the file, then the token search.
//   - `CREATE INDEX` is refused for a reason 0010's DDL does not have: 0011 ADDS a column and
//     creates no table, so an index here would need a query that does not exist yet, which is the
//     rule 0002_users_and_owner.sql and 0005_devices_scope.sql both state.
//   - `lever:sync` is refused in THIS file's DDL and nowhere else: the default's whole job is to
//     give a code minted before this file — and every code the website mints, whose form has no
//     scope field — a device every route accepts. A second spelling of the default is the drift
//     0005_devices_scope.sql's header exists to prevent.
package migrations

import (
	"strings"
	"testing"
)

// pairingCodeScopeMigration is the filename, spelled here so the tests below read as one
// vocabulary — controlCommandsMigration's own comment states the reason the filename is a constant
// rather than a literal, and migrations_scope_test.go reuses it for the census's newest-file
// assertion rather than spelling it a second time in this package.
const pairingCodeScopeMigration = "0011_pairing_code_scope.sql"

// TestPairingCodeScopeMigrationIsDiscovered is the acceptance criterion a file that is present but
// skipped fails.
//
// runner.go's migrationName regex is `^\d{4}_[a-z0-9_]+\.sql$` and Names() reads the embed through
// it, so a filename one character off — a capital, a dash, a fifth digit — is silently absent from
// the run and Up() never applies it. Then pairing_codes has no scope column, the seam card's INSERT
// fails with 42703 on every mint, and the cause is a filename nobody looked at.
//
// THE COUNT IS PINNED HERE AND IN THE FOUR SIBLING FILES, and every one of them moves with every
// card that adds a migration. NEITHER IS FINDABLE BY GREPPING FOR "migration count" — there is no
// test named for the count and no constant for it, the integer literals are the whole pin — which
// is why this comment says so.
func TestPairingCodeScopeMigrationIsDiscovered(t *testing.T) {
	names, err := Names()
	if err != nil {
		t.Fatalf("Names() returned an error: %v", err)
	}

	found := false
	for _, name := range names {
		if name == pairingCodeScopeMigration {
			found = true
		}
	}
	if !found {
		t.Fatalf("Names() = %v, want it to include %s — a file Names() skips is a file "+
			"Up() never applies, and the migrationName regex is %q",
			names, pairingCodeScopeMigration, migrationName)
	}

	if len(names) != 14 {
		t.Errorf("Names() has %d migrations (%v), want 14 — the schema is 0001..0014, and a "+
			"file that is not in that run means a card landed out of order", len(names), names)
	}
	if names[len(names)-1] != notificationQueueRecoveryAttemptsMigration {
		t.Errorf("Names() ends with %q, want %q last: 0014_notification_queue_recovery_attempts.sql is the newest; the newest migration applies last, and a "+
			"newest-file assertion that has not moved is a card that landed out of order — "+
			"the full list is %v", names[len(names)-1], notificationQueueRecoveryAttemptsMigration, names)
	}
}

// TestPairingCodeScopeMigrationIsAdditive keeps this file honest about what it can destroy.
// migrations.Down returns DownUnsupported, so anything destructive here is a shape lever cannot
// take back, and the column is NOT one the claim can survive losing: it is the only channel from a
// trusted caller into the device row the claim creates.
//
// WHAT IT DOES NOT PROVE, in migrations_scope_test.go's spirit: it proves what the EMBEDDED FILE
// declares, not what a live database holds.
func TestPairingCodeScopeMigrationIsAdditive(t *testing.T) {
	sql, err := Read(pairingCodeScopeMigration)
	if err != nil {
		t.Fatalf("Read(%s) returned an error: %v", pairingCodeScopeMigration, err)
	}
	if strings.TrimSpace(sql) == "" {
		t.Fatalf("Read(%s) returned empty SQL", pairingCodeScopeMigration)
	}

	// THE CHECK IS OVER STATEMENTS, NOT OVER THE FILE — the stripSQLComments technique
	// migrations_email_test.go's additive test names. This file's header has to SAY
	// "forward-fixing" and quote 0002's index rule in order to argue the shape, and a
	// file-text check would fail on a correctly-written file.
	statements := strings.ToUpper(stripSQLComments(sql))

	for _, forbidden := range []string{"DROP TABLE", "DROP COLUMN", "ALTER COLUMN", "RENAME"} {
		if strings.Contains(statements, forbidden) {
			t.Errorf("%s's DDL contains %q: migrations.Down refuses, so a destructive "+
				"statement here is permanent", pairingCodeScopeMigration, forbidden)
		}
	}

	// ONE STATEMENT AND ONE COLUMN DECLARATION, counted rather than listed: the file's
	// subject is a single additive ALTER, so a second one is a second dimension nobody
	// argued for, and the census in migrations_scope_test.go is what catches a scope
	// column on a THIRD table rather than here.
	if got := strings.Count(statements, ";"); got != 1 {
		t.Errorf("%s declares %d statements, want exactly 1: this card adds one column and "+
			"nothing else, and a second statement is a second schema change this ADR does "+
			"not record", pairingCodeScopeMigration, got)
	}
	if got := strings.Count(statements, "ADD COLUMN"); got != 1 {
		t.Errorf("%s declares %d columns, want exactly 1 (scope): a second column is schema "+
			"for a query that does not exist, which is the rule 0002_users_and_owner.sql "+
			"keeps and 0005_devices_scope.sql applied to its own header",
			pairingCodeScopeMigration, got)
	}

	// NO INDEX, for the reason the file's own header states: no query in card #39 filters,
	// sorts or joins on the column, and 0002_users_and_owner.sql's rule is to add one when
	// a query needs it rather than before.
	if strings.Contains(statements, "CREATE INDEX") {
		t.Errorf("%s creates an index: no query in card #39 filters, sorts or joins on the "+
			"column, and 0002_users_and_owner.sql's rule is to add an index when a query "+
			"needs it rather than before", pairingCodeScopeMigration)
	}

	// NO BOUND PARAMETER ANYWHERE: migrations take none by construction, and applyOne
	// sends the file over the SIMPLE query protocol, which cannot carry arguments at all.
	if strings.Contains(statements, "$1") {
		t.Errorf("%s contains a bound parameter: applyOne sends the file over the simple "+
			"query protocol, which cannot carry arguments", pairingCodeScopeMigration)
	}
}

// TestPairingCodeScopeMigrationCarriesTheSharedDefault pins the DEFAULT the column ships with:
// `DEFAULT 'lever:device'`, spelled exactly that way, and `lever:sync` absent from the file's DDL.
//
// The reason the spelling is asserted rather than merely produced is 0005_devices_scope.sql's
// header: the string is written several times on purpose, because internal/store may not import
// internal/auth, and a second spelling of it — a different string, or a default that named the
// sync member instead — fails no build and hands every code minted before this file a device that
// no route accepts. That is the drift the shared constant exists to prevent, so the literal is
// the assertion.
//
// The DEFAULT's scope is THIS file's statements only, not the tree's: migrations_scope_test.go's
// TestDevicesScopeDefaultIsTheSharedSpelling counts the same literal over the statements whose
// target is `devices`, and an ALTER of pairing_codes is not one of them, so the two counts are
// independent by construction rather than by coordination.
func TestPairingCodeScopeMigrationCarriesTheSharedDefault(t *testing.T) {
	sql, err := Read(pairingCodeScopeMigration)
	if err != nil {
		t.Fatalf("Read(%s) returned an error: %v", pairingCodeScopeMigration, err)
	}

	statements := stripSQLComments(sql)

	const wantDefault = "DEFAULT 'lever:device'"
	if n := strings.Count(statements, wantDefault); n != 1 {
		t.Errorf("%s declares %q %d times, want exactly 1: the literal must stay "+
			"byte-identical to auth.ScopeDevice, to store's defaultDeviceScope and to "+
			"0005_devices_scope.sql's DEFAULT, or a device born from this column holds a "+
			"scope no route accepts", pairingCodeScopeMigration, wantDefault, n)
	}

	// AND NOT THE SECOND MEMBER'S VALUE. A `lever:sync` default here would make every code
	// minted before this file — and every code the website mints, whose form has one
	// input — produce a device that passes the three `/v1/sync*` requirements and is
	// refused by the other eleven keys. ADR 0014 records that consequence.
	if strings.Contains(strings.ToUpper(statements), "LEVER:SYNC") {
		t.Errorf("%s's DDL defaults the column to the sync member: the default's job is to "+
			"give every code minted before this file a device every route accepts, and a "+
			"device holding only the sync member is 403'd on the other eleven keys in "+
			"routeScopes", pairingCodeScopeMigration)
	}
}

// TestPairingCodeScopeMigrationCarriesNoDDLInItsComments is the pin for a trap this package
// measured rather than theorised: the census in migrations_scope_test.go runs `scopeColumnDDL`
// over RAW FILE TEXT with comments unstripped, so a header comment that QUOTED the statement it is
// explaining counts as a declaration. The sentence would read as a second `ADD COLUMN` of a scope
// column, the census would recover the surrounding "statement" — which is the comment plus the
// real ALTER — and the file would fail an assertion written to catch a THIRD table.
//
// So the rule this file's own header follows is stated here as a test: the words "ADD COLUMN"
// never appear in a comment line of a migration that declares the column. Comments begin `-- `
// and no SQL line in this repo's migrations does, so the split is the same one the file's
// convention rests on.
func TestPairingCodeScopeMigrationCarriesNoDDLInItsComments(t *testing.T) {
	sql, err := Read(pairingCodeScopeMigration)
	if err != nil {
		t.Fatalf("Read(%s) returned an error: %v", pairingCodeScopeMigration, err)
	}

	for i, line := range strings.Split(sql, "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "--") {
			continue
		}
		if strings.Contains(strings.ToUpper(trimmed), "ADD COLUMN") {
			t.Errorf("%s:%d quotes the declaration inside a comment: the census reads raw "+
				"file text with comments unstripped, so a comment containing those words "+
				"counts as a declaration and fails an assertion meant for a third table. "+
				"Refer to the column in words instead.\n    %s",
				pairingCodeScopeMigration, i+1, trimmed)
		}
	}
}
