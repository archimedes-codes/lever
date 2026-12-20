package migrations

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// This file is the first EXECUTABLE enforcement of a schema rule in this repo.
// 0002_users_and_owner.sql says so about itself, plainly: "Nothing in the tree
// would fail if someone 'helpfully' moved this DDL into 0001". Every rule the
// migrations carried until now is a comment plus a reviewer's attention, and a
// comment cannot fail a build.
//
// WHAT THESE TESTS CANNOT PROVE, stated because a reader who takes them further
// is misled by them rather than protected by them: they prove what the EMBEDDED
// migration FILES declare. They do not prove that a live database has the column.
// A deployed instance whose schema_migrations predates a file, a hand-applied
// DDL, a restored dump, or a search_path that resolves elsewhere can all differ
// from anything asserted here, and none of those would show up. Only an
// `//go:build integration` test could prove the latter, by reading
// information_schema.columns after migrations.Up — the precedent for that exact
// query is internal/store/store_pairing_integration_test.go, which asserts both
// owner columns' nullability against the catalog rather than against the file text.
//
// Every test below enumerates Names() rather than naming files, because a test
// that reads three named files cannot see a fourth, and the fourth is the one a
// future card adds. Names() is also the list Up() applies, so a migration nobody
// thought to include here is still checked.
//
// The assertions are regexes over the file text, not a SQL parser, and they lean
// on a convention this repo keeps: a column appears in a migration as DDL —
// `ADD COLUMN [IF NOT EXISTS] <name> <type>`, wrapped over lines or not — or as a
// bare `<name> <type> ...` line inside a CREATE TABLE block, never in prose,
// because a comment line begins `-- `. That is what lets `scope` and `expires_at`
// be counted without matching the sentences that explain them.

// scopeColumnDDL matches an `ADD COLUMN [IF NOT EXISTS] scope` declaration. The
// word "scope" alone appears in prose comments, so a bare substring search would
// match a paragraph arguing about the decision and pass for a column; anchoring
// on the declaration is what counts columns instead of sentences.
//
// NOT anchored at the line start, and that is a real bug this file nearly shipped
// with: 0005's ALTER is wrapped over two lines, so its `ADD COLUMN` is indented
// and a `^\s*ADD COLUMN` regex cannot see it. Anchoring was the wrong trade — it
// made the assertion blind to the one statement it exists to catch — so the
// anchor is the declaration itself and the TABLE scoping is done by
// devicesTableDDL below instead. Both tests were mutation-checked afterwards:
// adding a scope column to devices, or an expires_at to devices, fails the test
// that names it.
var scopeColumnDDL = regexp.MustCompile(`(?i)\bADD COLUMN(?:\s+IF NOT EXISTS)?\s+scope\b`)

// expiresAtColumnDDL matches an `ADD COLUMN [IF NOT EXISTS] expires_at`
// declaration, for the same reason and under the same caveat as above.
var expiresAtColumnDDL = regexp.MustCompile(`(?i)\bADD COLUMN(?:\s+IF NOT EXISTS)?\s+expires_at\b`)

// devicesTableDDL matches the statements whose target is `devices`, up to and
// including their terminating semicolon: the CREATE TABLE block (0001) and the
// ALTERs (0002, 0003, and this card's). The `ALTER TABLE devices` alternative
// anchors on a word boundary, so 0002's `ALTER TABLE pairing_codes` is not
// reachable from it — which is the whole reason the pairing_codes columns do not
// land in the set below.
var devicesTableDDL = regexp.MustCompile(`(?is)ALTER TABLE devices\b[^;]*;|CREATE TABLE IF NOT EXISTS devices\b[^;]*;`)

// scopeStatementsForOtherTables returns every `ADD COLUMN ... scope` declaration
// in one migration that is NOT inside a statement naming a table this repo has
// DECIDED to carry the dimension. That is the "invented the dimension twice"
// case: a scope column on a third table, which 0002_users_and_owner.sql does not
// reserve — it reserves per-device scope for devices alone, and card #39 added
// pairing_codes as a second, separately argued home for it.
//
// IT SKIPS TWO TABLES NOW RATHER THAN ONE, and the reason is not that the
// assertion got weaker. There was a time when `devices` was the only table the
// dimension could be invented on, so "any other table" was a precise description
// of the failure; the dimension now has two decided homes and a statement naming
// either of them is the shape the schema is supposed to have. What the assertion
// is FOR has not changed at all: catching a scope column on a THIRD table, where
// the same permission dimension would exist a third time under a third name and
// no ADR would say why.
//
// The statement is recovered by walking back to the previous semicolon rather
// than by matching `ALTER TABLE <x>`, because the table name can be on the line
// before the declaration and this repo wraps ALTERs over two lines.
func scopeStatementsForOtherTables(sql string) []string {
	var others []string
	for _, match := range scopeColumnDDL.FindAllStringIndex(sql, -1) {
		start := 0
		if i := strings.LastIndex(sql[:match[0]], ";"); i >= 0 {
			start = i + 1
		}
		end := len(sql)
		if i := strings.Index(sql[match[0]:], ";"); i >= 0 {
			end = match[0] + i
		}
		if stmt := sql[start:end]; !mentionsDevices(stmt) && !mentionsPairingCodes(stmt) {
			others = append(others, strings.TrimSpace(stmt))
		}
	}
	return others
}

// bareDevicesColumnDDL matches a `devices` column declared in the CREATE TABLE
// block itself, which is the one place a column name carries no `ADD COLUMN` to
// anchor on: `token_hash  text        NOT NULL UNIQUE`. It runs over the whole
// file rather than over one statement, which is what makes the type requirement
// load-bearing — a comment line begins `-- `, so `^` plus a word plus a type name
// matches prose nowhere. 0001 is the only file with such a block, so the anchor is
// the column name and the type together.
var bareDevicesColumnDDL = regexp.MustCompile(`(?im)^\s*(\w+)\s+(?:text|timestamptz|timestamp|integer|bigint|boolean|uuid|jsonb)\b`)

// columnDecl matches an `ADD COLUMN [IF NOT EXISTS] <name> <type>` declaration.
// Not anchored at the line start, for the reason recorded above scopeColumnDDL:
// 0005's ALTER is wrapped, so an anchored pattern is blind to it.
var columnDecl = regexp.MustCompile(`(?i)\bADD COLUMN(?:\s+IF NOT EXISTS)?\s+(\w+)\s+\w+`)

// devicesScopeMigration is the one file that adds the column to `devices`. Naming it is what lets
// the assertions below say WHICH migration owns the column rather than only that some migration
// does.
const devicesScopeMigration = "0005_devices_scope.sql"

// pairingCodesScopeMigration is the one file that adds the column to `pairing_codes`, the
// sibling of devicesScopeMigration above for the same reason: the census names its owners rather
// than only counting them, so a DDL that moved to another file fails with the file's name in the
// message. Card #39 added it, and 0005_devices_scope.sql's header is where a reader is told the
// per-code column was that follow-up card's to add.
const pairingCodesScopeMigration = "0011_pairing_code_scope.sql"

// allMigrations reads every embedded migration into a map, keyed by filename.
func allMigrations(t *testing.T) map[string]string {
	t.Helper()

	all, err := All()
	if err != nil {
		t.Fatalf("All() returned an error: %v", err)
	}
	if len(all) == 0 {
		t.Fatal("All() returned no migrations, want at least the baseline")
	}

	files := make(map[string]string, len(all))
	for _, m := range all {
		files[m.Name] = m.SQL
	}
	return files
}

// TestScopeColumnsAreAddedOncePerTableAndNowhereElse walks every embedded migration
// and asserts that EACH table's scope column is added by exactly ONE file — that
// file being 0005_devices_scope.sql for `devices` and 0011_pairing_code_scope.sql
// for `pairing_codes` — and that the dimension is not invented on a third table.
//
// Three failures are worth failing on. A second migration adding a table's column
// means a second card reached for the same dimension without reading this one,
// and PostgreSQL takes the first ADD COLUMN and fails the second with 42701 —
// migrations.Up runs on every start, so that is a lever that will not boot. A
// scope column added to some OTHER table means the dimension was invented twice,
// and 0002_users_and_owner.sql calls per-device scope "a pure additive ALTER when
// it is decided", so the decided shape is one column per table that was decided
// to carry it. And a column that MOVED to a file other than the one its header
// names fails here with both names in the message.
//
// IT WAS TestDevicesScopeColumnIsAddedOnceAndNowhereElse, and the rename follows
// the assertion rather than the other way round: with two decided homes for the
// dimension, "the devices column is added once" is now one half of a two-table
// rule, and a name that described only the half would hide the half.
//
// What this test does NOT do is fail on a file that merely MENTIONS "devices" and
// "scope" without declaring the column. That was the first draft, and it is the
// wrong assertion: 0002_users_and_owner.sql and ADR 0002's own words put both
// words in the same sentence, so the check fires on prose that exists to explain
// the decision. TestDevicesColumnSetIsPinned is where a column that should not be
// there is caught, by name.
//
// AND it does not fail on the comments a migration writes about the column, which
// is a real constraint on those comments rather than a property of this test:
// scopeColumnDDL runs over RAW FILE TEXT, so a header that quoted the declaration
// would count as a declaration. 0011_pairing_code_scope_test.go pins that rule
// from the other side.
func TestScopeColumnsAreAddedOncePerTableAndNowhereElse(t *testing.T) {
	files := allMigrations(t)

	// Each table's scope column, and the one file allowed to declare it. The matcher
	// is a field on the entry rather than a switch on the table's name, so the pair of
	// matchers stays beside the pair of tables it belongs to.
	type scopeColumnOwner struct {
		table     string
		migration string
		owner     string
		mentions  func(statement string) bool
	}
	owners := []scopeColumnOwner{
		{
			table:     "devices",
			migration: devicesScopeMigration,
			owner:     "0002_users_and_owner.sql",
			mentions:  mentionsDevices,
		},
		{
			table:     "pairing_codes",
			migration: pairingCodesScopeMigration,
			owner: "0005_devices_scope.sql, which named per-code scope as the follow-up " +
				"card's additive ALTER",
			mentions: mentionsPairingCodes,
		},
	}

	// Which files add a scope column AT ALL, and which of them name a table nobody
	// decided to carry the dimension.
	var adding []string
	for _, name := range sortedNames(files) {
		sql := files[name]
		if !scopeColumnDDL.MatchString(sql) {
			continue
		}
		adding = append(adding, name)
		for _, other := range scopeStatementsForOtherTables(sql) {
			t.Errorf("%s adds a scope column to a table no ADR reserves (%s). "+
				"0002_users_and_owner.sql reserves per-device scope for devices alone and "+
				"card #39 added pairing_codes as the second decided home, so a scope column "+
				"on a THIRD table is the dimension invented twice",
				name, other)
		}
	}

	if len(adding) == 0 {
		t.Fatal("no migration adds a scope column, so neither the devices column ADR 0005 " +
			"decided nor the pairing_codes column card #39 exists to add is in the schema")
	}

	// PER TABLE, the same rule read from the other side: for each decided table, exactly
	// one file may declare its scope column, and it must be the file that owns it.
	//
	// THE TABLE IS READ OFF THE STATEMENT'S OWN TARGET, which is the whole reason this
	// half is written as a recovery rather than as a search. 0011's header NAMES
	// `devices` — it cites 0005_devices_scope.sql's hand-off and its DEFAULT — so a
	// test that asked "does this file mention devices" would score that prose as a
	// second declaration on devices and fail a file written to do the opposite. The
	// declaration is what counts, and the table it lands on is the table the statement
	// it sits in names: the same walk-back scopeStatementsForOtherTables does, and the
	// same reason its doc gives for not matching `ALTER TABLE <x>` directly — this
	// repo wraps an ALTER over two lines, so the target and the declaration are not on
	// one line and a line-anchored pattern is blind to the statement it exists to see.
	for _, owner := range owners {
		var found []string
		for _, name := range sortedNames(files) {
			sql := files[name]
			for _, match := range scopeColumnDDL.FindAllStringIndex(sql, -1) {
				start := 0
				if i := strings.LastIndex(sql[:match[0]], ";"); i >= 0 {
					start = i + 1
				}
				end := len(sql)
				if i := strings.Index(sql[match[0]:], ";"); i >= 0 {
					end = match[0] + i
				}
				if owner.mentions(sql[start:end]) {
					found = append(found, name)
					break
				}
			}
		}
		if len(found) == 0 {
			t.Errorf("no migration adds a scope column to %s, so the column %s exists to add "+
				"is not in the schema at all", owner.table, owner.migration)
			continue
		}
		if len(found) != 1 || found[0] != owner.migration {
			t.Errorf("migrations adding a scope column to %s = %v, want exactly [%s]: a "+
				"second one fails at boot with 42701 because Up() runs on every start, and "+
				"the wrong file here means the DDL is not where its header says it is. %s "+
				"is the file that owns it",
				owner.table, found, owner.migration, owner.owner)
		}
	}
}

// TestDevicesHasNoExpiryColumn asserts that no migration gives `devices` an
// `expires_at`. This is the pin ADR 0002 asks for and cannot have: TestReadBaseline
// lists "expires_at" as a REQUIRED substring of 0001_init.sql, and
// pairing_codes.expires_at satisfies it, so nothing in the tree would fail if a
// device grew one. ADR 0002 warns a reader about exactly that confusion — it
// decides lever device tokens have no expiry, and pairing_codes' expiry is a
// different thing that shares a file — and this test is the executable form of
// that decision.
//
// Scoped to the statements whose target is `devices`, so pairing_codes.expires_at
// does not fail it on the column that is supposed to be there. That scoping is
// also what makes this test worth writing rather than a restatement of a
// substring check: the only existing assertion about `expires_at` in this package
// is a required-substring list over 0001_init.sql, which the codes table
// satisfies, so a device expiry would hide inside a green run.
//
// A mutation check, run while writing it: adding `ALTER TABLE devices ADD COLUMN
// IF NOT EXISTS expires_at timestamptz` to any migration fails this test and
// leaves every other test in the package passing.
func TestDevicesHasNoExpiryColumn(t *testing.T) {
	files := allMigrations(t)

	for _, name := range sortedNames(files) {
		for _, stmt := range devicesTableDDL.FindAllString(files[name], -1) {
			for _, match := range expiresAtColumnDDL.FindAllString(stmt, -1) {
				t.Errorf("%s gives devices an expires_at column. ADR 0002 decides lever "+
					"device tokens have NO expiry, and nothing else in the tree would catch "+
					"it: pairing_codes.expires_at is a required substring of 0001_init.sql, "+
					"so a device expiry hides inside a baseline assertion that is meant to "+
					"protect the codes table\nstatement: %s", name, strings.TrimSpace(match))
			}
		}
	}
}

// TestDevicesColumnSetIsPinned asserts the eight-column set `devices` carries
// after this card: id, name, created_at, token_hash, revoked_at
// (0001_init.sql), user_id (0002_users_and_owner.sql), last_used_at
// (0003_devices_last_used_at.sql) and scope (0005_devices_scope.sql).
//
// The count is RE-DERIVED from the migration files rather than trusted from this
// comment, and reading the four files that exist today is what makes eight the
// right answer rather than seven: 0004_users_provisioning_and_sessions.sql
// mentions devices three times and adds no devices column at all — all three are
// comments about hashing, ownership and last_used_at. ADR 0002's body says five
// and its addendum says six; both omit user_id, which 0002_users_and_owner.sql
// added six days before the ADR was written. Both numbers were true when written
// and neither is a test: this assertion is the only place the count can be kept
// true.
//
// The check runs in both directions. A column in the set that no migration
// declares means the auth seam reads a column the schema does not have; a column
// no migration declares that the set does not list means schema for a query that
// does not exist, which is the thing 0002_users_and_owner.sql forbids.
func TestDevicesColumnSetIsPinned(t *testing.T) {
	files := allMigrations(t)

	want := []string{
		"id",
		"name",
		"created_at",
		"token_hash",
		"revoked_at",
		"user_id",
		"last_used_at",
		"scope",
	}

	got := map[string]string{}
	for _, name := range sortedNames(files) {
		// Columns added to devices by an ALTER, in whichever file added them.
		for _, stmt := range devicesTableDDL.FindAllString(files[name], -1) {
			for _, match := range columnDecl.FindAllStringSubmatch(stmt, -1) {
				if err := recordDevicesColumn(got, match[1], name); err != nil {
					t.Error(err.Error())
				}
			}
		}

		// And the block 0001 declares, whose columns carry no ADD COLUMN to key on.
		// Attributed to the file that declares the block, not to the block's own
		// text: 0001_init.sql is the whole baseline, and pairing_codes' five columns
		// live in the same file. That is why the block's own column names are
		// collected rather than the whole file's, and why pairing_codes'
		// code_hash, device_name and consumed_at are not in the set.
		if block := devicesCreateBlock(files[name]); block != "" {
			for _, match := range bareDevicesColumnDDL.FindAllStringSubmatch(block, -1) {
				if err := recordDevicesColumn(got, match[1], name); err != nil {
					t.Error(err.Error())
				}
			}
		}
	}

	for _, col := range want {
		if _, ok := got[col]; !ok {
			t.Errorf("devices is missing the column %q, which the auth seam and the "+
				"management routes read", col)
		}
	}
	for _, col := range sortedKeys(got) {
		if !containsString(want, col) {
			t.Errorf("devices has the column %q (declared in %s), which is not in the "+
				"pinned eight-column set; a column nobody reads is schema for a query that "+
				"does not exist, and 0002_users_and_owner.sql forbids it", col, got[col])
		}
	}
	if len(got) != len(want) {
		t.Errorf("devices has %d columns (%v), want %d (%v)", len(got), sortedKeys(got), len(want), want)
	}
}

// TestDevicesScopeDefaultIsTheSharedSpelling pins the DEFAULT the scope column
// ships with: `DEFAULT 'lever:device'`, spelled exactly that way, in exactly one
// place in the embedded migrations. It is the third of the three spellings 0005's
// header names — auth.ScopeDevice, store's defaultDeviceScope and this one — and
// the other two already have pins in their own packages
// (internal/auth's scope test and internal/store's TestDefaultDeviceScope). The
// SQL literal had none, so a future migration edit that reworded the default — a
// different string, or a second DEFAULT clause on devices — passed every test in
// the tree and left every device's scope unmatchable against the constant the
// verifier compares it to. That is a lockout with no migration that could repair
// it, which is why the sentence above is worth a test rather than only a comment.
//
// WHAT IT DOES NOT PROVE, in the spirit of this file's header: it proves what the
// EMBEDDED FILE declares, not what a live database holds. A deployed instance
// whose scope column predates this literal, or a hand-applied DDL, can differ
// from it without any test here showing it.
//
// Scanned over EVERY embedded migration rather than only 0005, so a second
// DEFAULT on devices anywhere is caught too — the same reasoning
// TestDevicesScopeColumnIsAddedOnceAndNowhereElse gives for enumerating Names()
// rather than naming files.
func TestDevicesScopeDefaultIsTheSharedSpelling(t *testing.T) {
	files := allMigrations(t)

	const wantDefault = "DEFAULT 'lever:device'"

	got := map[string]int{}
	for _, name := range sortedNames(files) {
		// Counted over the statements whose target is devices, not over the whole
		// file, so the count is about this column and not about the word DEFAULT
		// anywhere a migration happens to use it.
		for _, stmt := range devicesTableDDL.FindAllString(files[name], -1) {
			got[name] += strings.Count(stmt, wantDefault)
		}
	}

	if files[devicesScopeMigration] == "" {
		t.Fatalf("%s is not among the embedded migrations, so the column this card adds "+
			"is not where its header says it is; embedded files: %v",
			devicesScopeMigration, sortedNames(files))
	}
	if n := got[devicesScopeMigration]; n != 1 {
		t.Errorf("%s declares %q %d times, want exactly 1: %q must stay byte-identical to "+
			"auth.ScopeDevice and to store's defaultDeviceScope, or every device's scope is "+
			"unmatchable against the constant the verifier compares it to",
			devicesScopeMigration, wantDefault, n, wantDefault)
	}
	// And no OTHER migration carries a devices DEFAULT of its own, which would be a
	// second spelling of a constant three packages share.
	for _, name := range sortedNames(files) {
		if name == devicesScopeMigration || got[name] == 0 {
			continue
		}
		t.Errorf("%s also declares %q on devices: the scope default belongs to %s alone, and a "+
			"second DEFAULT is a second spelling of a constant three packages share",
			name, wantDefault, devicesScopeMigration)
	}
}

// recordDevicesColumn adds one column to the set, or reports the duplicate. A
// column declared twice is not a style problem: the second ADD COLUMN fails at
// boot with 42701, and migrations.Up runs on every start, so lever would not
// start.
func recordDevicesColumn(got map[string]string, col, file string) error {
	if prev, dup := got[col]; dup {
		return fmt.Errorf("devices column %q is declared twice, in %s and in %s; a second "+
			"ADD COLUMN of the same name fails at boot with 42701", col, prev, file)
	}
	got[col] = file
	return nil
}

// devicesCreateBlock returns the `CREATE TABLE IF NOT EXISTS devices (...)` block
// of a migration, or "" when the file has none. Only 0001 has one.
var devicesCreateBlockRe = regexp.MustCompile(`(?is)CREATE TABLE IF NOT EXISTS devices\b.*?;`)

func devicesCreateBlock(sql string) string {
	return devicesCreateBlockRe.FindString(sql)
}

// mentionsDevices reports whether a statement's target is devices. The word
// boundary is on the left, so `pairing_codes` does not match.
var devicesTarget = regexp.MustCompile(`(?i)\bdevices\b`)

func mentionsDevices(statement string) bool {
	return devicesTarget.MatchString(statement)
}

// pairingCodesTarget is the sibling of devicesTarget for the second table that
// carries a scope column. Card #39's `pairing_codes` column is what made it
// necessary: `pairing_codes` does not CONTAIN the substring `devices`, so the
// devices pattern never matched its statement, and a scope declaration on it read
// as "a scope column on some other table" — the dimension invented twice — in a
// file written to add exactly that column.
//
// The word boundary matters in both directions here: it keeps `pairing_codes_idx`
// and any other identifier from matching, the same way devicesTarget's does.
var pairingCodesTarget = regexp.MustCompile(`(?i)\bpairing_codes\b`)

func mentionsPairingCodes(statement string) bool {
	return pairingCodesTarget.MatchString(statement)
}

func sortedNames(m map[string]string) []string {
	names := make([]string, 0, len(m))
	for name := range m {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func containsString(haystack []string, needle string) bool {
	for _, s := range haystack {
		if s == needle {
			return true
		}
	}
	return false
}
