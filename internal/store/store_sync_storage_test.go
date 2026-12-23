// The STORAGE PROBE's unit tests, mirroring store_sync_storage.go the way
// store_sync_vault_test.go mirrors store_sync_vault.go. They need no database;
// the two that do live in store_sync_storage_integration_test.go behind the
// `integration` build tag.
//
// WHY THESE ARE SQL-TEXT AND SHAPE ASSERTIONS, the reason store_sync_test.go's
// header gives: internal/store has ZERO fakes — there is no fake pool and no
// interface to stand in for one — so what a unit test here can pin is the
// statement text, the method shape and the SOURCE of the comments that carry the
// file's contract. Whether pg_total_relation_size really exceeds
// pg_relation_size on a TOASTed corpus, and whether an absent table really
// answers found == false rather than an error, are provable only against a real
// server.
//
// THE PROBE'S OWN STATEMENT SITS IN store_sync_records_sql.go beside the other
// sync statements rather than here, and that is not a mistake to tidy up: the
// file-header pins in store_sync_test.go read that file by name, and a statement
// whose whole argument is "this one is deliberately NOT tenant-scoped" wants to
// be read next to the six that are. What lives HERE is the row type and the
// method, which is exactly what store_sync_storage.go owns.
//
// IT DOES NOT IMPORT internal/sync, and must not: internal/store imports nothing
// of ours except internal/config (ARCHITECTURE.md's dependency rule), and a test
// file here that named a sync symbol would create the very import edge the
// production code is forbidden to have.

package store

import (
	"context"
	"reflect"
	"strings"
	"testing"
	"time"
)

// TestSyncStorageStatementSplitsTheThreeSizes is the statement-side pin, and
// every clause in it is the whole of the reason the probe exists.
//
// WHY THREE SIZES AND NOT ONE. `payload` is bytea against a 2,032-byte TOAST
// crossover (heaptoast.h; the tree's own figure is at
// docs/research/total-sync-design.md:75-76), so a dead payload costs a whole
// sealed record in TOAST while a dead heap version costs tens of bytes — the
// bytes a dead row occupies are overwhelmingly NOT in the main fork. The three
// functions in the projection answer three different questions and the
// differences between them ARE the signal:
//
//   - pg_relation_size(c.oid) is the MAIN FORK ONLY. It cannot see TOAST, by
//     definition rather than by omission.
//   - pg_relation_size(c.reltoastrelid) is the payload's own home, addressed by
//     the catalog pointer rather than by a guess at its name.
//   - pg_total_relation_size(c.oid) already folds TOAST and the indexes in, so
//     total minus main IS the non-heap footprint — which is the cheap reading of
//     "where did the bytes go".
//
// AND pg_stat_user_tables IS THE REASON THE CATALOG COLUMNS ARE HERE AT ALL: it
// filters `schemaname !~ '^pg_toast'`, so the TOAST relation is never its own row
// there and n_dead_tup cannot see the payload at any size. stat_dead_tup is a
// heap-only number, and a reader who is not told that will read a small one as
// "the table is clean".
//
// THE TO_REGCLASS HALF OF THIS TEST IS ALSO THE PROBE'S CONTRACT WITH A
// DEPLOYMENT THAT HAS NOT APPLIED 0007: to_regclass returns NULL rather than
// raising, so `c.oid = NULL` matches no row and the read comes back empty. A
// `FROM sync_records` in the same position would answer SQLSTATE 42P01, and a
// sweeper would log an Error per tick against a legal configuration. The
// behavioural half is TestSyncStorageStatReportsAnAbsentTableAsNotFound in
// store_sync_storage_integration_test.go.
func TestSyncStorageStatementSplitsTheThreeSizes(t *testing.T) {
	sql := selectSyncStorageStatSQL

	// THE READ IS THE CONSTANT'S VALUE AND NOT THE FILE. The constant's doc
	// comment MUST name the column it refuses to select — that comment is the
	// reason a future reader does not "complete" the projection — so a pin that
	// read store_sync_records_sql.go the way the source pins in store_sync_test.go
	// do would fail against a statement that obeys the rule perfectly. Reading the
	// value is the only way to assert what the STATEMENT selects.
	for _, want := range []string{
		"pg_relation_size",
		"reltoastrelid",
		"pg_total_relation_size",
		"n_dead_tup",
		"n_tup_hot_upd",
		"last_autovacuum",
		"to_regclass",
	} {
		if !strings.Contains(sql, want) {
			t.Errorf("selectSyncStorageStatSQL does not contain %q:\n%s", want, sql)
		}
	}
	// And the one column a storage probe must never select: it reads the catalog
	// and size functions, not the corpus. Asserted against the VALUE for the
	// reason above — and `payload` occurs nowhere in the constant, so this cannot
	// pass by accident.
	if strings.Contains(sql, "payload") {
		t.Errorf("selectSyncStorageStatSQL names the payload column; a storage probe "+
			"reads catalog columns and size functions and must never select the "+
			"corpus:\n%s", sql)
	}

	// THE THREE SIZES, each by the function that measures it, because the pair
	// that makes them distinct is the signal and a projection that lost one of
	// the three functions would still look plausible.
	for _, want := range []string{
		"pg_relation_size(c.oid)",
		"pg_relation_size(c.reltoastrelid)",
		"pg_total_relation_size(c.oid)",
	} {
		if !strings.Contains(sql, want) {
			t.Errorf("selectSyncStorageStatSQL does not project %s, so one of the three "+
				"sizes is missing and TOAST is invisible again:\n%s", want, sql)
		}
	}

	// AND THE CATALOG POINTER IS SELECTED BESIDE THE SIZES it addresses, which is
	// what lets a caller name the TOAST relation for an on-demand pgstattuple run.
	// pgstattuple does not walk TOAST itself and is not in postgres:16-alpine — no
	// migration in this tree creates an extension — so the pointer is carried and
	// the run stays a deliberate act rather than something a probe does.
	if !strings.Contains(sql, "c.reltoastrelid") {
		t.Errorf("selectSyncStorageStatSQL does not select reltoastrelid, so a caller "+
			"cannot name the TOAST relation:\n%s", sql)
	}

	// THE TABLE NAME IS UNQUALIFIED, on the reasoning migrations/runner.go:163-178
	// gives: an unqualified name resolves against the search path, which asks the
	// same question the next statement answers. A hardcoded `public.sync_records`
	// would look in the wrong place, and this package's integration tests run in
	// the private schema lever_pairing_test, never in public.
	if strings.Contains(strings.ToLower(sql), "public.sync_records") {
		t.Errorf("selectSyncStorageStatSQL hardcodes the schema, so it looks in public "+
			"rather than wherever the search path points:\n%s", sql)
	}

	// AND IT TAKES NO ARGUMENTS. The probe is deliberately whole-table: the
	// question is "how big is the table", not "how big is this user's corpus", and
	// a bound parameter would make it a per-user read that answers a different
	// question while costing a caller a scan it cannot bound.
	if strings.Contains(sql, "$1") {
		t.Errorf("selectSyncStorageStatSQL takes a bound parameter; the probe is "+
			"deliberately whole-table and a tenant filter would answer a different "+
			"question:\n%s", sql)
	}
	if strings.Contains(strings.ToLower(sql), "user_id") {
		t.Errorf("selectSyncStorageStatSQL filters by user_id; the ownership predicate "+
			"rule does not reach a catalog read, and this is the one sync statement "+
			"whose whole-table shape is deliberate:\n%s", sql)
	}
}

// TestSyncStorageStatIsTheStatementWithoutTheTenantPredicate is the pin on the
// absence, and it is here rather than beside the other statement pins in
// store_sync_storage_test.go because the pin it completes lives in
// store_sync_test.go: TestSyncStatementsOwnTheirUser enumerates the six
// statements an ownership predicate is a rule FOR, and this is the statement
// that is deliberately not in that set. Pinning it here keeps the two halves of
// one rule in one file, so a reader adding an eleventh tenant-scoped statement and
// a reader adding a second catalog probe meet the same sentence.
//
// WHAT IT PINS IS A COUNT AND AN ENUMERATION, and the first version of this test
// was neither: it looped over the six tenant-scoped statements and asked, inside
// the loop, whether the KEY equalled "selectSyncStorageStatSQL" — a string that
// cannot be in a literal written out with those six keys, so the branch was
// unreachable and the loop was decoration. The rule it was reaching for is real
// and it is store_sync.go's header, which counts "THE TEN … PLUS ONE catalog
// probe", so what is pinned here is that count: the sync statements are exactly
// these ten and this eleventh, and an ELEVENTH tenant-scoped statement or a SECOND
// probe reddens it. The ten are enumerated in full rather than derived from the
// two tests that own them, because a set built by copying those tests' maps would
// be red one way and green the other depending on whether the copy happened to
// include the probe — and the sentence this exists to keep has to fail if the
// ten become eleven.
//
// HOW THE SET IS ENUMERATED, since it cannot be a map literal: the sync stores are
// FOUR FILES and the statements are unexported constants, so there is no runtime
// registry to walk. Each file's source is read through the source readers
// store_sync_test.go and store_sync_vault_test.go already share, and the constant
// NAMES are scraped out of the declarations. That is a stronger claim than the map
// made and it is the only one that reaches a statement in a file neither of those
// tests enumerates: a new `…SQL` constant added to any of the four is caught
// whether or not anyone remembers to add it here.
//
// THE SECOND HALF says the statement is not tenant-scoped in fact, which
// TestSyncStorageStatementSplitsTheThreeSizes pins against the constant as well.
// Together the two leave no edit that can make this statement look scoped
// without reddening something.
func TestSyncStorageStatIsTheStatementWithoutTheTenantPredicate(t *testing.T) {
	// THE TEN, spelled as store_sync.go's header spells them: six over the records
	// and the sequence, four over the vault key.
	wantSyncStatements := map[string]bool{
		"allocateSyncVersionsSQL":    true, // store_sync.go
		"selectSyncManifestSQL":      true, // store_sync_manifest.go
		"upsertSyncRecordSQL":        true, // store_sync_records_sql.go
		"pullSyncRecordsSQL":         true,
		"syncRecordsRemainSQL":       true,
		"selectSyncRecordsForIDsSQL": true,
		"selectVaultKeySQL":          true, // store_sync_vault.go
		"selectWrappedVaultKeySQL":   true,
		"upsertVaultKeySQL":          true,
		"selectVaultKeyBundleSQL":    true,
	}

	// AND THE ELEVENTH, which is this file's subject and is counted apart rather than
	// folded into the ten.
	const probe = "selectSyncStorageStatSQL"

	found := map[string]bool{}
	for _, read := range []func(*testing.T) string{
		storeSyncSourceText,
		storeSyncRecordsSourceText,
		storeSyncManifestSourceText,
		storeVaultSourceText,
	} {
		for _, name := range syncSQLConstantNames(t, read) {
			found[name] = true
		}
	}

	// A statement the ten do not name is an ELEVENTH tenant-scoped statement, and the
	// probe is the one exception the header allows. Both halves of that sentence are
	// the rule, so both are asserted.
	for name := range found {
		if !wantSyncStatements[name] && name != probe {
			t.Errorf("%s is a sync statement that is neither one of the ten nor the "+
				"catalog probe: store_sync.go's header counts \"the ten plus one\", and a "+
				"eleventh member of either set has to be counted in that sentence rather "+
				"than discovered by a reader auditing the tenant boundary", name)
		}
	}
	for name := range wantSyncStatements {
		if !found[name] {
			t.Errorf("%s is one of the ten in store_sync.go's header but no longer exists "+
				"as a constant in the four sync files: the header's count is now wrong, and "+
				"so is TestSyncStatementsOwnTheirUser's map, which is where its ownership "+
				"predicate is pinned", name)
		}
	}
	if !found[probe] {
		t.Errorf("%s is gone from store_sync_records_sql.go: the catalog probe is the "+
			"eleventh statement this test exists to keep apart from the ten, and its "+
			"absence is a different fact from its presence in the wrong set", probe)
	}

	if strings.Contains(strings.ToLower(selectSyncStorageStatSQL), "user_id") {
		t.Error("selectSyncStorageStatSQL names user_id: the storage probe is " +
			"deliberately whole-table, because the question is how big the TABLE is " +
			"and not how big one tenant's corpus is")
	}
}

// syncSQLConstantNames returns the NAMES of the unexported `…SQL` statement
// constants a sync store file declares. It reads the source rather than reflecting
// over a package, because the constants are unexported and Go has no runtime
// registry of them: the declaration is the only place the set is written down.
//
// The pattern is anchored at the start of a line and takes the first identifier
// after `const` or a comma, which is how every statement in the four files is
// declared — one per `const` block, at one tab inside a parenthesised group or at
// column zero on its own. It matches no other kind of declaration: `maxSync-
// ManifestRows` is a const in store_sync_manifest.go and does not end in `SQL`, and
// the `var _ = …` assertions elsewhere in the package are not `const` lines at all.
//
// The four files are named by the readers passed in rather than by string here, so a
// reader that moves to another file takes its name with it and this function cannot end
// up asserting about a file nobody listed.
func syncSQLConstantNames(t *testing.T, read func(*testing.T) string) []string {
	t.Helper()

	var names []string
	for _, line := range strings.Split(read(t), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "//") {
			continue
		}
		var rest string
		switch {
		case strings.HasPrefix(trimmed, "const "):
			rest = strings.TrimPrefix(trimmed, "const ")
		case strings.HasPrefix(trimmed, "const\t"):
			rest = strings.TrimPrefix(trimmed, "const\t")
		case strings.HasPrefix(trimmed, ",") || strings.HasPrefix(trimmed, ", "):
			rest = strings.TrimSpace(strings.TrimLeft(trimmed, ", "))
		default:
			continue
		}
		name, _, ok := strings.Cut(rest, " ")
		if !ok || !strings.HasSuffix(name, "SQL") {
			continue
		}
		names = append(names, name)
	}
	return names
}

// TestSyncStorageStatShapeIsPinned asserts the row type's field set and the
// method's signature against ordinary function literals, on
// TestSyncMethodShapesArePinned's pattern: a method value's type does NOT carry
// the receiver, so the literal is a plain function of (ctx, …), and a change to
// either side reads as a diff.
//
// THE BOOL IS A THIRD RETURN VALUE AND THAT IS THE PART WORTH PINNING. found is
// NOT an error and err is NOT found: a deployment that has not applied 0007 has
// nothing to report, and the two answers a two-value signature can give for that
// case are an error (a sweeper logging an Error per tick about a legal
// configuration) or a zero struct (indistinguishable from a table whose TOAST is
// empty). Task 2 and Task 4 read this signature, so it is fixed here and not
// left to the next caller's taste.
func TestSyncStorageStatShapeIsPinned(t *testing.T) {
	var p PG

	probe := reflect.TypeOf(p.SyncStorageStat)
	if want := reflect.TypeOf(func(context.Context) (SyncStorageStat, bool, error) {
		return SyncStorageStat{}, false, nil
	}); probe != want {
		t.Errorf("(*PG).SyncStorageStat has type %v, want %v", probe, want)
	}

	rowType := reflect.TypeOf(SyncStorageStat{})
	for _, want := range []struct {
		name string
		typ  reflect.Type
	}{
		{"LiveEst", reflect.TypeOf(int64(0))},
		{"Pages", reflect.TypeOf(int64(0))},
		{"HeapBytes", reflect.TypeOf(int64(0))},
		{"ToastBytes", reflect.TypeOf(int64(0))},
		{"TotalBytes", reflect.TypeOf(int64(0))},
		{"StatLiveTup", reflect.TypeOf(int64(0))},
		{"StatDeadTup", reflect.TypeOf(int64(0))},
		{"NTupUpd", reflect.TypeOf(int64(0))},
		{"NTupHotUpd", reflect.TypeOf(int64(0))},
		{"LastAutovacuum", reflect.TypeOf((*time.Time)(nil))},
		{"AutovacuumCount", reflect.TypeOf(int64(0))},
	} {
		field, ok := rowType.FieldByName(want.name)
		if !ok {
			t.Errorf("SyncStorageStat has no field %s", want.name)
			continue
		}
		if field.Type != want.typ {
			t.Errorf("SyncStorageStat.%s is %v, want %v", want.name, field.Type, want.typ)
		}
	}

	// LAST_AUTOVACUUM IS A POINTER AND THAT IS THE ONE FIELD TYPE A FRESH
	// DATABASE CAN FAIL ON. last_autovacuum is NULL until the first autovacuum
	// runs, and scanning NULL into a time.Time is an error in pgx — so a
	// non-pointer field would make the read fail on exactly the deployment an
	// operator runs it from first.
	if field, ok := rowType.FieldByName("LastAutovacuum"); ok && field.Type.Kind() != reflect.Pointer {
		t.Errorf("SyncStorageStat.LastAutovacuum is %v, want *time.Time: NULL before the "+
			"first autovacuum does not scan into a time.Time and would fail the read on "+
			"a fresh database", field.Type)
	}
}

// TestSyncStorageStatIsAbsentFromTheStoreInterface pins why the probe lives on
// *PG and not on Store: Disabled gains no stub, so "the server boots with no
// Postgres" holds by construction rather than by an ErrDisabled return someone
// could forget to write.
//
// THE IN-TREE PRECEDENT IS TestSettingsSweepIsAbsentFromTheStoreInterface at
// internal/store/store_settings_sweep_test.go:158, which does the same
// reflect + MethodByName absence check and carries the same reason; this pin is
// the third subject to take it.
func TestSyncStorageStatIsAbsentFromTheStoreInterface(t *testing.T) {
	storeIface := reflect.TypeOf((*Store)(nil)).Elem()
	if _, ok := storeIface.MethodByName("SyncStorageStat"); ok {
		t.Error("Store has a SyncStorageStat method; the storage probe belongs on *PG so " +
			"Disabled gains no stub and store.Store stays the four methods it has been " +
			"since 0002")
	}
}
