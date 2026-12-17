package store

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The device row the pairing claim writes and the authenticated path reads back:
// the INSERT's parameter binding, the default scope the claim stamps, the scoped
// lookup's projection, and the throttled last_used_at stamp that rides on it.
//
// The tests in this file need no database, the same as store_pairing_test.go and
// store_pairing_claim_test.go — its siblings from the split AGENTS.md's 600-line
// tripwire forced on the file that outgrew them. The database-bound ones live in
// store_pairing_device_integration_test.go behind the `integration` build tag.
//
// None of these files imports internal/auth, and none may: internal/store imports
// nothing of ours except internal/config (ARCHITECTURE.md's dependency rule), so a
// test file here that named auth.HashToken would create the very import edge the
// production code is forbidden to have.

// TestDeviceSQLBindsFourParameters pins the claim's INSERT after 0005 added the
// scope column: five columns, four bound parameters, and the id still generated
// inside the transaction.
//
// The substrings are asserted WITHOUT leading whitespace, the way TestClaimSQLShape
// asserts "expires_at  > now()" rather than a whole line. deviceSQL is a raw
// string whose continuation lines are indented to line up under the VALUES, so a
// test that copied the indentation from one place while the constant kept another
// would produce a red test with no visible cause — the assertion would be about
// whitespace rather than about SQL.
func TestDeviceSQLBindsFourParameters(t *testing.T) {
	for _, want := range []string{
		"INSERT INTO devices (id, name, user_id, token_hash, scope)",
		"VALUES (gen_random_uuid()::text, $1, $2, $3, $4)",
	} {
		if !strings.Contains(deviceSQL, want) {
			t.Errorf("deviceSQL is missing %q\nstatement:\n%s", want, deviceSQL)
		}
	}

	// The first BOUND parameter must stay $1. deviceSQL's placeholder comment
	// records why: PostgreSQL renumbers a statement's parameters, and a statement
	// whose lowest placeholder is not $1 leaves an untyped parameter behind, which
	// fails with SQLSTATE 42P18 only against a real database. scope is bound as $4
	// rather than inlined: appending a parameter at the end renumbers nothing, and
	// an inlined literal would put a policy value in the statement text where a
	// reader cannot see it is a policy. (It is the CLAIMED CODE's scope the claim
	// binds there now rather than the defaultDeviceScope constant — the statement
	// TEXT is the same either way, so this test is untouched by that change.)
	if !strings.HasPrefix(strings.SplitN(deviceSQL, "$", 2)[1], "1,") {
		t.Errorf("deviceSQL's first bound parameter is not $1, which the placeholder comment "+
			"in store_pairing.go says is the only shape PostgreSQL types correctly:\n%s", deviceSQL)
	}
	if strings.Contains(deviceSQL, "$5") {
		t.Errorf("deviceSQL binds $5, so a fifth parameter arrived that the column list does "+
			"not name:\n%s", deviceSQL)
	}
}

// TestDeviceScopeSQLShape pins the scoped lookup: it returns the scope, it excludes
// revoked devices, and it carries no locking or transaction text.
//
// The forbidden set is the one TestCurrentDeviceSQLShape uses, for the same
// reason: this is a single-row read on the authenticated path, so FOR UPDATE would
// be the claim's concurrency instinct reaching for a statement that needs no
// concurrency story, and a hand-written BEGIN under pgx's managed block is how a
// request ends up with "there is already a transaction in progress".
func TestDeviceScopeSQLShape(t *testing.T) {
	if !strings.Contains(deviceSQLScope, "scope") {
		t.Errorf("deviceSQLScope must select scope — the method exists to return it, got:\n%s",
			deviceSQLScope)
	}
	// The revoked filter, on the scoped lookup as well as on the two-string one. A
	// revoked device's token is dead, so returning its scope would hand the
	// verifier a credential-shaped row for a device that must not authenticate.
	if !strings.Contains(deviceSQLScope, "revoked_at IS NULL") {
		t.Errorf("deviceSQLScope must exclude revoked devices, got:\n%s", deviceSQLScope)
	}
	for _, unwanted := range []string{"FOR UPDATE", "FOR SHARE", "SKIP LOCKED", "BEGIN", "COMMIT", "ROLLBACK"} {
		if strings.Contains(deviceSQLScope, unwanted) {
			t.Errorf("deviceSQLScope contains %q; a single-row read by token hash needs no "+
				"locking and no transaction text, got:\n%s", unwanted, deviceSQLScope)
		}
	}
	// The token hash is the lookup key and is not selected back: the projection is
	// what the verifier needs, and a credential column in the result set is a
	// credential in a log line.
	if strings.Contains(strings.SplitN(deviceSQLScope, "FROM", 2)[0], "token_hash") {
		t.Errorf("deviceSQLScope must use token_hash as its WHERE key and not project it, got:\n%s",
			deviceSQLScope)
	}
}

// TestDefaultDeviceScope pins the constant the claim writes and the constant the
// migration defaults to. It is a duplicate of auth.ScopeDevice by necessity —
// internal/store may not import internal/auth — so the value itself is the
// assertion: if either side changes and this one does not, every device's scope
// becomes unmatchable, and no build fails. 0005_devices_scope.sql's header is
// where a reader is told the duplication is deliberate.
// It is NOT the claim's fallback: the claim COPIES the pairing code's own scope (see
// claimPairingCode), so nothing in this package's non-test files reads this constant
// any more. What makes it worth pinning is that it must stay byte-identical with
// auth.ScopeDevice and with 0005_devices_scope.sql's DEFAULT, and that a drift between
// them fails no build.
func TestDefaultDeviceScope(t *testing.T) {
	if defaultDeviceScope != "lever:device" {
		t.Errorf("defaultDeviceScope = %q, want %q: it must stay byte-identical to "+
			"auth.ScopeDevice and to 0005_devices_scope.sql's DEFAULT, or every device's "+
			"scope is unmatchable against the constant the verifier compares it to",
			defaultDeviceScope, "lever:device")
	}
}

// TestDefaultSyncScope pins the second member of the vocabulary, mirroring
// TestDefaultDeviceScope above for the same reason: internal/store may not import
// internal/auth, so the string is duplicated by necessity and the value itself is
// the assertion. If either side changes and this one does not, a device holding the
// sync scope is unmatchable against the constant the verifier compares it to, and no
// build fails.
//
// ⚠️ THE CONSTANT IS A SPELLING TO KEEP IN STEP WITH, NOT A VALUE THE CLAIM READS.
// Nothing in this package's non-test files consults it and the claim does not either:
// the claim COPIES the scope the pairing code itself carries, because a scope is a
// policy input from the trusted caller and the code row is the only trusted-caller
// channel into a claim. A reader who assumes otherwise will hunt for a use site that
// does not exist. What makes the constant worth pinning is that it must stay
// byte-identical with auth.ScopeSync and with whatever a migration defaults the
// pairing-code column to, and that a drift between them fails no build.
func TestDefaultSyncScope(t *testing.T) {
	if defaultSyncScope != "lever:sync" {
		t.Errorf("defaultSyncScope = %q, want %q: it must stay byte-identical to "+
			"auth.ScopeSync, or a device minted with the sync scope holds a value the "+
			"verifier's constant cannot match and no build fails",
			defaultSyncScope, "lever:sync")
	}
}

// TestTouchSQLShape pins the properties the throttled last_used_at stamp rests
// on. It is a sibling of TestClaimSQLShape rather than an extension of it: the
// statement has a different subject and a different failure mode. claimSQL's
// WHERE clause is the correctness mechanism, and losing it mints two devices
// from one code; touchLastUsedSQL's WHERE clause is a DEBOUNCE, and losing it
// costs the auth path a write on every request. Same shape, opposite stakes.
//
// The stamp's shape matters more than its correctness usually would, because
// DeviceScopeByTokenHash runs on EVERY authenticated request: research F6
// measured an indexed unthrottled touch there at 5.9x the throughput cost of a
// lookup alone (4 988 -> 841 ops/s) and the SAME indexed touch, throttled, at
// 2.4x (2 008 ops/s) — so the difference between those two figures is entirely
// this WHERE clause matching zero rows on most requests. A shape that compiles
// and still writes every time is the bug this test exists to make impossible to
// miss. The 2.4x is the INDEXED row of F6's table; what ships is throttled and
// UNINDEXED, a shape F6 never measured. See 0003_devices_last_used_at.sql.
func TestTouchSQLShape(t *testing.T) {
	// The stamp is the DB clock, never a Go time.Time, for the reason claimSQL's
	// expiry predicate uses now(): the app clock and the DB clock must not
	// disagree. `= now()` pins the ASSIGNED value to the clock rather than to a
	// parameter — `strings.Contains(..., "now()")` on its own would also pass for
	// a statement that stamped a placeholder and merely compared against the
	// clock, which is the opposite of what ships.
	if !strings.Contains(touchLastUsedSQL, "SET last_used_at = now()") {
		t.Errorf("touchLastUsedSQL must stamp with the DATABASE clock, got:\n%s", touchLastUsedSQL)
	}
	// The debounce. It is a comparison against the clock rather than a parameter,
	// so the window is the only thing $2 carries.
	if !strings.Contains(touchLastUsedSQL, "last_used_at <= now() - $2::interval") {
		t.Errorf("touchLastUsedSQL must carry the debounce in its WHERE clause, as "+
			"`last_used_at <= now() - $2::interval`, got:\n%s", touchLastUsedSQL)
	}
	// First use must stamp. Without this arm the column reads null forever on a
	// device the touch has never seen, which is a signal-shaped nothing.
	if !strings.Contains(touchLastUsedSQL, "last_used_at IS NULL") {
		t.Errorf("touchLastUsedSQL must stamp on first use, so it needs a last_used_at IS NULL arm, got:\n%s",
			touchLastUsedSQL)
	}
	// A revoked device must not advance its own stamp: revoked_at IS NULL is what
	// keeps the read's staleness signal honest about a device that is dead.
	if !strings.Contains(touchLastUsedSQL, "revoked_at IS NULL") {
		t.Errorf("touchLastUsedSQL must exclude revoked devices, got:\n%s", touchLastUsedSQL)
	}
	// The device id is the only identity in the statement, and it is $1: the
	// token hash is never passed to the touch, so the stamp cannot log or leak a
	// credential. Numbering from the FIRST bound parameter is also the lesson
	// claimSQL's placeholder comment records — see deviceSQL's placeholder note
	// about PostgreSQL renumbering parameters, which fails only against a real
	// database.
	if !strings.Contains(touchLastUsedSQL, "WHERE id = $1") {
		t.Errorf("touchLastUsedSQL must bind the device id as the first parameter, got:\n%s",
			touchLastUsedSQL)
	}

	// No row locking and no transaction control. There is no reader to lock
	// against and nothing in the statement to make atomic; claimSQL's transaction
	// belongs to the claim, and this runs on the request path where a lock is the
	// cost F6 measured.
	for _, unwanted := range []string{"FOR UPDATE", "FOR SHARE", "SKIP LOCKED", "SERIALIZABLE"} {
		if strings.Contains(touchLastUsedSQL, unwanted) {
			t.Errorf("touchLastUsedSQL contains %q, which the auth path cannot afford: the throttle "+
				"is the whole mechanism, got:\n%s", unwanted, touchLastUsedSQL)
		}
	}
	// pgx owns the connection's transaction block; a hand-written one here is how
	// a request ends up with "there is already a transaction in progress".
	for _, unwanted := range []string{"BEGIN", "COMMIT", "ROLLBACK"} {
		if strings.Contains(touchLastUsedSQL, unwanted) {
			t.Errorf("touchLastUsedSQL contains %q; pgx owns the transaction block, got:\n%s",
				unwanted, touchLastUsedSQL)
		}
	}
	// No RETURNING: Exec discards result rows, and nothing needs to read the
	// stamp back — no decision branches on last_used_at anywhere in the tree.
	if strings.Contains(touchLastUsedSQL, "RETURNING") {
		t.Errorf("touchLastUsedSQL must not read the stamp back through RETURNING; pgx's Exec "+
			"throws result rows away, got:\n%s", touchLastUsedSQL)
	}
}

// TestLastUsedThrottleWindowIsAWindow bounds the debounce constant at both ends,
// which is the only honest way to prove the window's OTHER edge without a second
// sleep. Both bounds matter for the same reason: a window short enough to be a
// per-request write, or long enough to be a day, would still compile and still
// pass every assertion about the statement's shape, and it would quietly change
// what ships.
//
// The lower bound is not a speed guard. lastUsedThrottle is NOT shortened to
// make TestDeviceLookupStampsLastUsedAtOncePerWindow faster — that would test a
// different constant than the one that ships, and the test's "the stamp did not
// move" assertion only means anything while the window is longer than the test's
// own runtime, which one minute comfortably is. A window of zero is a
// per-request write by definition, and this bound is the assertion that catches
// it, because zero is a duration under a second. Named rather than left to the
// reader to work out.
func TestLastUsedThrottleWindowIsAWindow(t *testing.T) {
	if lastUsedThrottle < time.Second {
		t.Errorf("lastUsedThrottle = %v, under one second: the stamp would be a per-request write, "+
			"which is the write cost research F6 measured on this path (5.9x indexed and unthrottled, "+
			"8.3x unindexed and unthrottled; the 2.4x row of its table is throttled AND indexed)",
			lastUsedThrottle)
	}
	if lastUsedThrottle > time.Hour {
		t.Errorf("lastUsedThrottle = %v, over an hour: the field is read as an approximation, and a "+
			"day-long window makes every device look stale for a day after it paired", lastUsedThrottle)
	}
	// No `<= 0` arm here: zero is refused by the bound above, and a second arm
	// would only say the same thing twice. Step 5's aging expression collapses
	// under it too (two windows of zero is no aging at all), though step 4's
	// throttle assertion is the one that fails first. The window that ships is a
	// minute.
}

// TestScopedLookupIsTheOneSiteThatStampsLastUsedAt is the regression test for the
// bug this branch shipped: devices.last_used_at went NULL forever, because the
// stamp sat on DeviceByTokenHash while the only authenticated path in the tree
// reaches a device through DeviceScopeByTokenHash (auth.PairingService.
// VerifyDeviceToken delegates to VerifyDeviceTokenWithScope, and that is the one
// the middleware calls). A stamp on a method nothing calls is not a slow stamp,
// it is no stamp, and no test in this package can otherwise see it: a column
// nothing writes reads NULL, which is indistinguishable from a device that has
// genuinely never authenticated.
//
// HOW IT IS SAID WITHOUT A DATABASE: the two lookups are four statements apart and
// the statement between them is the whole difference, so the fact under test is
// the SOURCE of this package rather than its behaviour — which call site the
// touch's SQL is reached from. Read from the package directory, the way
// internal/cmd/mintpair's test reads main.go; `go test` always runs there. Every
// .go file in the directory is read rather than one named file, so the subject can
// move between files without this test going quiet: a property that fails to find
// what it is looking for passes nothing.
//
// WHAT IT DOES NOT PROVE, so a reader is not misled by it: a text assertion sees
// no runtime call chain, and it does not replace
// TestDeviceLookupStampsLastUsedAtOncePerWindow in the integration file, which
// proves against a real Postgres that the stamp lands and that the throttle holds
// it. It also cannot know WHICH lookup is live — that is a fact about
// internal/auth, which this package may not import (see this file's header). What
// it pins is the half this package owns: the stamp is on the method that returns
// the scope, and there is exactly one call site so no request can stamp twice.
func TestScopedLookupIsTheOneSiteThatStampsLastUsedAt(t *testing.T) {
	// Every PRODUCTION Go source in the package directory. Test files are skipped:
	// the integration file calls touchLastUsed directly on purpose, to reach a
	// revoked row's predicate, so counting those would be counting the tests
	// rather than the code. Production files are what the assertion is about, and
	// reading the whole directory means the subject can move between files — as it
	// did when store_device_lookup.go was split out — without the test silently
	// finding nothing to say.
	sources, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatalf("glob the package's sources: %v", err)
	}

	// Every body of the device lookups, concatenated, plus every production file's
	// text for the call-site count. Both are per-package facts, not per-file ones.
	var (
		lookups    strings.Builder
		production strings.Builder
		seenFunc   int
	)
	for _, name := range sources {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatalf("read %s: %v — without the package's sources this test cannot say "+
				"where the stamp is, and the property it exists for goes unproven rather "+
				"than merely untested", name, err)
		}
		production.WriteString(string(src))
		production.WriteString("\n")

		body := string(src)
		// These two strings are found by their OPENING line only — the return list
		// comes after the `(` they stop at, so a widened signature is still found.
		// That is what they are for: they name a METHOD, not a shape. The shape of
		// the scoped one (four strings, the last being the device's owner id) is
		// pinned by type in store_pairing_test.go's reflect assertion, where a
		// changed return list cannot compile past it.
		for _, signature := range []string{
			"func (p *PG) DeviceScopeByTokenHash(",
			"func (p *PG) DeviceByTokenHash(",
		} {
			if fn, found := funcBody(body, signature); found {
				seenFunc++
				lookups.WriteString(fn)
				lookups.WriteString("\n")
			}
		}
	}
	if seenFunc != 2 {
		t.Fatalf("found %d of the 2 device lookups across the package's sources; the names "+
			"this test asserts about have changed, so it is asserting about nothing", seenFunc)
	}
	scoped, plain := splitLookups(t, lookups.String())

	// PER-SITE, not one package-wide count. A package-wide `Count == 1` looks like
	// it pins "exactly one call site" and does not: move the stamp OUT of the scoped
	// lookup and ONTO any third method and the package total is still 1, so the
	// count passes and the failure lands on the next assertion with a message about
	// a defect that is not the one present. The count is therefore taken inside
	// each lookup body, which is what lets this test see WHICH method holds it —
	// and the package total is still checked, against the sum of the two bodies, so
	// a stamp anywhere else in the package is caught with its own message.
	const touchCall = "p.touchLastUsed("
	scopedStamps := strings.Count(scoped, touchCall)
	plainStamps := strings.Count(plain, touchCall)
	if scopedStamps != 1 {
		t.Errorf("DeviceScopeByTokenHash calls p.touchLastUsed %d times, want exactly 1: it is "+
			"the method every authenticated request runs, so zero means devices.last_used_at "+
			"stays NULL forever and two means a request pays for a second stamp, which is "+
			"the write the throttle exists to suppress", scopedStamps)
	}
	if plainStamps != 0 {
		t.Errorf("DeviceByTokenHash calls p.touchLastUsed %d times, want 0: with the stamp on both "+
			"lookups a caller that needs the scope pays for a second stamp on the same request, "+
			"which is the write the throttle exists to suppress", plainStamps)
	}
	// And nowhere ELSE. A stamp on a THIRD method is a second auth-path write
	// nobody designed — the same defect a package-wide count could not name, since
	// moving it there kept the package total at 1. The two lookups' own calls are
	// subtracted first, so this counts only calls outside them.
	if got := strings.Count(production.String(), touchCall) - scopedStamps - plainStamps; got != 0 {
		t.Errorf("the package's production code calls p.touchLastUsed %d time(s) outside the two "+
			"device lookups, want 0: the touch's call site belongs to the auth path's lookup and "+
			"nowhere else", got)
	}
}

// splitLookups cuts the two concatenated function bodies apart, so each assertion
// below is about one method rather than about both at once. The scoped one is
// found by its signature and ends at the next top-level `func`, which is where the
// unscoped one begins.
func splitLookups(t *testing.T, concatenated string) (scoped, plain string) {
	t.Helper()

	// Found by the signature's OPENING line, and the return list is not part of it:
	// the scoped lookup's four-string shape is pinned by type in
	// store_pairing_test.go, not by text here. Widening the return must not make
	// this helper unable to find the method it splits on.
	const scopedSignature = "func (p *PG) DeviceScopeByTokenHash("
	start := strings.Index(concatenated, scopedSignature)
	if start < 0 {
		t.Fatalf("DeviceScopeByTokenHash is not in the package's sources at all")
	}
	rest := concatenated[start:]
	end := strings.Index(rest, "\nfunc ")
	if end < 0 {
		return rest, ""
	}
	return rest[:end], rest[end:]
}
