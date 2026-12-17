//go:build integration

package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/config"
	"github.com/archimedes-codes/lever/internal/store/migrations"
	"github.com/jackc/pgx/v5"
)

// The claim half of the pairing persistence, against a real PostgreSQL: minting
// a code, claiming it, and the states a claim can refuse. Its twin,
// store_pairing_device_integration_test.go, covers the device lifecycle —
// lookup, revocation and the owner column — and shares the helpers defined here
// because both halves are the same seam seen from either side.
//
// Both files carry the `integration` build tag AND skip without
// LEVER_DATABASE_URL, so `go test ./...` needs no database. Run with
// `make test-integration`.
//
// Neither imports internal/auth, and neither may: a test file in package store
// that imported auth would create the exact import edge the production code is
// forbidden to have, and `go list -tags integration` would catch it. That limit
// is what the "what this proves" notes below are for.

// openLivePG is openLive's twin returning *PG, because the four pairing methods
// live on *PG and not on the Store interface. Same shape: skip without
// LEVER_DATABASE_URL, a 15-second deadline off t.Context(), t.Cleanup(Close),
// and migrations applied FIRST — the pairing queries reference 0002's user_id
// columns, so an unmigrated database fails for the wrong reason.
//
// Each test gets its own pool and its own PRIVATE SCHEMA, and the schema is what
// makes this file survivable. `make test-integration` runs `./...`, and
// internal/store compiles to TWO test binaries that share one LEVER_DATABASE_URL:
// the migrations package's helper drops the public schema wholesale at the start
// of every test that uses it. That is fine for a package whose tests only read
// the schema it just built, and fatal for one that holds its own tables — which
// is exactly what this file now does. Running against `public` made the pairing
// tests fail whenever the two binaries interleaved, with a pg_type 23505 that
// named nothing about the cause.
//
// search_path is set on the connection instead, so this package's tables live in
// lever_pairing_test and the migrations package's DROP SCHEMA public CASCADE
// cannot reach them. Nothing about that is a workaround for a production concern:
// lever migrates `public` in production, and the isolation exists only because
// two test suites share one database.
func openLivePG(t *testing.T) *PG {
	t.Helper()

	url := os.Getenv("LEVER_DATABASE_URL")
	if url == "" {
		t.Skip("LEVER_DATABASE_URL is unset, skipping database-backed pairing test")
	}

	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	s, err := Open(ctx, config.Config{DatabaseURL: pairingTestURL(url)}, nil)
	if err != nil {
		t.Fatalf("Open() against the test database returned an error: %v", err)
	}
	pg, ok := s.(*PG)
	if !ok {
		t.Fatalf("Open() returned %T, want *store.PG", s)
	}
	t.Cleanup(pg.Close)

	freshTestSchema(t, pg)

	// Applied here rather than by a separate make step, so the file is
	// self-sufficient: `go test -tags integration ./...` with the URL set is the
	// whole run. The schema was just recreated empty, so Up applies the baseline
	// and 0002 into it.
	if _, err := migrations.Up(ctx, pg.Pool()); err != nil {
		t.Fatalf("migrations.Up() into the private test schema returned an error — every pairing "+
			"query in this file needs 0002's user_id columns, so the rest of it cannot run: %v", err)
	}
	return pg
}

// pairingTestSchema is the private schema this package's integration tests run
// in. It is named rather than derived so two runs cannot collide on a name, and
// it is deliberately not `public`: see openLivePG.
const pairingTestSchema = "lever_pairing_test"

// pairingTestURL points the connection at the private schema. pgx reads
// search_path out of the connection string's query parameters and sends it as a
// runtime parameter, so every statement in this package — including the
// unqualified ones in the SQL constants under test — resolves inside it.
//
// An existing search_path parameter is replaced rather than appended to, so a
// URL that already carries one does not end up with two.
func pairingTestURL(rawURL string) string {
	sep := "?"
	if strings.Contains(rawURL, "?") {
		sep = "&"
	}
	// Drop any search_path the caller supplied; the one that matters is this
	// package's, and a duplicate parameter would let the caller's win.
	base := rawURL
	for {
		i := strings.Index(base, "search_path=")
		if i < 0 {
			break
		}
		start := i
		for start > 0 && base[start-1] != '?' && base[start-1] != '&' {
			start--
		}
		end := strings.IndexByte(base[i:], '&')
		if end < 0 {
			base = base[:start]
		} else {
			base = base[:start] + base[i+end:]
		}
	}
	if strings.HasSuffix(base, "?") || strings.HasSuffix(base, "&") {
		base = base[:len(base)-1]
	}
	return base + sep + "search_path=" + pairingTestSchema
}

// freshTestSchema recreates the private schema empty, so a claim's failure is
// about the state under test rather than about a row a previous run left.
//
// It touches lever_pairing_test only. It never drops `public`, which is the
// migrations package's to break.
func freshTestSchema(t *testing.T, p *PG) {
	t.Helper()

	ctx := t.Context()
	if _, err := p.Pool().Exec(ctx,
		`DROP SCHEMA IF EXISTS `+pairingTestSchema+` CASCADE; CREATE SCHEMA `+pairingTestSchema); err != nil {
		t.Fatalf("recreating the private test schema %s: %v", pairingTestSchema, err)
	}
	t.Cleanup(func() {
		_, _ = p.Pool().Exec(context.WithoutCancel(ctx),
			`DROP SCHEMA IF EXISTS `+pairingTestSchema+` CASCADE`)
	})
}

// freshCodeHash returns a code hash no other test can have inserted, so a claim
// failure below is about the state under test and not about a leftover row.
func freshCodeHash(t *testing.T, prefix string) string {
	t.Helper()
	return hashToken(fmt.Sprintf("%s%d", prefix, time.Now().UnixNano()))
}

// scalarText reads one text column out of a single-row query. It is a test
// helper, not a store method: the store has no reason to expose a raw SELECT.
// ok is false when the query found no row.
func scalarText(t *testing.T, p *PG, query string, args ...any) (string, bool) {
	t.Helper()

	var got string
	err := p.Pool().QueryRow(t.Context(), query, args...).Scan(&got)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return "", false
		}
		t.Fatalf("scalar query %q returned an error: %v", query, err)
	}
	return got, true
}

// TestMigration0002IsAppliedByTheHelper comes first in the run on purpose: if
// the schema is not what the rest of the file assumes, every other test below
// fails for the wrong reason and the report would be noise.
func TestMigration0002IsAppliedByTheHelper(t *testing.T) {
	p := openLivePG(t)
	ctx := t.Context()

	// The schema these tests actually run in, read back rather than assumed:
	// openLivePG points the connection at the private schema, and a catalog probe
	// that hardcoded 'public' would look in the wrong place and report a table
	// that is present as missing.
	var schema string
	if err := p.Pool().QueryRow(ctx, `SELECT current_schema()`).Scan(&schema); err != nil {
		t.Fatalf("reading current_schema(): %v", err)
	}
	if schema != pairingTestSchema {
		t.Fatalf("current_schema() = %q, want the private test schema %q", schema, pairingTestSchema)
	}

	// The users table exists.
	var name string
	err := p.Pool().QueryRow(ctx,
		`SELECT table_name FROM information_schema.tables
		  WHERE table_schema = $1 AND table_name = 'users'`, schema).Scan(&name)
	if err != nil {
		t.Fatalf("the users table does not exist after migrations.Up(): %v", err)
	}

	// Both owner columns exist, and both are nullable — R2's decision, asserted
	// against the catalog rather than against the migration text.
	for _, table := range []string{"devices", "pairing_codes"} {
		var nullable string
		err = p.Pool().QueryRow(ctx,
			`SELECT is_nullable FROM information_schema.columns
			  WHERE table_schema = $1 AND table_name = $2 AND column_name = 'user_id'`,
			schema, table).Scan(&nullable)
		if err != nil {
			t.Fatalf("%s.user_id does not exist after migrations.Up(): %v", table, err)
		}
		if nullable != "YES" {
			t.Errorf("%s.user_id is_nullable = %q, want YES: this 0002 card could not populate "+
				"users (the writer landed later, with the front door), "+
				"so a NOT NULL would make it impossible to mint a code for anyone", table, nullable)
		}
	}

	// The baseline's partial index survived 0002.
	var idx string
	err = p.Pool().QueryRow(ctx,
		`SELECT indexname FROM pg_indexes WHERE indexname = 'devices_active_token_idx'`).Scan(&idx)
	if err != nil {
		t.Errorf("devices_active_token_idx is gone after 0002: %v", err)
	}
}

// TestInsertThenClaimYieldsAToken is the card's headline: a minted-then-claimed
// code yields a device id plus a lever_dev_-prefixed token, and that token
// resolves back to the device through the lookup path.
func TestInsertThenClaimYieldsAToken(t *testing.T) {
	p := openLivePG(t)
	ctx := t.Context()

	codeHash := freshCodeHash(t, "claim")
	if err := p.InsertPairingCode(ctx, "", codeHash, "work-laptop", "lever:device", time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("InsertPairingCode() returned an error: %v", err)
	}

	deviceID, token, err := p.ClaimPairingCode(ctx, codeHash)
	if err != nil {
		t.Fatalf("ClaimPairingCode() returned an error: %v", err)
	}
	if deviceID == "" {
		t.Error("ClaimPairingCode() returned an empty device id")
	}
	if !strings.HasPrefix(token, deviceTokenPrefix) {
		t.Errorf("token %q does not carry the %q prefix", token, deviceTokenPrefix)
	}
	// 32 bytes of base64url without padding: the body is 43 characters.
	if body := strings.TrimPrefix(token, deviceTokenPrefix); len(body) != 43 {
		t.Errorf("token body is %d characters, want 43 (256 bits of entropy)", len(body))
	}

	// The lookup path finds it. hashToken is used here as a QUERY ARGUMENT —
	// "what would the verifier present?" — not as an expected value.
	id, name, err := p.DeviceByTokenHash(ctx, hashToken(token))
	if err != nil {
		t.Fatalf("DeviceByTokenHash() for the token the claim returned: %v", err)
	}
	if id != deviceID {
		t.Errorf("DeviceByTokenHash() returned device %q, want %q", id, deviceID)
	}
	if name != "work-laptop" {
		t.Errorf("device name = %q, want the name the code was minted with", name)
	}
}

// TestStoredTokenHashIsSHA256HexOfTheReturnedToken is the non-circular half of
// the hash bound. It checks the FUNCTION against something outside the package
// and the STORED VALUE's shape, and it never computes an expected value by
// calling hashToken on the value it is checking.
//
// WHAT IT PROVES:
//   - the stored devices.token_hash is 64 chars of lowercase hex, i.e. a SHA-256
//     digest and not something ad hoc;
//   - it is not the plaintext token, so the claim does not store the credential;
//   - this package's mint and this package's lookup AGREE, so a store-internal
//     double hash (storing sha256(sha256(t)) while returning t) fails the
//     DeviceByTokenHash assertion;
//   - hashToken still reproduces a published SHA-256 vector for a fixed input.
//
// WHAT IT DOES NOT PROVE: that hashToken agrees with auth.HashToken. That needs
// both packages in one binary and this one may not import auth. A minted token
// is random, so no test anywhere can hold its digest.
func TestStoredTokenHashIsSHA256HexOfTheReturnedToken(t *testing.T) {
	p := openLivePG(t)
	ctx := t.Context()

	codeHash := freshCodeHash(t, "shape")
	if err := p.InsertPairingCode(ctx, "", codeHash, "shape-check", "lever:device", time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("InsertPairingCode() returned an error: %v", err)
	}
	deviceID, token, err := p.ClaimPairingCode(ctx, codeHash)
	if err != nil {
		t.Fatalf("ClaimPairingCode() returned an error: %v", err)
	}

	stored, ok := scalarText(t, p, `SELECT token_hash FROM devices WHERE id = $1`, deviceID)
	if !ok {
		t.Fatal("the claim created no devices row")
	}

	if !isLowercaseHex64(stored) {
		t.Errorf("stored token_hash %q is not 64 chars of lowercase hex", stored)
	}
	if stored == token {
		t.Error("devices.token_hash holds the PLAINTEXT token")
	}
	if stored == hashToken("") {
		t.Error("devices.token_hash is the digest of the empty string")
	}

	// The lookup path agrees with the mint path. This is the assertion that
	// would fail on a store-internal double hash.
	if _, _, err := p.DeviceByTokenHash(ctx, hashToken(token)); err != nil {
		t.Errorf("DeviceByTokenHash(hashToken(returnedToken)) failed, so this package's mint and "+
			"lookup disagree — a double hash stores sha256(sha256(token)): %v", err)
	}
	// And the negative: the raw token is not itself a valid lookup key. If this
	// ever matched, something was storing plaintext.
	if _, _, err := p.DeviceByTokenHash(ctx, token); err == nil {
		t.Error("DeviceByTokenHash found a device for the PLAINTEXT token; something stores plaintext")
	}

	// The function itself, against a published vector — the only assertion here
	// that checks hashToken against something outside this package.
	const (
		tokenShaped = "lever_dev_QFq3Zm1nJ0kR8vTgLwYcXb7pSdAeUf2hNiO6jKtMxyz01"
		published   = "7ac11e8bfc2815d281b37ba46988d7e23fa5a9cf65ce81b92f9889e7362c4f3a"
	)
	if got := hashToken(tokenShaped); got != published {
		t.Errorf("hashToken(%q) = %q, want the published vector %q", tokenShaped, got, published)
	}
}

// isLowercaseHex64 reports whether s is exactly 64 lowercase hex characters, the
// shape a SHA-256 digest rendered with encoding/hex has.
func isLowercaseHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, r := range s {
		if (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') {
			continue
		}
		return false
	}
	return true
}

// TestClaimTwiceFails is the card's done-when: a code is single-use.
func TestClaimTwiceFails(t *testing.T) {
	p := openLivePG(t)
	ctx := t.Context()

	codeHash := freshCodeHash(t, "twice")
	if err := p.InsertPairingCode(ctx, "", codeHash, "replay", "lever:device", time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("InsertPairingCode() returned an error: %v", err)
	}
	if _, _, err := p.ClaimPairingCode(ctx, codeHash); err != nil {
		t.Fatalf("the first ClaimPairingCode() returned an error: %v", err)
	}

	_, _, err := p.ClaimPairingCode(ctx, codeHash)
	if !errors.Is(err, ErrCodeConsumed) {
		t.Errorf("second ClaimPairingCode() err = %v, want ErrCodeConsumed", err)
	}
}

// TestClaimOfAnExpiredCodeFails is the other half of the done-when: the expiry
// lives in the claim's WHERE clause, judged against the DATABASE clock.
func TestClaimOfAnExpiredCodeFails(t *testing.T) {
	p := openLivePG(t)
	ctx := t.Context()

	codeHash := freshCodeHash(t, "expired")
	// A minute in the past is comfortably outside any clock skew between the app
	// and the database in a test container.
	if err := p.InsertPairingCode(ctx, "", codeHash, "stale", "lever:device", time.Now().Add(-time.Minute)); err != nil {
		t.Fatalf("InsertPairingCode() returned an error: %v", err)
	}

	_, _, err := p.ClaimPairingCode(ctx, codeHash)
	if !errors.Is(err, ErrCodeExpired) {
		t.Errorf("ClaimPairingCode() of an expired code err = %v, want ErrCodeExpired", err)
	}
	if errors.Is(err, ErrCodeConsumed) {
		t.Error("an expired code was labelled consumed; the classification order is wrong")
	}
	// And the code was not burned by the failed claim.
	var consumed bool
	err = p.Pool().QueryRow(ctx,
		`SELECT consumed_at IS NOT NULL FROM pairing_codes WHERE code_hash = $1`, codeHash).Scan(&consumed)
	if err != nil {
		t.Fatalf("reading back consumed_at: %v", err)
	}
	if consumed {
		t.Error("a failed claim stamped consumed_at anyway; the stamp and the INSERT are not sharing a transaction")
	}
}

// TestClaimOfAnUnknownHashFails distinguishes "never inserted" from the two
// states above. This is the test that would catch classifyClaimFailure's `found`
// parameter being dropped: without it, a never-inserted hash would be labelled
// ErrCodeUnknown and a client could not be told to re-mint.
func TestClaimOfAnUnknownHashFails(t *testing.T) {
	p := openLivePG(t)
	ctx := t.Context()

	_, _, err := p.ClaimPairingCode(ctx, freshCodeHash(t, "never-inserted"))
	if !errors.Is(err, ErrCodeNotFound) {
		t.Errorf("ClaimPairingCode() of a hash never inserted err = %v, want ErrCodeNotFound", err)
	}
	if errors.Is(err, ErrCodeExpired) || errors.Is(err, ErrCodeConsumed) {
		t.Errorf("a never-inserted hash was labelled %v, want ErrCodeNotFound specifically", err)
	}
}

// TestConcurrentClaimHasExactlyOneWinner asserts the INVARIANT — one winner,
// whatever the interleaving — rather than a timing outcome, so it is not flaky:
// under a correct implementation the loser always sees zero rows, because
// PostgreSQL re-evaluates the WHERE clause against the newest committed tuple
// version. Against a fake this would prove nothing, which is why it is here.
//
// Under -race it also proves the store holds no shared mutable state across the
// two claims.
func TestConcurrentClaimHasExactlyOneWinner(t *testing.T) {
	p := openLivePG(t)

	codeHash := freshCodeHash(t, "concurrent")
	if err := p.InsertPairingCode(t.Context(), "", codeHash, "race", "lever:device", time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("InsertPairingCode() returned an error: %v", err)
	}

	const racers = 8
	var (
		start  = make(chan struct{})
		wg     sync.WaitGroup
		mu     sync.Mutex
		won    []string
		losses []error
		other  []error
	)
	for range racers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			deviceID, _, err := p.ClaimPairingCode(t.Context(), codeHash)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				won = append(won, deviceID)
			case errors.Is(err, ErrCodeConsumed):
				losses = append(losses, err)
			default:
				other = append(other, err)
			}
		}()
	}
	close(start)
	wg.Wait()

	if len(won) != 1 {
		t.Fatalf("%d of %d concurrent claims succeeded (device ids %v); want exactly 1", len(won), racers, won)
	}
	if len(losses) != racers-1 {
		t.Errorf("%d losers reported ErrCodeConsumed, want %d (other errors: %v)", len(losses), racers-1, other)
	}
	if len(other) != 0 {
		t.Errorf("%d concurrent claims failed with something else: %v", len(other), other)
	}
}
