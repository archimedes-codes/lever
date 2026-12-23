//go:build integration

package main

// THE PRECONDITION, AND IT IS ONE THING NOW RATHER THAN TWO: this file needs
// LEVER_DATABASE_URL set, which arrives with `make db-up`. GET and PUT
// /v1/settings ARE MOUNTED, so the route-existence probe the two tests below used
// to skip on is gone rather than merely unused — a skip that can no longer fire is
// dead weight, and the card that added the route deleted it in the same commit.
// The database half is still checked separately, by buildMigratedLiveApp, and its
// skip is what keeps `go test -tags integration ./cmd/lever/` honest with no
// Postgres: a red integration run now means a broken invariant rather than an
// unfinished feature.
//
// The router-level end-to-end proof of the settings card's done-when: two devices
// of one user, a second user who must never see their document, a stale write, the
// canonicalisation proved THROUGH HTTP, and the stored row proved to hold no
// plaintext.
//
// WHAT IT PROVES THAT NO UNIT TEST CAN, in the done-when's own order:
//
//  1. a first push from device1 (user A) at If-Match "0" lands at version 1;
//  2. device2 (the SAME user) pulls the document back at the same version with the
//     same ETag, and what it receives is the settings device1 pushed — byte for
//     byte, which is the done-when's own wording;
//  3. device3 (user B) gets 404 and never user A's document — the tenant boundary
//     at the HTTP layer, over real devices whose owner comes from devices.user_id
//     in SQL and never from a path, a body or a header;
//  4. a second push from device1 at the now-stale version is 412 and writes nothing;
//  5. the stored `settings` column, read STRAIGHT FROM POSTGRES, contains no
//     plaintext — the at-rest claim proved at the row rather than at the response;
//  6. THE CANONICALISATION ASSERTION, which is the one this card adds that the
//     design did not ask for: two devices push the same settings in two key orders
//     and the document device B pulls is BYTE-IDENTICAL to the one device A pushed,
//     at the version the second push landed at. jsonb normalisation cannot earn
//     that (the stored value is an opaque JSON *string*, which has no key order to
//     reorder) and encryption is non-deterministic by construction (a fresh nonce
//     per Seal), so the convergence has to happen BEFORE sealing — which is what
//     SettingsService.Put does, and this is the first place the SERVER's
//     canonicalisation is proved rather than the cipher's.
//
// Step 6 is asserted at the HTTP layer and not at the seal layer, and the reason
// it can be is that the route now exists: the earlier form of this step sealed and
// opened two key orders through internal/settings directly and skipped once the
// route landed, because it could only ever prove the CIPHER converges and not that
// the SERVER canonicalises before handing bytes to it. The HTTP form proves both at
// once, and it does not need to re-implement the seal to do it — it pushes twice
// and reads once.
//
// THE FIXTURES ARE devices_test.go's, unchanged except that the configuration now
// comes from the caller: buildMigratedLiveApp for the schema and
// buildLiveAppOverWithConfig for the app, because a master key has to be injected
// and buildLiveAppOver built its own config from testConfig() internally. Nothing
// here hand-rolls store.Open -> buildPairing -> server.New: buildApp is the
// composition root's own path, and going around it would test a wiring that does
// not ship. The helpers it needs — testConfig, quietLogger, buildLiveApp,
// deviceIDForToken — live in devices_test.go and main_test.go, same package.
//
// The master key below is a TEST key, not a secret: a fixed 32-byte value in a
// file that ships in the repository, existing so the composition root can be driven
// end to end. No assertion below depends on which key it is.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/archimedes-codes/lever/internal/auth"
	"github.com/archimedes-codes/lever/internal/store"
	"github.com/jackc/pgx/v5"
)

// settingsTestMasterKey is the 32-byte master key the fixture injects. The value
// is injected through Config.SettingsMasterKey rather than through the environment,
// so the variable is named in the config package and in .env.example/README/
// lever.service rather than here — what this file owns is the KEY's shape: 32
// bytes, spelled RAW so the end-to-end run exercises the raw branch of
// buildSettings's decode. The base64 branch is pinned by settings_test.go's
// TestBuildSettingsDecodesEitherSpellingOfTheKey, which needs no database.
const settingsTestMasterKey = "0123456789abcdef0123456789abcdef"

// settingsTestIssuerLabel namespaces the subjects this file provisions. It is a
// label this test invented, the way devices_test.go's chain test uses
// "chain-test": users are keyed by (oidc_issuer_label, oidc_subject), and a label
// no deployment uses cannot collide with a real human.
const settingsTestIssuerLabel = "settings-e2e"

// settingsTestDevice is one provisioned human plus the device token claimed for
// them. The token is the only copy of that credential: nothing in this file logs
// it, and the row-level assertions find the device by its owner rather than by it.
type settingsTestDevice struct {
	// user is the users row the device belongs to.
	user auth.User
	// token is the claimed device token, sent as the bearer credential.
	token string
	// id is devices.id, resolved from the token's hash.
	id string
}

// settingsTestDeviceSet is the whole cast: two devices of user A and one of user B.
type settingsTestDeviceSet struct {
	// aliceA and aliceB are the same human's two machines, which is the pair the
	// done-when is about.
	aliceA, aliceB settingsTestDevice
	// bob is the tenant boundary: a different human, with a device of his own.
	bob settingsTestDevice
}

// provisionSettingsDevices mints and claims the three devices the done-when needs,
// through the REAL chain: auth.UserService.Provision → userStoreAdapter → store →
// users.id, then PairingService.MintPairingCode(ctx, userID, deviceName, scope) →
// pairing_codes.user_id, then ClaimPairingCode → devices.user_id.
//
// devices_e2e_test.go mints with "" as the owner, which is the OPERATOR path: a
// device token with no signed-in human behind it. The done-when needs OWNED
// devices, because the user id is resolved from devices.user_id of the
// authenticating device's own row and an unowned device has none — the handler
// answers 403 for that case before the store is reached.
//
// The four-string hazard is the reason this goes through the services rather than
// an INSERT: MintPairingCode(ctx, userID, deviceName, scope) takes four strings the
// compiler cannot tell apart, so a swapped pair (userID, deviceName) compiles,
// inserts the device name into the user_id column, and fails ONLY against a real
// database. TestUserIDRoundTripsThroughEverySeamToTheDeviceRow is the precedent for
// that chain and for why the hazard matters; this file reuses the chain rather than
// re-arguing it.
func provisionSettingsDevices(ctx context.Context, t *testing.T, pairing *auth.PairingService,
	users *auth.UserService, pg *store.PG) settingsTestDeviceSet {
	t.Helper()

	alice, err := users.Provision(ctx, settingsTestIssuerLabel, "subject-a", nil, false)
	if err != nil {
		t.Fatalf("Provision() for user A returned an error: %v", err)
	}
	bob, err := users.Provision(ctx, settingsTestIssuerLabel, "subject-b", nil, false)
	if err != nil {
		t.Fatalf("Provision() for user B returned an error: %v", err)
	}
	if alice.ID == "" || bob.ID == "" {
		t.Fatalf("Provision() returned empty user ids (%q, %q): the tenant boundary below "+
			"needs two real humans", alice.ID, bob.ID)
	}
	if alice.ID == bob.ID {
		t.Fatal("Provision() returned the SAME user id for two different subjects: the " +
			"two-tenant half of this test would prove nothing")
	}

	return settingsTestDeviceSet{
		aliceA: claimSettingsDevice(ctx, t, pairing, pg, alice, "settings-e2e-alice-a"),
		aliceB: claimSettingsDevice(ctx, t, pairing, pg, alice, "settings-e2e-alice-b"),
		bob:    claimSettingsDevice(ctx, t, pairing, pg, bob, "settings-e2e-bob"),
	}
}

// claimSettingsDevice mints a code owned by user and claims it, returning the
// device with its id resolved from the token's hash.
func claimSettingsDevice(ctx context.Context, t *testing.T, pairing *auth.PairingService,
	pg *store.PG, user auth.User, name string) settingsTestDevice {
	t.Helper()

	code, err := pairing.MintPairingCode(ctx, user.ID, name, "")
	if err != nil {
		t.Fatalf("MintPairingCode(%q) returned an error: %v", name, err)
	}
	token, err := pairing.ClaimPairingCode(ctx, code)
	if err != nil {
		t.Fatalf("ClaimPairingCode() for %q returned an error: %v", name, err)
	}
	if token == "" {
		t.Fatalf("the claim for %q returned an empty token", name)
	}

	// The row-level assertion the tenant boundary rests on: the device's owner is
	// the id Provision returned, read back out of the database rather than trusted
	// from any Go value on the way here. auth.HashToken is the same function the
	// store hashed the code with on write, so this is the lookup key rather than a
	// second hash of the credential.
	var owner *string
	if err := pg.Pool().QueryRow(ctx,
		`SELECT user_id FROM devices WHERE token_hash = $1`, auth.HashToken(token)).Scan(&owner); err != nil {
		t.Fatalf("reading devices.user_id for %q: %v", name, err)
	}
	if owner == nil {
		t.Fatalf("devices.user_id is NULL for %q: the mint's owner did not survive the "+
			"claim, and the handler would answer 403 for a device that has an owner", name)
	}
	if *owner != user.ID {
		t.Fatalf("devices.user_id for %q is %q, want %q: a swapped userID/deviceName would "+
			"land something else here", name, *owner, user.ID)
	}

	return settingsTestDevice{user: user, token: token, id: deviceIDForToken(ctx, t, pg, token)}
}

// settingsPut pushes document to /v1/settings as the device holding token, under
// the If-Match validator, and returns the recorder so a test can assert on the
// status, the ETag and the body together. An empty ifMatch sends no header, which
// is the missing-validator case rather than an empty one.
func settingsPut(t *testing.T, router http.Handler, token, ifMatch, document string) *httptest.ResponseRecorder {
	t.Helper()

	req := httptest.NewRequest(http.MethodPut, "/v1/settings", strings.NewReader(document))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	if ifMatch != "" {
		req.Header.Set("If-Match", ifMatch)
	}
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

// settingsGet pulls /v1/settings as the device holding token, with an optional
// If-None-Match.
func settingsGet(t *testing.T, router http.Handler, token, ifNoneMatch string) *httptest.ResponseRecorder {
	t.Helper()

	req := httptest.NewRequest(http.MethodGet, "/v1/settings", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	if ifNoneMatch != "" {
		req.Header.Set("If-None-Match", ifNoneMatch)
	}
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

// settingsStoredRow reads the stored value and version straight from Postgres,
// bypassing every layer above the store, and reports whether the row exists. It is
// the only way to prove the at-rest claim AT THE ROW rather than at the response: a
// response carrying plaintext would not disprove a column holding ciphertext.
// TestUserIDRoundTripsThroughEverySeamToTheDeviceRow uses the same accessor for its
// row-level assertions.
//
// A miss is a legitimate answer for the tenant-boundary assertion, so it is
// reported as found == false; anything else is a real failure and is NOT swallowed,
// because a swallowed database error would read as "user B has no row" and prove
// the boundary for the wrong reason. The miss is matched through errors.Is rather
// than by message text: pgx's ErrNoRows is the sentinel the pool returns, and a
// string comparison would break on a driver upgrade.
func settingsStoredRow(ctx context.Context, t *testing.T, pg *store.PG,
	userID string) (raw string, version int64, found bool) {
	t.Helper()

	err := pg.Pool().QueryRow(ctx,
		`SELECT settings, version FROM user_settings WHERE user_id = $1`, userID).Scan(&raw, &version)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return "", 0, false
		}
		t.Fatalf("reading user_settings for %q: %v", userID, err)
	}
	return raw, version, true
}

// TestSettingsSyncEndToEnd is the done-when, end to end, in its own order.
func TestSettingsSyncEndToEnd(t *testing.T) {
	// The migrated private schema, the app built over it by the composition root's
	// own buildApp, and the master key injected through the configuration the
	// fixture now takes from its caller. Without the key Deps.Settings is nil and
	// every assertion below would be a 503.
	pg := buildMigratedLiveApp(t)
	cfg := testConfig()
	cfg.SettingsMasterKey = settingsTestMasterKey
	app, pairing, users := buildLiveAppOverWithConfig(t, pg, cfg)

	// The router, built from the same deps the services came from. buildLiveApp
	// does this same two-step; the split is that this test needs both the services
	// (to provision real humans and devices) and the router (to drive the routes).
	srv, err := newServer(cfg, quietLogger(), app.deps)
	if err != nil {
		t.Fatalf("newServer() returned an error: %v", err)
	}
	router := srv.Router()
	ctx := t.Context()

	// The three devices, minted owned through the real chain.
	devices := provisionSettingsDevices(ctx, t, pairing, users, pg)

	// The premise of the whole done-when, asserted before any request depends on
	// it: user A's two machines are two DEVICE ROWS, not one device claimed twice.
	// If they were the same row, every "a second device pulls it back" assertion
	// below would be one device talking to itself.
	if devices.aliceA.id == "" || devices.aliceA.id == devices.aliceB.id {
		t.Fatalf("user A's two devices resolved to %q and %q, want two distinct device ids: "+
			"the second machine is not a separate row", devices.aliceA.id, devices.aliceB.id)
	}
	if devices.bob.id == devices.aliceA.id {
		t.Fatal("user B's device is user A's device: the two tenants share a row")
	}

	// --- 1. the first push, from device1 (user A) -----------------------------

	const first = `{"theme":"dark","n":1}`
	put1 := settingsPut(t, router, devices.aliceA.token, "0", first)
	if put1.Code != http.StatusOK {
		t.Fatalf("the first PUT as device1 = %d, want 200 (body %q)", put1.Code, put1.Body.String())
	}

	var put1Body struct {
		Version int64 `json:"version"`
	}
	if err := json.Unmarshal(put1.Body.Bytes(), &put1Body); err != nil {
		t.Fatalf("the 200 PUT body is not JSON: %v", err)
	}
	// Version 1 rather than 0: version 0 means "never written", so a row that
	// exists has been written.
	if put1Body.Version != 1 {
		t.Errorf("the first push reports version %d, want 1", put1Body.Version)
	}
	// The ETag is the version, and it is STRONG: RFC 9110 §13.1.1 requires strong
	// comparison for If-Match, so a W/ prefix would never match and would silently
	// disable the compare-and-swap this whole card rests on.
	etag := put1.Header().Get("ETag")
	if etag != `"1"` && etag != "1" {
		t.Errorf("the PUT's ETag = %q, want the version as a strong tag", etag)
	}
	if strings.HasPrefix(etag, "W/") {
		t.Errorf("the PUT's ETag %q is a WEAK validator: a weak tag never matches If-Match, "+
			"so the CAS would be silently disabled", etag)
	}

	// --- 2. device2 of the SAME user pulls it back ----------------------------

	get2 := settingsGet(t, router, devices.aliceB.token, "")
	if get2.Code != http.StatusOK {
		t.Fatalf("GET as device2 = %d, want 200 (body %q)", get2.Code, get2.Body.String())
	}

	var get2Body struct {
		Settings json.RawMessage `json:"settings"`
		Version  int64           `json:"version"`
	}
	if err := json.Unmarshal(get2.Body.Bytes(), &get2Body); err != nil {
		t.Fatalf("the 200 GET body is not JSON: %v", err)
	}
	if get2Body.Version != put1Body.Version {
		t.Errorf("device2 pulled version %d, device1 pushed %d: the two devices of one user "+
			"must agree on the version", get2Body.Version, put1Body.Version)
	}
	if got := get2.Header().Get("ETag"); got == "" {
		t.Error("device2's GET carries no ETag: a client cannot chain its next push onto a " +
			"validator it was never given")
	}

	// THE DONE-WHEN, AT THE DOCUMENT: what device2 receives is the settings device1
	// pushed. The assertion is on the DOCUMENT rather than on the stored bytes,
	// because two seals can never produce identical stored bytes — a fresh random
	// nonce per Seal makes encryption non-deterministic by construction.
	// THE DONE-WHEN, AT THE DOCUMENT, AND BYTE FOR BYTE. What device2 receives is
	// the settings device1 pushed — not "an equal document", but the same bytes.
	//
	// The comparison is against the CANONICAL form of what was pushed rather than
	// against the pushed string, and that is the one place a re-marshal is the
	// right tool rather than a hiding place: the server canonicalises before it
	// seals (SettingsService.Put), so the bytes that come back are the canonical
	// ones and comparing them to the client's key order would fail for a reason
	// that is the feature working. encoding/json's own sort-then-emit IS the
	// canonical form, so marshalling the pushed document through it is how this
	// file states "the same document" without re-implementing the rule.
	//
	// The map comparison this replaced proved the document had the right KEYS and
	// the right VALUES, and it was blind to key order — which is exactly the
	// property step 6 is about, so the two forms are not interchangeable and the
	// byte form is the stronger one.
	var pushed any
	if err := json.Unmarshal(json.RawMessage(first), &pushed); err != nil {
		t.Fatalf("the test's own document is not JSON: %v", err)
	}
	canonical, err := json.Marshal(pushed)
	if err != nil {
		t.Fatalf("re-marshalling the test's own document: %v", err)
	}
	if string(get2Body.Settings) != string(canonical) {
		t.Errorf("device2 pulled %s, want the byte-identical canonical form of what device1 "+
			"pushed: %s", get2Body.Settings, canonical)
	}

	// A conditional GET at the version just pulled is 304 with an ETag and NO
	// Content-Type (RFC 9110 §8.6). Asserted on the headers rather than only on the
	// status, which is the lesson respondRetryAfter's doc records.
	cond := settingsGet(t, router, devices.aliceB.token, get2.Header().Get("ETag"))
	if cond.Code != http.StatusNotModified {
		t.Errorf("a conditional GET at the current version = %d, want 304 (body %q)",
			cond.Code, cond.Body.String())
	}
	if cond.Header().Get("ETag") == "" {
		t.Error("the 304 carries no ETag: a client that cannot re-read its validator has " +
			"nothing to chain the next push onto")
	}
	if ct := cond.Header().Get("Content-Type"); ct != "" {
		t.Errorf("the 304 carries Content-Type %q, want none: RFC 9110 §8.6 gives a 304 no body", ct)
	}

	// --- 3. device3 (user B) never sees user A's document ---------------------

	get3 := settingsGet(t, router, devices.bob.token, "")
	if get3.Code != http.StatusNotFound {
		t.Fatalf("GET as user B's device = %d, want 404: user B has never pushed, and the "+
			"route must not fall through to user A's row (body %q)", get3.Code, get3.Body.String())
	}
	if strings.Contains(get3.Body.String(), "theme") || strings.Contains(get3.Body.String(), "dark") {
		t.Errorf("user B's 404 carries a fragment of user A's document:\n%s", get3.Body.String())
	}
	// And at the row, which is where the tenant boundary actually lives: the
	// WHERE user_id = $1 predicate, with the id resolved from the authenticating
	// device's own row in SQL.
	if _, _, found := settingsStoredRow(ctx, t, pg, devices.bob.user.ID); found {
		t.Error("user_settings has a row for user B, who has never pushed: the ownership " +
			"predicate did not exclude them")
	}

	// --- 4. the stale write ---------------------------------------------------

	stale := settingsPut(t, router, devices.aliceA.token,
		fmt.Sprint(put1Body.Version+1), `{"theme":"light","n":2}`)
	if stale.Code != http.StatusPreconditionFailed {
		t.Fatalf("a PUT at a stale version = %d, want 412 (body %q)", stale.Code, stale.Body.String())
	}
	// Nothing was written. The row is still at the version device1 pushed, so a 412
	// that also wrote would be a lost-update generator wearing a conflict's clothes.
	_, versionAfter, found := settingsStoredRow(ctx, t, pg, devices.aliceA.user.ID)
	if !found {
		t.Fatal("user A's user_settings row vanished after a rejected push")
	}
	if versionAfter != put1Body.Version {
		t.Errorf("user A's version is %d after a 412, want it unchanged at %d: the rejected "+
			"write moved the row", versionAfter, put1Body.Version)
	}

	// --- 5. the at-rest claim, at the row -------------------------------------

	// The stored value is whatever the wire format turns out to be — a JSON string
	// holding base64 of the versioned, sealed blob — and the assertion is that it
	// carries NO PLAINTEXT. Checked against every fragment of both documents this
	// test has pushed, so a future change that stored the document alongside the
	// ciphertext fails here rather than in a pg_dump.
	raw, _, found := settingsStoredRow(ctx, t, pg, devices.aliceA.user.ID)
	if !found {
		t.Fatal("user A has no user_settings row after a successful push")
	}
	for _, fragment := range []string{"theme", "dark", `"n"`, first, "light"} {
		if strings.Contains(raw, fragment) {
			t.Errorf("the stored settings column contains the plaintext fragment %q:\n%s",
				fragment, raw)
		}
	}
	if strings.Contains(raw, settingsTestMasterKey) {
		t.Error("the stored settings column contains the master key: the key must never reach " +
			"the database at all")
	}

	// --- 6. canonicalisation: the same settings, two key orders, THROUGH HTTP ----

	// THE ASSERTION THE DESIGN DID NOT HAVE, AND IT IS THE ONE THIS CARD ADDS.
	//
	// jsonb normalisation CANNOT make two pushes converge, because the stored value
	// is an opaque JSON string with no key order to reorder, and encryption is
	// non-deterministic by construction — a fresh nonce per Seal — so the
	// convergence has to be earned BEFORE sealing. This block is the first place
	// that is proved at the HTTP layer rather than at the cipher's: two devices of
	// one user push the same settings in two key orders, and the document the third
	// read pulls back is byte-identical to the canonical form of both.
	//
	// WHAT THIS REPLACES, and why the replacement is stronger rather than merely
	// different: the earlier form of this step sealed and opened the two key orders
	// through internal/settings directly and SKIPPED once the route existed, because
	// it could only prove the CIPHER converges and never that the SERVER
	// canonicalises before handing bytes to it. Asserting the server's half from
	// there would have meant re-implementing the seal inside the test to manufacture
	// the ciphertext whose decryption is then compared — a test of the test. Pushing
	// twice and reading once needs no such manufacturing, so the seal-layer helper
	// and its skip are gone from this file rather than left dead.
	const (
		orderOne = `{"theme":"dark","n":1,"z":{"y":2,"x":1}}`
		orderTwo = `{"z":{"x":1,"y":2},"n":1,"theme":"dark"}`
	)
	// Device B pushes the SAME settings in a different key order, at the version
	// device A's push landed at, so the row moves to version 2 and the two pushes
	// are two writes of one document rather than two documents.
	putB := settingsPut(t, router, devices.aliceB.token,
		fmt.Sprint(put1Body.Version), orderTwo)
	if putB.Code != http.StatusOK {
		t.Fatalf("the reordered PUT as device2 = %d, want 200 (body %q)",
			putB.Code, putB.Body.String())
	}
	var putBBody struct {
		Version int64 `json:"version"`
	}
	if err := json.Unmarshal(putB.Body.Bytes(), &putBBody); err != nil {
		t.Fatalf("the reordered 200 PUT body is not JSON: %v", err)
	}
	if putBBody.Version != put1Body.Version+1 {
		t.Errorf("the reordered push reports version %d, want %d: it is the SECOND write "+
			"of the same document, not a new one", putBBody.Version, put1Body.Version+1)
	}

	// Device A pulls it back, and the document is the canonical form of BOTH key
	// orders — which is the whole claim: the server canonicalised before it sealed,
	// so the key order either client sent is gone by the time the row is written.
	getA := settingsGet(t, router, devices.aliceA.token, "")
	if getA.Code != http.StatusOK {
		t.Fatalf("the pull after the reordered push = %d, want 200 (body %q)",
			getA.Code, getA.Body.String())
	}
	var getABody struct {
		Settings json.RawMessage `json:"settings"`
		Version  int64           `json:"version"`
	}
	if err := json.Unmarshal(getA.Body.Bytes(), &getABody); err != nil {
		t.Fatalf("the 200 GET body after the reordered push is not JSON: %v", err)
	}
	if getABody.Version != putBBody.Version {
		t.Errorf("the pull reports version %d, want the reordered push's %d",
			getABody.Version, putBBody.Version)
	}

	// BOTH orders are canonicalised to the same bytes, and the assertion is on the
	// bytes rather than on a re-decode into a map: a map comparison is blind to key
	// order, which is the exact difference under test. encoding/json's own
	// sort-then-emit is the canonical form, so marshalling each pushed order through
	// it states "the same document" without re-implementing the rule.
	canonicalise := func(document string) string {
		t.Helper()
		var value any
		if err := json.Unmarshal(json.RawMessage(document), &value); err != nil {
			t.Fatalf("the test's document %s is not JSON: %v", document, err)
		}
		out, err := json.Marshal(value)
		if err != nil {
			t.Fatalf("re-marshalling %s: %v", document, err)
		}
		return string(out)
	}
	wantCanonical := canonicalise(orderOne)
	if gotCanonical := canonicalise(orderTwo); gotCanonical != wantCanonical {
		t.Fatalf("the test's own two key orders do not converge to one canonical form (%s "+
			"and %s): the assertion below would prove nothing", wantCanonical, gotCanonical)
	}
	if string(getABody.Settings) != wantCanonical {
		t.Errorf("the document pulled after two differently-ordered pushes is %s, want the "+
			"canonical %s: the server did not canonicalise before sealing, so the key order "+
			"the client sent survived to the far side", getABody.Settings, wantCanonical)
	}

	// The two STORED rows are the same user's, and the stored value is opaque — so
	// the convergence is proved at the document rather than at the column, which is
	// the only layer that can prove it: two seals of one document can never produce
	// identical bytes.
	if _, version, found := settingsStoredRow(ctx, t, pg, devices.aliceA.user.ID); !found {
		t.Error("user A's user_settings row vanished after the reordered push")
	} else if version != putBBody.Version {
		t.Errorf("user A's stored version is %d, want %d after the reordered push",
			version, putBBody.Version)
	}

	// And the health check still answers, because a settings round trip must not be
	// able to take the process down with it.
	hz := httptest.NewRecorder()
	router.ServeHTTP(hz, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if hz.Code != http.StatusOK {
		t.Errorf("GET /healthz after the settings round trip = %d, want 200", hz.Code)
	}
}

// TestSettingsRouteIsMountedAndAnswers401WithoutACredential is the composition
// half of the same fact, and it is what proves the fixture above has to inject a
// key at all: with a database and NO master key the settings group is still
// MOUNTED, so an unauthenticated request is gated by the middleware (401) rather
// than answered 404 — and a 404 would say the feature does not exist, which is a
// different fact from "lever cannot serve it without a key".
//
// It runs over buildLiveApp, which builds its own configuration from testConfig()
// and therefore carries no key: the un-configured deployment, exactly what an
// operator who set LEVER_DATABASE_URL and forgot the key gets.
//
// The 503-with-an-authenticated-device half needs a device this composition can
// authenticate, which is internal/server's own handler test's job over a fake
// verifier; this file proves the group is registered in the composition root at
// all, which no unit test in that package can see.
func TestSettingsRouteIsMountedAndAnswers401WithoutACredential(t *testing.T) {
	_, _, router, _ := buildLiveApp(t)

	// BOTH verbs, and the reason is that the group registers two leaves. The GET
	// alone would pass with the PUT unmounted, and "the group is mounted" is the
	// claim this test makes.
	for _, method := range []string{http.MethodGet, http.MethodPut} {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(method, "/v1/settings", nil))
		if rec.Code == http.StatusNotFound {
			t.Fatalf("%s /v1/settings = 404: the settings group is not mounted, so neither "+
				"the middleware's gate nor the un-configured 503 can be reached (body %q)",
				method, rec.Body.String())
		}
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%s /v1/settings with no bearer token = %d, want 401: the middleware's "+
				"bearer check runs before anything that could answer 503", method, rec.Code)
		}
	}

	// Both spellings of the path are worth one line each, because the flat leaf
	// registration the route uses answers 404 on the trailing slash and a nested
	// r.Route("/v1/settings") would answer 200 on it. internal/server's handler
	// tests own that distinction; this asserts the unauthenticated one so a
	// mis-registered group cannot hide behind a green router test elsewhere.
	trailing := httptest.NewRecorder()
	router.ServeHTTP(trailing, httptest.NewRequest(http.MethodGet, "/v1/settings/", nil))
	if trailing.Code == http.StatusOK {
		t.Error("GET /v1/settings/ answers 200: the route is registered as a nested r.Route " +
			"rather than flat, which disagrees with chi.Walk and breaks the scope table")
	}
}
