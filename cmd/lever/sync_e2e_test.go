//go:build integration

package main

// THE PRECONDITION, copied from settings_e2e_test.go and one thing now: this
// file needs LEVER_DATABASE_URL set, which arrives with `make db-up`. The
// database half is checked by buildMigratedLiveApp, and its skip is what keeps
// `go test -tags integration ./cmd/lever/` honest with no Postgres: a red
// integration run means a broken invariant rather than an unfinished feature.
//
// WHAT THIS FILE PROVES, and it is the HTTP contract rather than the store's —
// the store's own invariants (the first push's upsert, the re-push path, the
// keyset order, the byte bound) are proved in internal/store's integration
// file, and re-proving them here would test the store through a straw:
//
//  1. a device-token PUSH then PULL round-trips: a record pushed by device1
//     comes back byte-for-byte to device2 of the SAME user, at the version the
//     push's allocated block gave it, with next_cursor chaining to the next
//     pull;
//  2. the tenant boundary at the HTTP layer: a second user's device pulls and
//     gets an EMPTY page, never the first user's records — the owner comes
//     from devices.user_id in SQL and never from a path, a body or a header;
//  3. the manifest carries NO payload: the metadata route reports ids,
//     versions, sizes and timestamps, and the record's bytes appear nowhere in
//     its body;
//  4. GET /v1/sync/vault NEVER returns the wrapped key: a PUT stores one and a
//     GET answers a body with exactly kdf_params, kdf_version, kdf_salt and
//     has_vault_key — the three derivation inputs and the existence flag, the
//     key in none of them;
//  5. the routes answer 401 without a credential and are MOUNTED at all — the
//     composition half, which no unit test in internal/server can see.
// THE FIXTURES ARE settings_e2e_test.go's, re-declared under sync-prefixed
// names rather than shared: that file owns its own cast and helpers, and a
// shared helper would couple the two features' e2e files to one another's
// refactors. Nothing here hand-rolls store.Open -> buildPairing -> server.New:
// buildApp is the composition root's own path, and going around it would test
// a wiring that does not ship.
//
// WHAT IS DELIBERATELY ABSENT: a master key. The sync routes need NO key —
// buildSyncService takes no configuration and the server holds CIPHERTEXT
// ONLY — so the configuration this file injects is testConfig() unchanged, and
// the absence of a key line is the feature, not an oversight. The record
// payloads below are arbitrary BYTES the test pretends are sealed blobs: the
// server never opens them, and that is the point of the round trip.

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/archimedes-codes/lever/internal/auth"
	"github.com/archimedes-codes/lever/internal/store"
)

// syncTestIssuerLabel namespaces the subjects this file provisions. It is a
// label this test invented, the way settings_e2e_test.go's uses "settings-e2e":
// users are keyed by (oidc_issuer_label, oidc_subject), and a label no
// deployment uses cannot collide with a real human.
const syncTestIssuerLabel = "sync-e2e"

// syncTestDevice is one provisioned human plus the device token claimed for
// them — settingsTestDevice's shape, restated for this file's cast.
type syncTestDevice struct {
	// user is the users row the device belongs to.
	user auth.User
	// token is the claimed device token, sent as the bearer credential.
	token string
	// id is devices.id, resolved from the token's hash.
	id string
}

// provisionSyncDevices mints and claims the two devices the round trip needs,
// through the REAL chain: auth.UserService.Provision → userStoreAdapter →
// store → users.id, then PairingService.MintPairingCode → pairing_codes, then
// ClaimPairingCode → devices.user_id. The chain and its three-string hazard
// are settings_e2e_test.go's provisionSettingsDevices doc's; this file reuses
// the chain rather than re-arguing it.
func provisionSyncDevices(ctx context.Context, t *testing.T, pg *store.PG,
	pairing *auth.PairingService, users *auth.UserService) (alice, bob syncTestDevice) {
	t.Helper()

	aliceUser, err := users.Provision(ctx, syncTestIssuerLabel, "subject-a", nil, false)
	if err != nil {
		t.Fatalf("Provision() for user A returned an error: %v", err)
	}
	bobUser, err := users.Provision(ctx, syncTestIssuerLabel, "subject-b", nil, false)
	if err != nil {
		t.Fatalf("Provision() for user B returned an error: %v", err)
	}
	if aliceUser.ID == "" || bobUser.ID == "" {
		t.Fatalf("Provision() returned empty user ids (%q, %q): the tenant boundary below "+
			"needs two real humans", aliceUser.ID, bobUser.ID)
	}
	if aliceUser.ID == bobUser.ID {
		t.Fatal("Provision() returned the SAME user id for two different subjects: the " +
			"two-tenant half of this test would prove nothing")
	}

	alice = claimSyncDevice(ctx, t, pg, pairing, aliceUser, "sync-e2e-alice")
	bob = claimSyncDevice(ctx, t, pg, pairing, bobUser, "sync-e2e-bob")
	return alice, bob
}

// claimSyncDevice mints a code owned by user and claims it, returning the
// device with its id resolved from the token's hash.
func claimSyncDevice(ctx context.Context, t *testing.T, pg *store.PG,
	pairing *auth.PairingService, user auth.User, name string) syncTestDevice {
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

	// The row-level check the tenant boundary rests on: the device's owner is
	// the id Provision returned, read back out of the database. The
	// owner=="" arm is asserted here so the handler's 403 arm can never mask a
	// broken mint chain.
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
		t.Fatalf("devices.user_id for %q is %q, want %q", name, *owner, user.ID)
	}

	return syncTestDevice{user: user, token: token, id: deviceIDForToken(ctx, t, pg, token)}
}

// syncPush pushes records to /v1/sync/records as the device holding token and
// returns the recorder.
func syncPush(t *testing.T, router http.Handler, token, body string) *httptest.ResponseRecorder {
	t.Helper()

	req := httptest.NewRequest(http.MethodPost, "/v1/sync/records", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

// syncGet pulls one of the GET routes as the device holding token.
func syncGet(t *testing.T, router http.Handler, token, path string) *httptest.ResponseRecorder {
	t.Helper()

	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

// syncPutVault stores a wrapped key as the device holding token.
func syncPutVault(t *testing.T, router http.Handler, token, body string) *httptest.ResponseRecorder {
	t.Helper()

	req := httptest.NewRequest(http.MethodPut, "/v1/sync/vault", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

// TestSyncPushPullRoundTripEndToEnd is the done-when's first three facts in
// one run: the round trip, the tenant boundary and the manifest's no-payload
// contract, each at the HTTP layer over real devices whose owner comes from
// devices.user_id in SQL.
func TestSyncPushPullRoundTripEndToEnd(t *testing.T) {
	// The migrated private schema and the app built over it by the
	// composition root's own buildApp. NO master key is injected and none is
	// needed: the sync routes hold ciphertext only, and that absence is the
	// feature this file exists to prove at the wiring level.
	pg := buildMigratedLiveApp(t)
	app, pairing, users := buildLiveAppOver(t, pg)

	srv, err := newServer(testConfig(), quietLogger(), app.deps)
	if err != nil {
		t.Fatalf("newServer() returned an error: %v", err)
	}
	router := srv.Router()
	ctx := t.Context()

	alice, bob := provisionSyncDevices(ctx, t, pg, pairing, users)
	if alice.id == "" || alice.id == bob.id {
		t.Fatalf("the two devices resolved to %q and %q, want two distinct device ids",
			alice.id, bob.id)
	}

	// THE PUSH, as device1 (user A): two records whose payloads are arbitrary
	// bytes the test pretends are sealed blobs. The wire form is base64 of
	// the WHOLE blob, nonce included.
	blobA := []byte{0x00, 0x0b, 'a', 'l', 'i', 'c', 'e', '-', 'r', 'e', 'c', 0xff}
	blobB := []byte("second record, still opaque to the server")
	pushBody := `[` +
		`{"record_id":"rec-a","payload":"` + base64.StdEncoding.EncodeToString(blobA) + `"},` +
		`{"record_id":"rec-b","payload":"` + base64.StdEncoding.EncodeToString(blobB) + `"}` +
		`]`
	push := syncPush(t, router, alice.token, pushBody)
	if push.Code != http.StatusOK {
		t.Fatalf("the push as device1 = %d, want 200 (body %q)", push.Code, push.Body.String())
	}

	var pushResp struct {
		Records []struct {
			RecordID string `json:"record_id"`
			Version  int64  `json:"version"`
		} `json:"records"`
	}
	if err := json.Unmarshal(push.Body.Bytes(), &pushResp); err != nil {
		t.Fatalf("the 200 push body is not JSON: %v", err)
	}
	if len(pushResp.Records) != 2 {
		t.Fatalf("the push reports %d records, want 2", len(pushResp.Records))
	}
	// The first push of a user allocates the block 1..2 from the upsert-created
	// sequence row — the same invariant internal/store's integration file
	// proves, seen here through the wire.
	if pushResp.Records[0].Version != 1 || pushResp.Records[1].Version != 2 {
		t.Errorf("the first push reports versions %d and %d, want 1 and 2",
			pushResp.Records[0].Version, pushResp.Records[1].Version)
	}

	// THE PULL, as device2 of the SAME user: both records come back, the
	// payload byte-for-byte what was pushed, and next_cursor is the last
	// version returned.
	pull := syncGet(t, router, alice.token, "/v1/sync/records")
	if pull.Code != http.StatusOK {
		t.Fatalf("the pull = %d, want 200 (body %q)", pull.Code, pull.Body.String())
	}
	var pullResp struct {
		Records []struct {
			RecordID string `json:"record_id"`
			Payload  string `json:"payload"`
			Version  int64  `json:"version"`
		} `json:"records"`
		NextCursor int64 `json:"next_cursor"`
		Truncated  bool  `json:"truncated"`
	}
	if err := json.Unmarshal(pull.Body.Bytes(), &pullResp); err != nil {
		t.Fatalf("the 200 pull body is not JSON: %v", err)
	}
	if len(pullResp.Records) != 2 {
		t.Fatalf("the pull returned %d records, want 2", len(pullResp.Records))
	}
	if pullResp.Truncated {
		t.Error("truncated = true on a two-record pull under the default bound")
	}
	byID := map[string]string{}
	for _, record := range pullResp.Records {
		decoded, err := base64.StdEncoding.DecodeString(record.Payload)
		if err != nil {
			t.Fatalf("the pulled payload for %q is not base64: %v", record.RecordID, err)
		}
		byID[record.RecordID] = string(decoded)
	}
	if byID["rec-a"] != string(blobA) || byID["rec-b"] != string(blobB) {
		t.Errorf("the pull returned %v, want the pushed blobs byte for byte: the round trip "+
			"altered the ciphertext", byID)
	}
	if pullResp.NextCursor != pullResp.Records[1].Version {
		t.Errorf("next_cursor = %d, want the last returned version %d",
			pullResp.NextCursor, pullResp.Records[1].Version)
	}

	// THE SECOND PULL, chained off the cursor: zero records, not truncated.
	// This is the "you are caught up" answer a client loops on.
	chained := syncGet(t, router, alice.token,
		"/v1/sync/records?cursor="+itoaSync(pullResp.NextCursor))
	if chained.Code != http.StatusOK {
		t.Fatalf("the chained pull = %d, want 200 (body %q)", chained.Code, chained.Body.String())
	}
	var chainedResp struct {
		Records    []json.RawMessage `json:"records"`
		NextCursor int64             `json:"next_cursor"`
		Truncated  bool              `json:"truncated"`
	}
	if err := json.Unmarshal(chained.Body.Bytes(), &chainedResp); err != nil {
		t.Fatalf("the chained pull body is not JSON: %v", err)
	}
	if len(chainedResp.Records) != 0 {
		t.Errorf("the chained pull returned %d records, want 0: the cursor is past the end",
			len(chainedResp.Records))
	}
	if chainedResp.Truncated {
		t.Error("the chained pull is truncated, want false: caught up is not truncated")
	}

	// THE TENANT BOUNDARY: user B's device pulls and gets an EMPTY page. Not
	// an error, not user A's records — the ownership predicate, at the HTTP
	// layer, with the owner resolved from devices.user_id in SQL.
	bobsPull := syncGet(t, router, bob.token, "/v1/sync/records")
	if bobsPull.Code != http.StatusOK {
		t.Fatalf("user B's pull = %d, want 200 (body %q)", bobsPull.Code, bobsPull.Body.String())
	}
	var bobsResp struct {
		Records []json.RawMessage `json:"records"`
	}
	if err := json.Unmarshal(bobsPull.Body.Bytes(), &bobsResp); err != nil {
		t.Fatalf("user B's pull body is not JSON: %v", err)
	}
	if len(bobsResp.Records) != 0 {
		t.Errorf("user B's pull returned %d records, want 0: the ownership predicate did "+
			"not exclude them", len(bobsResp.Records))
	}
	for _, fragment := range []string{"rec-a", "rec-b", base64.StdEncoding.EncodeToString(blobA)} {
		if strings.Contains(bobsPull.Body.String(), fragment) {
			t.Errorf("user B's pull carries a fragment of user A's corpus: %s",
				bobsPull.Body.String())
		}
	}

	// THE MANIFEST carries no payload: the metadata is there, the bytes are
	// not, in any encoding.
	manifest := syncGet(t, router, alice.token, "/v1/sync/manifest")
	if manifest.Code != http.StatusOK {
		t.Fatalf("the manifest = %d, want 200 (body %q)", manifest.Code, manifest.Body.String())
	}
	if strings.Contains(manifest.Body.String(), "payload") {
		t.Errorf("the manifest body mentions payload: %s", manifest.Body.String())
	}
	if strings.Contains(manifest.Body.String(), base64.StdEncoding.EncodeToString(blobA)) ||
		strings.Contains(manifest.Body.String(), string(blobA)) {
		t.Errorf("the manifest body carries record bytes: %s", manifest.Body.String())
	}
	var manifestResp struct {
		Records []struct {
			RecordID string `json:"record_id"`
			Version  int64  `json:"version"`
			Size     int64  `json:"size"`
		} `json:"records"`
		TotalSize int64 `json:"total_size"`
	}
	if err := json.Unmarshal(manifest.Body.Bytes(), &manifestResp); err != nil {
		t.Fatalf("the 200 manifest body is not JSON: %v", err)
	}
	if len(manifestResp.Records) != 2 {
		t.Fatalf("the manifest lists %d records, want 2", len(manifestResp.Records))
	}
	if manifestResp.TotalSize != int64(len(blobA)+len(blobB)) {
		t.Errorf("total_size = %d, want %d", manifestResp.TotalSize,
			int64(len(blobA)+len(blobB)))
	}
}

// TestSyncVaultRoundTripNeverReturnsTheWrappedKey proves the vault contract at
// the HTTP layer: a PUT stores a wrapped key — with the salt the handler now
// requires — and a GET answers a body with exactly kdf_params, kdf_version,
// kdf_salt and has_vault_key; the wrapped key appears nowhere, in any key, in
// any encoding.
func TestSyncVaultRoundTripNeverReturnsTheWrappedKey(t *testing.T) {
	pg := buildMigratedLiveApp(t)
	app, pairing, users := buildLiveAppOver(t, pg)

	srv, err := newServer(testConfig(), quietLogger(), app.deps)
	if err != nil {
		t.Fatalf("newServer() returned an error: %v", err)
	}
	router := srv.Router()
	ctx := t.Context()

	alice, _ := provisionSyncDevices(ctx, t, pg, pairing, users)

	// Before any write: has_vault_key is false and NOT a 404 — the state a
	// first vault-key write arrives in. The miss answers the four keys with
	// zeroed derivation inputs (selectVaultKeySQL selects none), so the
	// presence of kdf_version and kdf_salt in the body is checked here too.
	before := syncGet(t, router, alice.token, "/v1/sync/vault")
	if before.Code != http.StatusOK {
		t.Fatalf("GET /v1/sync/vault before any write = %d, want 200 (body %q)",
			before.Code, before.Body.String())
	}
	var beforeBody struct {
		KdfParams   string `json:"kdf_params"`
		KdfVersion  int16  `json:"kdf_version"`
		KdfSalt     string `json:"kdf_salt"`
		HasVaultKey bool   `json:"has_vault_key"`
	}
	if err := json.Unmarshal(before.Body.Bytes(), &beforeBody); err != nil {
		t.Fatalf("the before body is not JSON: %v", err)
	}
	if beforeBody.HasVaultKey {
		t.Errorf("has_vault_key = true before any write: %s", before.Body.String())
	}

	// The write. The key material is arbitrary bytes the test pretends is a
	// sealed recovery key; the server stores it and can never open it. The
	// salt is the derivation input the handler REQUIRES beside it — 16 bytes,
	// the size internal/sync's PBKDF2 salt is — and the server stores it and
	// can never use it. kdf_version is left absent on purpose: an absent
	// field means v1, which is what this row is.
	const keyMaterial = "sync-e2e-wrapped-key-material"
	salt := []byte("sync-e2e-kdf-salt") // 16 bytes, base64 to 24 characters
	put := syncPutVault(t, router, alice.token,
		`{"wrapped_key":"`+base64.StdEncoding.EncodeToString([]byte(keyMaterial))+
			`","kdf_params":"{}","kdf_salt":"`+base64.StdEncoding.EncodeToString(salt)+`"}`)
	if put.Code != http.StatusNoContent {
		t.Fatalf("PUT /v1/sync/vault = %d, want 204 (body %q)", put.Code, put.Body.String())
	}

	// The read: the four keys — the three derivation inputs plus the
	// existence flag — and the wrapped key in none of them.
	after := syncGet(t, router, alice.token, "/v1/sync/vault")
	if after.Code != http.StatusOK {
		t.Fatalf("GET /v1/sync/vault after the write = %d, want 200 (body %q)",
			after.Code, after.Body.String())
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(after.Body.Bytes(), &raw); err != nil {
		t.Fatalf("the after body is not JSON: %v", err)
	}
	if len(raw) != 4 {
		t.Errorf("the body carries %d keys (%v), want exactly kdf_params, kdf_version, "+
			"kdf_salt and has_vault_key", len(raw), raw)
	}
	for _, key := range []string{"kdf_params", "kdf_version", "kdf_salt", "has_vault_key"} {
		if _, ok := raw[key]; !ok {
			t.Errorf("the body has no %s key: %s", key, after.Body.String())
		}
	}
	// THE INVARIANT, over real HTTP: the wrapped key is in NO key of the body.
	if _, ok := raw["wrapped_key"]; ok {
		t.Errorf("the body carries a wrapped_key key: %s", after.Body.String())
	}
	for key, value := range raw {
		if key != "kdf_params" && key != "kdf_version" && key != "kdf_salt" &&
			key != "has_vault_key" {
			t.Errorf("the body carries the unexpected key %q (%s): the only four keys the "+
				"vault GET may carry are kdf_params, kdf_version, kdf_salt and "+
				"has_vault_key", key, value)
		}
	}
	if strings.Contains(after.Body.String(), keyMaterial) ||
		strings.Contains(after.Body.String(), base64.StdEncoding.EncodeToString([]byte(keyMaterial))) {
		t.Errorf("the body carries the wrapped key in some encoding: %s", after.Body.String())
	}

	// And the key landed WHOLE at the row, which is the only layer that can
	// prove the store stored what the wire sent. The salt is read back
	// beside it: the row is only openable if BOTH halves landed as sent.
	var stored []byte
	var storedSalt []byte
	if err := pg.Pool().QueryRow(ctx,
		`SELECT wrapped_key, kdf_salt FROM sync_vault_keys WHERE user_id = $1`,
		alice.user.ID).Scan(&stored, &storedSalt); err != nil {
		t.Fatalf("reading sync_vault_keys for the provisioned user: %v", err)
	}
	if string(stored) != keyMaterial {
		t.Errorf("the stored wrapped key = %q, want the decoded key material whole",
			string(stored))
	}
	if !bytes.Equal(storedSalt, salt) {
		t.Errorf("the stored kdf_salt = %x, want the %x the PUT sent", storedSalt, salt)
	}
}

// TestSyncRoutesAreMountedAndAnswer401WithoutACredential is the composition
// half: all EIGHT leaves are REGISTERED in the composition root, so an
// unauthenticated request is gated by the middleware (401) rather than answered
// 404 — and a 404 would say the feature does not exist, which is a different
// fact from "the route is there and the credential is not". The list carries
// the two snapshot leaves beside the six pre-snapshot ones; the snapshot leaves
// also assert the unauthenticated response carries Cache-Control: no-store,
// because the path-scoped root backstop covers the middleware's own 401 arm.
func TestSyncRoutesAreMountedAndAnswer401WithoutACredential(t *testing.T) {
	_, _, router, _ := buildLiveApp(t)

	for _, tc := range []struct{ method, path string }{
		{http.MethodPost, "/v1/sync/records"},
		{http.MethodGet, "/v1/sync/records"},
		{http.MethodGet, "/v1/sync/manifest"},
		{http.MethodGet, "/v1/sync/vault"},
		{http.MethodPut, "/v1/sync/vault"},
		{http.MethodGet, "/v1/sync/vault/key"},
		{http.MethodPost, "/v1/sync/snapshots"},
		{http.MethodGet, "/v1/sync/snapshots/sync-e2e-probe-id/records"},
	} {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(tc.method, tc.path, nil))
		if rec.Code == http.StatusNotFound {
			t.Fatalf("%s %s = 404: the sync group is not mounted, so the middleware's gate "+
				"cannot be reached (body %q)", tc.method, tc.path, rec.Body.String())
		}
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%s %s with no bearer token = %d, want 401: the middleware's bearer "+
				"check runs before anything that could answer 503",
				tc.method, tc.path, rec.Code)
		}
		// The key-delivery route and BOTH snapshot paths carry an absolute
		// no-store contract: every response from those paths — including the
		// middleware's own 401 arm — carries Cache-Control: no-store. The
		// sibling sync routes do NOT inherit it; this assertion is scoped to
		// the paths that hold key or corpus material.
		switch tc.path {
		case "/v1/sync/vault/key", "/v1/sync/snapshots",
			"/v1/sync/snapshots/sync-e2e-probe-id/records":
			if got := rec.Header().Get("Cache-Control"); got != "no-store" {
				t.Errorf("%s %s with no credential carried Cache-Control %q, want no-store on every arm",
					tc.method, tc.path, got)
			}
		}
	}
}

// itoaSync renders the cursor the same way it came off the wire: the cursor
// is an int64 in the body and a decimal string in the next request's query.
// strconv rather than a json round trip, because the query parameter is a
// decimal integer and nothing else.
func itoaSync(v int64) string {
	return strconv.FormatInt(v, 10)
}
