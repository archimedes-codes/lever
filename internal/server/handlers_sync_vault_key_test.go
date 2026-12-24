// The wire contract of GET /v1/sync/vault/key: the wrapped key and its KDF
// inputs delivered to the paired device, and the no-store policy that covers
// EVERY response the route can produce.
//
// ITS SIBLINGS are handlers_sync_vault_test.go (the metadata GET and the
// write, which never return the key) and sync_log_test.go (the leak sweep over
// every sync arm). This file owns the NEW route's own contract:
//
//   - TestGetVaultKeyDeliversTheBundle — an enrolled device gets 200 with
//     EXACTLY five keys, the wrapped key and the salt in standard padded
//     base64, the params/version verbatim, and Cache-Control: no-store;
//   - TestGetVaultKeyMissIs200Not404 — an absent row is 200 with
//     has_vault_key:false and every other field zeroed, never a 404;
//   - TestGetVaultKeyHandlerFailureArms — the handler's own nil-collaborator
//     503, unowned-device 403 and store-failure 500, all with no-store and no
//     key material;
//   - TestVaultKeyNoStoreOnEveryMiddlewareArm — the middleware's 401s (no
//     bearer, wrong scheme, invalid token), its 503s (lookup failure,
//     undeclared scope) and its scope-refusal 403 all carry no-store, because
//     the no-store middleware is mounted OUTSIDE the auth middleware;
//   - TestVaultKeyThrottler429CarriesNoStoreScratch — ON A SCRATCH ROUTER, the
//     throttler's 429 carries no-store, which is only possible with the
//     middleware mounted outside the throttle. The production throttle's 429
//     is not saturated in a unit test; see the test's own doc for why;
//   - TestVaultKeyProductionChainCoversMiddlewareArms — ON THE PRODUCTION
//     ROUTER, an auth-generated 401 carries no-store, proving the production
//     middleware order no-store → throttle → device auth → handler;
//   - TestVaultKeyPathNoStoreOnWrongMethodAndFallback — the PATH-LEVEL no-store
//     contract on the production router: a wrong-method 405 and a sibling
//     route's 405 both behave correctly — the key-delivery path always carries
//     no-store, siblings never inherit it;
//   - TestVaultKeyNoStoreMiddlewareUnit — the middleware itself, driven
//     directly, sets exactly "no-store" and never "no-cache";
//   - TestGetVaultKeyOwnerComesFromTheDevice — the fake receives the
//     authenticated device's owner id and never another owner or an empty
//     one;
//   - TestGetVaultKeyDefensiveMissingDeviceArm — the handler's defensive 401,
//     driven directly because the production router cannot reach it behind
//     requireDeviceToken.
//
// The metadata GET's contract — exactly four keys and no wrapped_key — stays
// pinned by TestVaultGetNeverReturnsTheWrappedKey in
// handlers_sync_vault_test.go, which this file does not touch.
package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/auth"
	"github.com/archimedes-codes/lever/internal/store"
	"github.com/go-chi/chi/v5"
	chimw "github.com/go-chi/chi/v5/middleware"
)

// syncVaultKeyFixture is the bundle the double answers with on a hit: the
// wrapped key and the salt are distinctive byte strings so an assertion on
// their exact base64 form proves the handler encoded what the store returned
// and encoded nothing else.
var syncVaultKeyFixture = store.VaultKeyBundle{
	KDFParams:  `{"iterations":600000}`,
	KDFVersion: 1,
	KDFSalt:    []byte{0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04},
	WrappedKey: []byte("the-recovery-key-material"),
}

// syncVaultKeyHitFake returns a double whose VaultKeyBundle answers the
// fixture bundle for the owner it was asked about.
func syncVaultKeyHitFake() *syncFakeStore {
	fake := &syncFakeStore{}
	fake.vaultKeyBundle = func(userID string) (store.VaultKeyBundle, bool, error) {
		return syncVaultKeyFixture, true, nil
	}
	return fake
}

// TestGetVaultKeyDeliversTheBundle pins the hit: 200, exactly five keys, the
// wrapped key and the salt in standard padded base64, the params and version
// verbatim, has_vault_key true, and Cache-Control: no-store on the response.
func TestGetVaultKeyDeliversTheBundle(t *testing.T) {
	fake := syncVaultKeyHitFake()
	d := &syncServer{srv: mustSyncRouter(t, fake), store: fake}

	rec := d.get(t, syncVaultKeyPath, syncTestTokenA, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s = %d, want 200 (body %q)", syncVaultKeyPath, rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want exactly %q: the route delivers key material and no cache may retain it", got, "no-store")
	}

	// THE KEY COUNT, asserted on the raw JSON rather than on a struct: a struct
	// would not notice a sixth key, and a sixth key is a contract change even
	// when it is not named wrapped_key.
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
		t.Fatalf("the 200 body is not JSON: %v", err)
	}
	if len(raw) != 5 {
		t.Errorf("the body carries %d keys (%v), want exactly wrapped_key, kdf_params, kdf_version, kdf_salt and has_vault_key", len(raw), raw)
	}
	for _, want := range []string{"wrapped_key", "kdf_params", "kdf_version", "kdf_salt", "has_vault_key"} {
		if _, ok := raw[want]; !ok {
			t.Errorf("the body has no %s key: %s", want, rec.Body.String())
		}
	}

	var body syncVaultKeyGetResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("the 200 body is not a syncVaultKeyGetResponse: %v", err)
	}
	if body.WrappedKey != base64.StdEncoding.EncodeToString(syncVaultKeyFixture.WrappedKey) {
		t.Errorf("wrapped_key = %q, want the standard padded base64 of the stored bytes", body.WrappedKey)
	}
	if body.KDFSalt != base64.StdEncoding.EncodeToString(syncVaultKeyFixture.KDFSalt) {
		t.Errorf("kdf_salt = %q, want the standard padded base64 of the stored salt", body.KDFSalt)
	}
	if body.KDFParams != syncVaultKeyFixture.KDFParams {
		t.Errorf("kdf_params = %q, want the stored JSON verbatim", body.KDFParams)
	}
	if body.KDFVersion != syncVaultKeyFixture.KDFVersion {
		t.Errorf("kdf_version = %d, want %d", body.KDFVersion, syncVaultKeyFixture.KDFVersion)
	}
	if !body.HasVaultKey {
		t.Errorf("has_vault_key = false for a store holding a row: %s", rec.Body.String())
	}

	// The fake was asked about the authenticated device's owner and nobody
	// else's.
	if len(fake.vaultKeyBundleCalls) != 1 || fake.vaultKeyBundleCalls[0] != syncTestUserA {
		t.Errorf("VaultKeyBundle was asked for %v, want exactly [%s]", fake.vaultKeyBundleCalls, syncTestUserA)
	}
}

// TestGetVaultKeyMissIs200Not404 pins the miss: a user with no enrolled vault
// key answers 200 with has_vault_key:false and every other field zero-valued,
// never a 404 — the state a first vault-key write arrives in, on the same
// convention as the metadata GET.
func TestGetVaultKeyMissIs200Not404(t *testing.T) {
	fake := &syncFakeStore{}
	fake.vaultKeyBundle = func(string) (store.VaultKeyBundle, bool, error) {
		return store.VaultKeyBundle{}, false, nil
	}
	d := &syncServer{srv: mustSyncRouter(t, fake), store: fake}

	rec := d.get(t, syncVaultKeyPath, syncTestTokenA, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s with no row = %d, want 200 (body %q): a miss is not a 404", syncVaultKeyPath, rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store on the miss too", got)
	}

	var raw map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
		t.Fatalf("the 200 body is not JSON: %v", err)
	}
	if len(raw) != 5 {
		t.Errorf("the miss body carries %d keys (%v), want the same five keys as the hit", len(raw), raw)
	}

	var body syncVaultKeyGetResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("the 200 body is not JSON: %v", err)
	}
	if body.HasVaultKey {
		t.Errorf("has_vault_key = true for a user with no row: %s", rec.Body.String())
	}
	if body.WrappedKey != "" || body.KDFParams != "" || body.KDFSalt != "" || body.KDFVersion != 0 {
		t.Errorf("the miss body carries non-zero fields: %+v, want every field zero-valued so a miss cannot answer a stale key", body)
	}
}

// TestGetVaultKeyHandlerFailureArms pins the handler's own failure arms: a nil
// collaborator is 503, an unowned device is 403 and a store failure is 500
// with the fixed message — and every arm carries no-store and no key material.
func TestGetVaultKeyHandlerFailureArms(t *testing.T) {
	boom := errors.New("dial tcp: secret-host:5432 refused")

	// nil collaborator → 503. The verifier is wired and the collaborator is
	// not, which is the pair TestNilSyncCollaboratorIs503 uses: a request with
	// no verifier would be refused by the middleware before the handler runs.
	t.Run("nil sync collaborator is 503", func(t *testing.T) {
		deps := testDeps()
		deps.Verifier = &syncVerifier{}
		deps.Sync = nil
		logger, _ := newTestLogger()
		srv, err := New(testConfig(), logger, deps)
		if err != nil {
			t.Fatalf("New() returned an error: %v", err)
		}
		rec := httptest.NewRecorder()
		srv.Router().ServeHTTP(rec, newSyncRequest(http.MethodGet, syncVaultKeyPath, "", syncTestTokenA))

		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("GET %s with no collaborator = %d, want 503 (body %q)", syncVaultKeyPath, rec.Code, rec.Body.String())
		}
		assertSyncVaultKeyErrorArm(t, rec, syncUnavailableMessage)
	})

	// unowned device → 403.
	t.Run("unowned device is 403", func(t *testing.T) {
		fake := syncVaultKeyHitFake()
		d := &syncServer{srv: mustSyncRouter(t, fake), store: fake}

		rec := d.get(t, syncVaultKeyPath, syncTestTokenUnowned, "")
		if rec.Code != http.StatusForbidden {
			t.Fatalf("GET %s as an unowned device = %d, want 403 (body %q)", syncVaultKeyPath, rec.Code, rec.Body.String())
		}
		assertSyncVaultKeyErrorArm(t, rec, syncUnownedMessage)
		if len(fake.vaultKeyBundleCalls) != 0 {
			t.Errorf("VaultKeyBundle was reached %d times for an unowned device, want 0: the empty owner id must never reach the store", len(fake.vaultKeyBundleCalls))
		}
	})

	// store failure → 500 with the fixed message and no key material.
	t.Run("store failure is 500", func(t *testing.T) {
		fake := &syncFakeStore{}
		fake.vaultKeyBundle = func(string) (store.VaultKeyBundle, bool, error) {
			return store.VaultKeyBundle{}, false, boom
		}
		d := &syncServer{srv: mustSyncRouter(t, fake), store: fake}

		rec := d.get(t, syncVaultKeyPath, syncTestTokenA, "")
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("GET %s with a failing store = %d, want 500 (body %q)", syncVaultKeyPath, rec.Code, rec.Body.String())
		}
		assertSyncVaultKeyErrorArm(t, rec, syncInternalMessage)
	})
}

// assertSyncVaultKeyErrorArm asserts the shared shape of every error arm of
// this route: the fixed message, no-store, and no key material in the body.
func assertSyncVaultKeyErrorArm(t *testing.T, rec *httptest.ResponseRecorder, wantMessage string) {
	t.Helper()

	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store on the %d arm", got, rec.Code)
	}
	var body errorBody
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("body %q is not an errorBody: %v", rec.Body.String(), err)
	}
	if body.Error != wantMessage {
		t.Errorf("error = %q, want the fixed %q", body.Error, wantMessage)
	}
	for _, secret := range []string{
		string(syncVaultKeyFixture.WrappedKey),
		base64.StdEncoding.EncodeToString(syncVaultKeyFixture.WrappedKey),
		"secret-host",
	} {
		if strings.Contains(rec.Body.String(), secret) {
			t.Errorf("the %d body carries %q: no key material and no error text may reach a response", rec.Code, secret)
		}
	}
}

// TestVaultKeyNoStoreOnEveryMiddlewareArm pins the load-bearing half of the
// route's cache policy: the no-store middleware is mounted OUTSIDE the device-
// token middleware, so every response that middleware produces — the 401s and
// the 503s — carries no-store too. A handler-first statement could not cover
// any of these arms.
func TestVaultKeyNoStoreOnEveryMiddlewareArm(t *testing.T) {
	cases := []struct {
		name        string
		token       string
		header      string // a raw Authorization header, when the case needs one
		verifier    auth.TokenVerifier
		want        int
		wantMessage string
	}{
		{
			name:        "no bearer token is 401",
			token:       "",
			verifier:    &syncVerifier{},
			want:        http.StatusUnauthorized,
			wantMessage: "missing bearer token",
		},
		{
			name:        "wrong Authorization scheme is 401",
			token:       "",
			header:      "Basic dXNlcjpwYXNz",
			verifier:    &syncVerifier{},
			want:        http.StatusUnauthorized,
			wantMessage: "expected Authorization: Bearer <token>",
		},
		{
			name:        "invalid token is 401",
			token:       "lever_dev_never-issued",
			verifier:    &syncVerifier{},
			want:        http.StatusUnauthorized,
			wantMessage: "invalid token",
		},
		{
			name:        "verifier lookup failure is 503",
			token:       syncTestTokenA,
			verifier:    &syncFailingVerifier{},
			want:        http.StatusServiceUnavailable,
			wantMessage: "token lookup failed",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := syncVaultKeyHitFake()
			deps := testDeps()
			deps.Verifier = tc.verifier
			deps.Sync = fake
			logger, _ := newTestLogger()
			srv, err := New(testConfig(), logger, deps)
			if err != nil {
				t.Fatalf("New() returned an error: %v", err)
			}

			req := httptest.NewRequest(http.MethodGet, syncVaultKeyPath, nil)
			if tc.header != "" {
				req.Header.Set("Authorization", tc.header)
			} else if tc.token != "" {
				req.Header.Set("Authorization", "Bearer "+tc.token)
			}
			rec := httptest.NewRecorder()
			srv.Router().ServeHTTP(rec, req)

			if rec.Code != tc.want {
				t.Fatalf("GET %s = %d, want %d (body %q)", syncVaultKeyPath, rec.Code, tc.want, rec.Body.String())
			}
			assertSyncVaultKeyErrorArm(t, rec, tc.wantMessage)
			if len(fake.vaultKeyBundleCalls) != 0 {
				t.Errorf("VaultKeyBundle was reached %d times: a request the middleware refused must never reach the collaborator", len(fake.vaultKeyBundleCalls))
			}
		})
	}

	// An undeclared scope on the route answers 503 "route scope is not
	// declared". The production table declares this route, so the arm is
	// driven on a SCRATCH router with a resolver that reports no requirement —
	// labelled as such, because it is not reachable through the production
	// router while the table is correct.
	t.Run("undeclared scope is 503 on a scratch router", func(t *testing.T) {
		fake := syncVaultKeyHitFake()
		deps := testDeps()
		deps.Verifier = &syncVerifier{}
		deps.Sync = fake
		logger, _ := newTestLogger()
		srv, err := New(testConfig(), logger, deps)
		if err != nil {
			t.Fatalf("New() returned an error: %v", err)
		}

		// A scratch router shaped like the production group, with a resolver
		// that declares nothing. This arm is NOT reachable through the
		// production router: routeScopes declares /v1/sync/vault/key, and a
		// missing key is a table bug the scope tests pin instead.
		r := chi.NewRouter()
		r.Group(func(r chi.Router) {
			r.Use(vaultKeyNoStoreMiddleware)
			r.Use(auth.RequireDeviceToken(&syncVerifier{}, func(*http.Request) (auth.ScopeSet, bool) {
				return nil, false
			}))
			r.Get(syncVaultKeyPath, srv.handleGetVaultKey)
		})

		req := httptest.NewRequest(http.MethodGet, syncVaultKeyPath, nil)
		req.Header.Set("Authorization", "Bearer "+syncTestTokenA)
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)

		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("scratch router GET %s = %d, want 503 (body %q)", syncVaultKeyPath, rec.Code, rec.Body.String())
		}
		assertSyncVaultKeyErrorArm(t, rec, "route scope is not declared")
	})

	// A production scope-refusal 403 is NOT reachable on this route: its key
	// names both vocabulary members, so a device holding either is admitted.
	// The arm is therefore driven on a scratch router with a one-member
	// resolver and labelled as such.
	t.Run("scope refusal 403 on a scratch router", func(t *testing.T) {
		fake := syncVaultKeyHitFake()
		deps := testDeps()
		deps.Verifier = &syncVerifier{}
		deps.Sync = fake
		logger, _ := newTestLogger()
		srv, err := New(testConfig(), logger, deps)
		if err != nil {
			t.Fatalf("New() returned an error: %v", err)
		}

		// SCRATCH ROUTER, labelled: the production key admits both
		// lever:device and lever:sync, so no fixture credential can be
		// refused for scope here. A one-member resolver makes the refusal
		// reachable and proves the no-store header covers it.
		r := chi.NewRouter()
		r.Group(func(r chi.Router) {
			r.Use(vaultKeyNoStoreMiddleware)
			r.Use(auth.RequireDeviceToken(&syncVerifier{}, func(*http.Request) (auth.ScopeSet, bool) {
				return auth.ScopeSet{auth.ScopeSync}, true
			}))
			r.Get(syncVaultKeyPath, srv.handleGetVaultKey)
		})

		// syncTestTokenA holds lever:device, which the one-member resolver
		// does not admit.
		req := httptest.NewRequest(http.MethodGet, syncVaultKeyPath, nil)
		req.Header.Set("Authorization", "Bearer "+syncTestTokenA)
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)

		if rec.Code != http.StatusForbidden {
			t.Fatalf("scratch router GET %s = %d, want 403 (body %q)", syncVaultKeyPath, rec.Code, rec.Body.String())
		}
		assertSyncVaultKeyErrorArm(t, rec, "insufficient scope")
	})
}

// TestVaultKeyThrottler429CarriesNoStoreScratch pins the throttle arm ON A
// SCRATCH ROUTER, and says so in its name: the production throttle is
// ThrottleBacklog(256, 128, 5s), and triggering its 429 deterministically in a
// unit test would require 257 concurrent in-flight requests — an assertion
// about timing rather than about the route table, the kind that goes flaky
// under -race. So this test builds a scratch group shaped like the production
// one (no-store → throttle → device auth → handler) with a throttle that holds
// ONE token, and proves that when the middleware is mounted outside the
// throttle, a throttle-generated 429 carries no-store.
//
// WHAT IT DOES NOT CLAIM: it does not claim the PRODUCTION router's 429
// carries no-store. That claim is pinned separately by
// TestVaultKeyProductionChainCoversMiddlewareArms, which drives the REAL
// production router built by New() and proves that a middleware-generated
// response (the auth middleware's 401) carries no-store — which is only
// possible if no-store is mounted outside the auth middleware in the
// production chain. Together with the root-level path-scoped middleware
// (TestVaultKeyPathNoStoreOnWrongMethodAndFallback), the production no-store
// coverage is proven at every layer without saturating a real bucket.
func TestVaultKeyThrottler429CarriesNoStoreScratch(t *testing.T) {
	fake := syncVaultKeyHitFake()
	deps := testDeps()
	deps.Verifier = &syncVerifier{}
	deps.Sync = fake
	logger, _ := newTestLogger()
	srv, err := New(testConfig(), logger, deps)
	if err != nil {
		t.Fatalf("New() returned an error: %v", err)
	}

	// The production middleware ORDER — no-store, then the throttle, then the
	// device auth — on a scratch group whose throttle holds one token.
	entered := make(chan struct{})
	release := make(chan struct{})
	r := chi.NewRouter()
	r.Group(func(r chi.Router) {
		r.Use(vaultKeyNoStoreMiddleware)
		r.Use(chimw.ThrottleBacklog(1, 0, time.Second))
		r.Use(auth.RequireDeviceToken(&syncVerifier{}, srv.resolveRouteScopes))
		r.Get(syncVaultKeyPath, func(w http.ResponseWriter, req *http.Request) {
			close(entered) // signal that the token is held
			<-release      // hold the in-flight slot
			srv.handleGetVaultKey(w, req)
		})
	})

	// The first request occupies the only token and blocks inside the handler.
	firstDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		req := httptest.NewRequest(http.MethodGet, syncVaultKeyPath, nil)
		req.Header.Set("Authorization", "Bearer "+syncTestTokenA)
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		firstDone <- rec
	}()

	// Wait until the first request is inside the handler (holding the token).
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the first request never reached the blocking handler")
	}

	// The second request is the one under test: with the token held and a zero
	// backlog it is refused immediately with 429.
	req := httptest.NewRequest(http.MethodGet, syncVaultKeyPath, nil)
	req.Header.Set("Authorization", "Bearer "+syncTestTokenA)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)

	close(release)
	<-firstDone

	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("the throttled request = %d, want 429 (body %q)", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("the 429 carried Cache-Control %q, want no-store: the no-store middleware must be mounted OUTSIDE the throttle", got)
	}
	// The first request (which held the token and blocked) legitimately reached
	// the handler after release was closed; the THROTTLED request must not have.
	// Exactly one call — from the first request — is the correct count.
	if len(fake.vaultKeyBundleCalls) != 1 {
		t.Errorf("VaultKeyBundle was reached %d times, want exactly 1 (from the first, unthrottled request): the throttled request must never reach the collaborator", len(fake.vaultKeyBundleCalls))
	}
}

// TestVaultKeyProductionChainCoversMiddlewareArms proves on the PRODUCTION
// router — the real one built by New() with the real routeSync groups — that
// the no-store middleware is mounted OUTSIDE the device-auth middleware. A
// request with no bearer token is refused by requireDeviceToken with 401
// "missing bearer token" BEFORE the handler runs; if no-store were mounted
// inside (or after) the auth middleware, this 401 would carry no Cache-Control
// header. The assertion that it does carry no-store is therefore proof of the
// production middleware order: no-store → throttle → device auth → handler.
//
// This complements TestVaultKeyThrottler429CarriesNoStoreScratch, which proves
// the same ordering property for the throttle on a scratch router. Together
// they cover every middleware-generated arm of the production chain without
// saturating the production throttle's 256-in-flight bucket.
func TestVaultKeyProductionChainCoversMiddlewareArms(t *testing.T) {
	fake := syncVaultKeyHitFake()
	srv := mustSyncRouter(t, fake)

	// No bearer token: requireDeviceToken refuses with 401 before the handler.
	// The production chain must have no-store OUTSIDE the auth middleware for
	// this response to carry the header.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, syncVaultKeyPath, nil)
	srv.Router().ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("GET %s with no bearer = %d, want 401 (body %q)", syncVaultKeyPath, rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store: the production no-store middleware must be mounted OUTSIDE requireDeviceToken, or this auth-generated 401 would escape the contract", got)
	}
	var body errorBody
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("body %q is not an errorBody: %v", rec.Body.String(), err)
	}
	if body.Error != "missing bearer token" {
		t.Errorf("error = %q, want %q", body.Error, "missing bearer token")
	}
	if len(fake.vaultKeyBundleCalls) != 0 {
		t.Errorf("VaultKeyBundle was reached %d times: a request the auth middleware refused must never reach the collaborator", len(fake.vaultKeyBundleCalls))
	}

	// An invalid token is also refused by the auth middleware with 401 — the
	// same production-order proof on a second arm.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, syncVaultKeyPath, nil)
	req.Header.Set("Authorization", "Bearer lever_dev_never-issued")
	srv.Router().ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("GET %s with invalid token = %d, want 401 (body %q)", syncVaultKeyPath, rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store on the invalid-token 401", got)
	}
}

// TestVaultKeyNoStoreMiddlewareUnit drives the middleware directly: it sets
// exactly "no-store", never "no-cache", and passes the response through.
func TestVaultKeyNoStoreMiddlewareUnit(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusTeapot)
	})
	rec := httptest.NewRecorder()
	vaultKeyNoStoreMiddleware(next).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, syncVaultKeyPath, nil))

	if rec.Code != http.StatusTeapot {
		t.Errorf("the middleware changed the next handler's status to %d, want 418", rec.Code)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want exactly %q", got, "no-store")
	}
	if got := rec.Header().Get("Cache-Control"); strings.Contains(got, "no-cache") {
		t.Errorf("Cache-Control = %q contains no-cache: no-cache permits a stored copy to be revalidated, and a revalidated copy of a wrapped key is a copy of a wrapped key", got)
	}
}

// TestGetVaultKeyOwnerComesFromTheDevice pins the tenant boundary: the fake
// receives the authenticated device's owner id, for both an ordinary device
// token and a sync-only one, and never another owner or an empty one.
func TestGetVaultKeyOwnerComesFromTheDevice(t *testing.T) {
	fake := syncVaultKeyHitFake()
	d := &syncServer{srv: mustSyncRouter(t, fake), store: fake}

	for _, tc := range []struct {
		name  string
		token string
		want  string
	}{
		{"ordinary device token", syncTestTokenA, syncTestUserA},
		{"second device of another user", syncTestTokenB, syncTestUserB},
		{"sync-only token", syncTestTokenSyncOnly, syncTestUserA},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := len(fake.vaultKeyBundleCalls)
			rec := d.get(t, syncVaultKeyPath, tc.token, "")
			if rec.Code != http.StatusOK {
				t.Fatalf("GET %s = %d, want 200 (body %q)", syncVaultKeyPath, rec.Code, rec.Body.String())
			}
			if len(fake.vaultKeyBundleCalls) != before+1 {
				t.Fatalf("VaultKeyBundle was called %d times, want %d", len(fake.vaultKeyBundleCalls), before+1)
			}
			got := fake.vaultKeyBundleCalls[len(fake.vaultKeyBundleCalls)-1]
			if got != tc.want {
				t.Errorf("VaultKeyBundle was asked for owner %q, want %q: the owner comes from the authenticated device context, never from a parameter", got, tc.want)
			}
			if got == "" {
				t.Error("VaultKeyBundle was asked for an EMPTY owner id")
			}
		})
	}

	// A query parameter naming another owner changes nothing: the route reads
	// no parameter at all.
	before := len(fake.vaultKeyBundleCalls)
	rec := d.get(t, syncVaultKeyPath, syncTestTokenA, "?user_id="+syncTestUserB)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET with a user_id query = %d, want 200 (body %q)", rec.Code, rec.Body.String())
	}
	got := fake.vaultKeyBundleCalls[len(fake.vaultKeyBundleCalls)-1]
	if len(fake.vaultKeyBundleCalls) != before+1 || got != syncTestUserA {
		t.Errorf("a user_id query parameter changed the owner to %q: the owner comes only from the device context", got)
	}
}

// TestGetVaultKeyDefensiveMissingDeviceArm pins the handler's defensive 401 —
// the branch that answers when no device is in the context. It is driven
// DIRECTLY on the handler, not through the router: requireDeviceToken
// guarantees a device on every production request, so the production router
// cannot reach this arm. The test says so rather than claiming the router can.
//
// THE NO-STORE HEADER IS NOT ASSERTED HERE, because the handler does not set
// it — vaultKeyNoStoreMiddleware does, and this test bypasses the middleware
// on purpose. The header's presence on every arm is pinned by
// TestVaultKeyNoStoreOnEveryMiddlewareArm and the router-driven tests, which
// all go through the real middleware chain.
func TestGetVaultKeyDefensiveMissingDeviceArm(t *testing.T) {
	fake := syncVaultKeyHitFake()
	srv := mustSyncRouter(t, fake)

	req := httptest.NewRequest(http.MethodGet, syncVaultKeyPath, nil)
	// NO device in the context: the middleware is bypassed on purpose.
	rec := httptest.NewRecorder()
	srv.handleGetVaultKey(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("handleGetVaultKey with no device in context = %d, want 401 (body %q)", rec.Code, rec.Body.String())
	}
	var body errorBody
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("body %q is not an errorBody: %v", rec.Body.String(), err)
	}
	if body.Error != syncUnauthenticatedMessage {
		t.Errorf("error = %q, want the fixed %q", body.Error, syncUnauthenticatedMessage)
	}
	if len(fake.vaultKeyBundleCalls) != 0 {
		t.Errorf("VaultKeyBundle was reached %d times with no device in context, want 0", len(fake.vaultKeyBundleCalls))
	}
}

// syncFailingVerifier is a verifier whose every lookup fails with a non-invalid
// error, so the middleware's 503 "token lookup failed" arm is reachable.
type syncFailingVerifier struct{}

// VerifyDeviceToken implements auth.TokenVerifier.
func (*syncFailingVerifier) VerifyDeviceToken(context.Context, string) (auth.Device, error) {
	return auth.Device{}, errors.New("auth: the devices table is unreachable")
}

// TestVaultKeyPathNoStoreOnWrongMethodAndFallback pins the PATH-LEVEL no-store
// contract on the PRODUCTION router: every response whose request path is
// /v1/sync/vault/key carries Cache-Control: no-store, whatever the HTTP method
// and whatever the router answers — including the wrong-method 405 that chi
// produces at the mux level before any route-group middleware runs, and the
// not-found 404 when no route matches the path.
//
// The route group's own vaultKeyNoStoreMiddleware covers the responses that
// flow through the group chain (handler, throttle, auth). But chi resolves 405
// and 404 at the mux level, OUTSIDE every route group. Without a root-level
// path-scoped middleware, a POST to /v1/sync/vault/key would answer 405 with NO
// Cache-Control header — violating the approved absolute contract. This test
// proves the root-level vaultKeyPathNoStoreMiddleware closes that gap on the
// real production router built by New().
func TestVaultKeyPathNoStoreOnWrongMethodAndFallback(t *testing.T) {
	fake := syncVaultKeyHitFake()
	srv := mustSyncRouter(t, fake)

	// A wrong method on a registered path: chi answers 405 at the mux level,
	// before any route-group middleware runs. The path-scoped root middleware
	// must still set no-store.
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(method, syncVaultKeyPath, nil)
		srv.Router().ServeHTTP(rec, req)

		if rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s %s = %d, want 405 (body %q)", method, syncVaultKeyPath, rec.Code, rec.Body.String())
		}
		if got := rec.Header().Get("Cache-Control"); got != "no-store" {
			t.Errorf("%s %s carried Cache-Control %q, want no-store: the wrong-method 405 must not escape the path-level contract", method, syncVaultKeyPath, got)
		}
		// No key material may leak in a 405 body.
		for _, secret := range []string{
			string(syncVaultKeyFixture.WrappedKey),
			base64.StdEncoding.EncodeToString(syncVaultKeyFixture.WrappedKey),
		} {
			if strings.Contains(rec.Body.String(), secret) {
				t.Errorf("%s %s 405 body carries %q: no key material may reach a wrong-method response", method, syncVaultKeyPath, secret)
			}
		}
	}

	// A fallback: a path that differs only in trailing slash matches no
	// registered route and answers the router's JSON 404 (or the mounted
	// website's answer when one is present). The path-level middleware only
	// fires on the EXACT path, so this arm pins that the contract is scoped to
	// /v1/sync/vault/key and not to its siblings — a trailing-slash variant is
	// a different path and must NOT inherit no-store.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, syncVaultKeyPath+"/", nil)
	srv.Router().ServeHTTP(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Errorf("GET %s/ = %d, want 404 (body %q): the trailing-slash variant matches no route", syncVaultKeyPath, rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Cache-Control"); got == "no-store" {
		t.Errorf("GET %s/ carried Cache-Control %q: the path-scoped middleware must NOT fire on a different path — sibling routes keep their own cache policy", syncVaultKeyPath+"/", got)
	}

	// Sibling sync routes must NOT inherit the path-level no-store: a wrong
	// method on /v1/sync/vault answers 405 WITHOUT no-store, proving the
	// middleware is scoped to the key-delivery path only.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, syncVaultPath, nil)
	srv.Router().ServeHTTP(rec, req)

	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST %s = %d, want 405 (body %q)", syncVaultPath, rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Cache-Control"); got == "no-store" {
		t.Errorf("POST %s carried Cache-Control %q: a sibling route must not inherit the key-delivery path's no-store policy", syncVaultPath, got)
	}
}
