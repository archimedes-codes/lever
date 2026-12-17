// The widening, asserted from the outside: a device holding lever:sync passes the
// five sync leaves and is refused everywhere else.
//
// WHY THIS FILE EXISTS. routeScopes is DATA, and a data change is invisible to a
// test that never supplies a credential the change could affect. Before this card
// every scope-supplying fake in this package handed back auth.ScopeDevice
// unconditionally — sync_service_fake_store_test.go's syncVerifier fed all 25
// router-driven sync tests with lever:device — so the three /v1/sync* keys could
// have named {auth.ScopeDevice} alone and the whole sync suite would still have
// passed. Nothing in the tree could tell the two apart.
//
// The two tests here are the two directions of that one fact, and both are
// router-driven rather than resolver-driven on purpose: TestResolverResolvesEach
// ProtectedRoute (scope_resolver_test.go) pins what the table DECLARES for each
// pattern, while these pin what the middleware actually DOES with a credential
// that holds the second member. A table row and a live 200/403 are different
// claims and both are wanted — the first fails when someone edits the value, the
// second fails when someone edits the middleware or the resolver that reads the
// table.
//
// The credential is syncTestTokenSyncOnly, the fourth case in syncVerifier, and
// it is the ONLY fixture in this package whose Device.Scope is not
// auth.ScopeDevice.
//
// Stdlib testing only, and no database: the router is built the way buildRouter
// builds one and the store behind it is a fake.
package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/archimedes-codes/lever/internal/auth"
)

// TestASyncOnlyDeviceIsAdmittedByEverySyncRoute drives all five /v1/sync leaves
// with a credential whose Device.Scope is auth.ScopeSync ALONE and asserts that
// none of them answers 403.
//
// ⚠️ THE ASSERTION IS ONLY "NOT 403", AND THAT IS DELIBERATE. The middleware's
// gate is what is under test here — auth.RequireDeviceToken's Covers check
// against the widened requirement — and NOT the handlers' arms behind it. Four of
// the five leaves will answer 400 or 500 on this call: an empty push body, a pull
// with no cursor, a vault GET against a fake whose vault lookup was never armed.
// Those statuses are the HANDLERS' business and handlers_sync_test.go and
// handlers_sync_vault_test.go already pin them with real fixtures; restating them
// here would couple a scope test to a body-shape test and would make this file
// fail for a reason that has nothing to do with scope.
//
// A 403 means the widening did not work. Anything else means the middleware let
// the credential through and the request went as far as a handler, which is the
// whole claim.
//
// THE FIVE ARE ONE VERB-SET OVER THREE PATTERNS, which is why the list is five
// rows and routeScopes carries three keys: POST and GET /v1/sync/records share a
// key, GET and PUT /v1/sync/vault share one, and /v1/sync/manifest has a single
// verb. The keys are asserted flat, matching routes.go's routeSync.
func TestASyncOnlyDeviceIsAdmittedByEverySyncRoute(t *testing.T) {
	fake := &syncFakeStore{}
	srv, _ := syncRouter(t, fake, "")
	d := &syncServer{srv: srv, store: fake}

	for _, leaf := range []struct{ method, path, body string }{
		{http.MethodPost, syncPushPath, ""},
		{http.MethodGet, syncPullPath, ""},
		{http.MethodGet, syncManifestPath, ""},
		{http.MethodGet, syncVaultPath, ""},
		{http.MethodPut, syncVaultPath, ""},
	} {
		t.Run(leaf.method+" "+leaf.path, func(t *testing.T) {
			rec := d.do(t, leaf.method, leaf.path, syncTestTokenSyncOnly, leaf.body)
			if rec.Code == http.StatusForbidden {
				t.Errorf("%s %s as a device holding lever:sync alone = 403 (body %q): "+
					"the /v1/sync* keys did not admit it. A device minted the second "+
					"member of the vocabulary must pass these five leaves, which is "+
					"the whole of card #39's route change", leaf.method, leaf.path,
					rec.Body.String())
			}
			// The status is logged rather than asserted on, because a reader
			// debugging a 403 regression wants to see what the leaf actually
			// answered. The t.Errorf above is the assertion; this line is
			// only the evidence trail.
			t.Logf("%s %s answered %d (body %q)", leaf.method, leaf.path, rec.Code, rec.Body.String())
		})
	}
}

// TestASyncOnlyDeviceIsRefusedByANonSyncRoute is the other direction, and it is
// the executable form of ADR 0014's "What this decision does NOT close": the same
// credential on a route whose key names ONE member is refused 403.
//
// A device minted lever:sync-only is locked out of the other thirteen keys. That
// is not a defect this card papers over, it is the reason the three sync keys were
// WIDENED rather than narrowed: a device cannot hold two values, so a
// {auth.ScopeSync}-only entry would have 403'd every device that exists, and a
// device holding lever:sync alone has nothing else to reach. The widening is a
// precondition for the cumulative state — a list-valued devices.scope and a
// splitting Covers — and this test records exactly where the precondition stops.
//
// The router is built in this file rather than by reaching for an existing
// helper, and for two measured reasons: newTestServer goes through testDeps(),
// which supplies NO Verifier at all, and newTestServerWithVerifier builds an
// auth.PairingService over a PairingStore, so it cannot serve a hand-picked
// Device — a PairingStore hands back a row, not a scope. syncRouter's body is the
// shape that works and it is copied here with a sync-only verifier in the Verifier
// slot.
func TestASyncOnlyDeviceIsRefusedByANonSyncRoute(t *testing.T) {
	const devicesPath = "/v1/devices/current"

	srv := scopeWideningRouter(t, &syncOnlyVerifier{})

	req := httptest.NewRequest(http.MethodGet, devicesPath, nil)
	req.Header.Set("Authorization", "Bearer "+syncTestTokenSyncOnly)
	rec := httptest.NewRecorder()
	srv.Router().ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("GET %s as a device holding lever:sync alone = %d (body %q), want 403: "+
			"a device that holds the second member and NOT the first must be refused "+
			"by every key that names one, and this is the lockout ADR 0014 names under "+
			"\"What this decision does NOT close\"", devicesPath, rec.Code, rec.Body.String())
	}

	// The error code is the middleware's, not the handler's: RFC 6750 §3.1
	// reserves insufficient_scope for a credential that is valid and simply does
	// not cover the route. Asserting it here is what separates "refused for scope"
	// from "refused for some other reason that also happens to be a 403" — a
	// handler's own 403 carries a plain JSON body and no WWW-Authenticate challenge.
	if challenge := rec.Header().Get("WWW-Authenticate"); challenge == "" {
		t.Errorf("the 403 carried no WWW-Authenticate header: a scope refusal " +
			"from auth.RequireDeviceToken always challenges with the error code, " +
			"so a 403 without one came from somewhere other than the scope gate")
	} else if !strings.Contains(challenge, `error="insufficient_scope"`) {
		t.Errorf("WWW-Authenticate = %q, want it to carry error=\"insufficient_scope\"",
			challenge)
	}
	if got := errorText(t, rec); got != "insufficient scope" {
		t.Errorf("the 403 message is %q, want %q", got, "insufficient scope")
	}
}

// scopeWideningRouter builds a server over the REAL NewRouter shape whose
// Verifier answers exactly one credential — a device holding auth.ScopeSync and
// nothing else.
//
// syncRouter's body, copied rather than reused: syncRouter's own Verifier is
// &syncVerifier{}, which answers four credentials including the three device-scoped
// ones, and what this test needs is a router where the ONLY credential that
// resolves is the sync-only one. testDeps() supplies the disabled store and no
// Verifier, so neither of the package's two server builders can be reached for
// here — see the test's doc for why.
func scopeWideningRouter(t *testing.T, verifier *syncOnlyVerifier) *Server {
	t.Helper()

	deps := testDeps()
	deps.Verifier = verifier

	logger, _ := newTestLogger()
	srv, err := New(testConfig(), logger, deps)
	if err != nil {
		t.Fatalf("New() returned an error: %v", err)
	}
	return srv
}

// syncOnlyVerifier is the injected auth.TokenVerifier for the refusal test, and it
// answers ONE credential: the one holding auth.ScopeSync alone.
//
// It is a separate type from syncVerifier rather than a fourth case in it, because
// the two tests need different credential surfaces: the admission test drives a
// real SyncStore over syncRouter's four-credential verifier, and the refusal test
// needs a router where nothing but the sync-only device resolves so a 403 cannot
// be mistaken for a miss on some other credential.
//
// It is NOT a map, for the reason devices_fake_store_test.go gives: a map of
// tokens would be a second source of truth about which credentials exist. One
// switch arm over one constant.
type syncOnlyVerifier struct{}

// VerifyDeviceToken implements auth.TokenVerifier.
func (*syncOnlyVerifier) VerifyDeviceToken(_ context.Context, token string) (auth.Device, error) {
	if token != syncTestTokenSyncOnly {
		return auth.Device{}, auth.ErrInvalidToken
	}
	return auth.Device{
		ID:     syncTestDeviceSyncOnly,
		Name:   "sync-test-sync-only",
		Scope:  auth.ScopeSync,
		UserID: syncTestUserA,
	}, nil
}
