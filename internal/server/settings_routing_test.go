// The routing and wiring pins of the two settings routes: what the MIDDLEWARE
// answers, how the leaf is registered, who owns the document, and what the
// constructor's nil rule buys.
//
// It is split from handlers_settings_test.go, which holds the two success
// responses, the conditional GET and the two failure arms, because the two are
// different subjects and the file was past AGENTS.md's 600-line tripwire — "a file
// you are about to grow past ~600 lines is split in the same commit that grows it".
// The shared helpers (newSettingsServer, settingsFakeService, storedDocument, the
// fixtures) live in settings_fake_store_test.go; every settings test file is in
// package server, so all of them are visible from here.
//
// WHAT IS UNDER TEST, and it is one subject: the settings group is wired the way
// the rest of the tree's protected surface is wired, and every property that
// wiring depends on has a name here.
//
//   - the middleware's own 401 for no bearer token and the handler's 503 for a nil
//     collaborator, in that order — the degrade order's first two statements, and
//     the reason a 503 test needs a WIRED verifier to be observable at all;
//   - the FLAT registration: 200 on /v1/settings and 404 on /v1/settings/, which
//     is the pin that stops a future "tidy" reintroducing the r.Route wrapper that
//     chi.Walk reports as "/v1/settings/" and that the scope table cannot key;
//   - the tenant boundary: the owner comes from the credential and from no request
//     field, asserted over two devices of two users and three impersonation
//     attempts;
//   - NewSettingsService's nil rule, which is what makes the 503 above the answer
//     for exactly the two deployment facts and for nothing else;
//   - the group sits behind RequireDeviceToken and the resolver is consulted for
//     it, so an unknown credential is refused and a declared route is served.
//
// scope_resolver_test.go's TestResolverResolvesEachProtectedRoute and
// TestEveryProtectedRouteHasADeclaredScope are the table-driven versions of the
// last two; the pins here are the ones that read from the handler side.
package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// TestSettingsRouteAnswers503WithoutACollaborator pins the FIRST statement of the
// degrade order on both routes: a nil Deps.Settings answers 503 before any request
// work, and the message names BOTH variables that make it nil, because "no
// database" and "no master key" look identical from the outside and want opposite
// actions.
//
// The deployment this arm pins is the one an operator gets who set
// LEVER_DATABASE_URL and forgot LEVER_SETTINGS_MASTER_KEY: testDeps() supplies
// neither a Settings nor a Verifier, so the verifier is wired below and the
// collaborator is left nil — the middleware passes, and the handler's FIRST
// statement answers.
func TestSettingsRouteAnswers503WithoutACollaborator(t *testing.T) {
	logger, _ := newTestLogger()
	// THE VERIFIER IS WIRED AND THE COLLABORATOR IS NOT, AND THAT PAIR IS THE
	// TEST. testDeps() supplies neither, so a request through newTestServer is
	// refused by the middleware with 503 "token lookup failed" before the handler
	// runs — which is a DIFFERENT 503 for a different reason, and asserting the
	// collaborator's message against it would prove nothing about the handler.
	// The deployment this arm pins is the one an operator gets who set
	// LEVER_DATABASE_URL and forgot LEVER_SETTINGS_MASTER_KEY: the middleware
	// passes, and the handler's FIRST statement answers.
	deps := testDeps()
	deps.Verifier = &settingsVerifier{}
	deps.Settings = nil
	srv, err := New(testConfig(), logger, deps)
	if err != nil {
		t.Fatalf("New() returned an error: %v", err)
	}

	for _, tc := range []struct{ name, method string }{
		{"read", http.MethodGet},
		{"write", http.MethodPut},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, settingsPath,
				strings.NewReader(`{"theme":"dark"}`))
			req.Header.Set("Authorization", "Bearer "+settingsTestTokenA)
			req.Header.Set("If-Match", "0")
			rec := httptest.NewRecorder()
			srv.Router().ServeHTTP(rec, req)

			if rec.Code != http.StatusServiceUnavailable {
				t.Fatalf("%s %s with no collaborator = %d, want 503 (body %q)",
					tc.method, settingsPath, rec.Code, rec.Body.String())
			}
			var body errorBody
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatalf("body %q is not an errorBody: %v", rec.Body.String(), err)
			}
			if body.Error != settingsUnavailableMessage {
				t.Errorf("error = %q, want the fixed message %q", body.Error, settingsUnavailableMessage)
			}
			for _, named := range []string{"LEVER_SETTINGS_MASTER_KEY", "LEVER_DATABASE_URL"} {
				if !strings.Contains(body.Error, named) {
					t.Errorf("error %q does not name %s, so a client that can tell the two "+
						"nil causes apart cannot fix its own deployment", body.Error, named)
				}
			}
		})
	}
}

// TestSettingsRouteAnswers401WithoutACredential is the middleware's gate, asserted
// at the router: a request with no bearer token is refused before the verifier or
// the handler is ever consulted, so the 503 above cannot mask it.
//
// This is the same fact TestRouterServesAllRegisteredGroups' two settings rows
// assert, stated here beside the handler tests so the degrade order reads in one
// place: middleware 401 first, then the handler's 503, then its defensive 401,
// then its unowned 403.
func TestSettingsRouteAnswers401WithoutACredential(t *testing.T) {
	srv, _ := newSettingsServer(t, nil)

	for _, tc := range []struct{ name, method string }{
		{"read", http.MethodGet},
		{"write", http.MethodPut},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			srv.Router().ServeHTTP(rec, httptest.NewRequest(tc.method, settingsPath, nil))
			if rec.Code != http.StatusUnauthorized {
				t.Errorf("%s %s with no bearer token = %d, want 401: the middleware's bearer "+
					"check runs before the verifier and before the handler", tc.method,
					settingsPath, rec.Code)
			}
		})
	}
}

// TestSettingsPathIsRegisteredFlatAndNotNested is the pin on the single most
// consequential routing fact about this group, and it exists so a future "tidy"
// that reintroduces the r.Route("/v1/settings") wrapper fails a NAMED test rather
// than silently changing what a trailing slash reaches.
//
// The nested form was measured on chi v5.5.0 and disagrees with the flat form in
// two ways that both matter:
//
//   - chi.Walk reports "/v1/settings/" for the nested leaf, and routeScopes is
//     keyed on what Walk reports, so the nested form finds no table key and
//     TestEveryProtectedRouteHasADeclaredScope fails. The flat form makes Walk
//     and Routes.Find agree on "/v1/settings", which is the one key the table can
//     carry.
//   - GET /v1/settings/ is NOT served by the flat route. On an unmounted router —
//     what this test builds — that is this router's JSON 404; in a composition
//     that mounts the website at "/" it resolves to the mount's "/*" pattern
//     instead. Neither is a settings-route response, and the 200 assertion below
//     is the one that would flip.
//
// A third spelling was measured and is worse than both: r.Get("", …) inside an
// r.Route PANICS at construction with `chi: routing pattern must begin with '/'`.
func TestSettingsPathIsRegisteredFlatAndNotNested(t *testing.T) {
	_, d := newSettingsServer(t, func(svc *settingsFakeService) {
		svc.get = storedDocument()
	})

	// The flat spelling is served.
	flat := d.get(t, settingsTestTokenA, "")
	if flat.Code != http.StatusOK {
		t.Errorf("GET %s = %d, want 200 (body %q): the flat leaf is the registration the "+
			"scope table's key depends on", settingsPath, flat.Code, flat.Body.String())
	}

	// The trailing-slash spelling is NOT served by this route.
	nested := d.do(t, http.MethodGet, settingsPath+"/", settingsTestTokenA, "", "", "")
	if nested.Code == http.StatusOK {
		t.Errorf("GET %s/ = 200: the route is registered as a nested r.Route rather than "+
			"flat, which disagrees with chi.Walk and breaks the scope table (body %q)",
			settingsPath, nested.Body.String())
	}
	if nested.Code != http.StatusNotFound {
		t.Errorf("GET %s/ = %d, want 404 on this unmounted router: the trailing-slash "+
			"spelling is a consequence of the flat form and not a route of its own",
			settingsPath, nested.Code)
	}

	// The same distinction on the write verb, so a "tidy" cannot fix one spelling
	// and leave the other.
	trailingPut := d.do(t, http.MethodPut, settingsPath+"/", settingsTestTokenA,
		`{"theme":"dark"}`, "0", "")
	if trailingPut.Code == http.StatusOK {
		t.Errorf("PUT %s/ = 200: the trailing-slash spelling must not be a write path",
			settingsPath)
	}
}

// TestSettingsIsScopedToTheAuthenticatedDevice is the tenant assertion, and the
// claim it pins is that NO REQUEST FIELD can change the owner: not a path, not a
// query parameter, not a body field.
//
// The only way to see that is to look at what the collaborator was handed, which
// is why the harness records the owner of every call. Three impersonation attempts
// are driven — a query string on the read, a query string on the write, and a body
// carrying "user_id" — and every one of them still reaches the store as the
// authenticating device's owner.
//
// Two devices of DIFFERENT users are driven through one router, which is what a
// one-device double cannot express and the reason settings_fake_store_test.go
// declares its own multi-owner verifier rather than widening
// fakeDeviceVerifier, whose doc forbids a map.
func TestSettingsIsScopedToTheAuthenticatedDevice(t *testing.T) {
	_, d := newSettingsServer(t, func(svc *settingsFakeService) {
		svc.get = storedDocument()
		svc.put = func(string, int64, json.RawMessage) (int64, time.Time, error) {
			return 1, time.Date(2026, 3, 9, 18, 4, 5, 0, time.UTC), nil
		}
	})

	// Device A reads its own document, with a query string trying to impersonate
	// device B's owner.
	read := d.do(t, http.MethodGet, settingsPath+"?user_id="+settingsTestUserB,
		settingsTestTokenA, "", "", "")
	if read.Code != http.StatusOK {
		t.Fatalf("GET %s?user_id=%s = %d, want 200 (body %q)", settingsPath,
			settingsTestUserB, read.Code, read.Body.String())
	}

	// Device B writes its own document, with a query string and a body field both
	// trying to impersonate device A's owner.
	write := d.do(t, http.MethodPut, settingsPath+"?user_id="+settingsTestUserA,
		settingsTestTokenB, `{"theme":"dark","user_id":"`+settingsTestUserA+`"}`, "0", "")
	if write.Code != http.StatusOK {
		t.Fatalf("PUT %s?user_id=%s = %d, want 200 (body %q)", settingsPath,
			settingsTestUserA, write.Code, write.Body.String())
	}

	// Every recorded owner is the authenticating device's, and the impersonated
	// owner appears nowhere in the recordings.
	if len(d.svc.reads) != 1 || d.svc.reads[0] != settingsTestUserA {
		t.Errorf("the read reached the store as owners %v, want exactly [%s]: a query "+
			"parameter changed the owner", d.svc.reads, settingsTestUserA)
	}
	if len(d.svc.writes) != 1 || d.svc.writes[0] != settingsTestUserB {
		t.Errorf("the write reached the store as owners %v, want exactly [%s]: a query "+
			"parameter or a body field changed the owner", d.svc.writes, settingsTestUserB)
	}
	for _, recorded := range append(append([]string{}, d.svc.reads...), d.svc.writes...) {
		if recorded != settingsTestUserA && recorded != settingsTestUserB {
			t.Errorf("the store was asked for owner %q, which is neither authenticated "+
				"device's owner", recorded)
		}
	}
	// The body's "user_id" key travelled with the document rather than becoming an
	// owner: it is data, and the document is the only thing it can be.
	if len(d.svc.documents) != 1 || !strings.Contains(string(d.svc.documents[0]), "user_id") {
		t.Errorf("the recorded document is %v, want the pushed body carrying its own "+
			"user_id key as DATA", d.svc.documents)
	}
}

// TestSettingsDevicesOfDifferentUsersReachTheStoreAsDifferentOwners is the
// two-tenant half of the same claim, over the two credentials a one-device double
// cannot express.
//
// The documents are the SAME bytes and the owners are different, which is the
// shape the done-when is about: two devices of different humans pushing the same
// settings must not converge on one row.
func TestSettingsDevicesOfDifferentUsersReachTheStoreAsDifferentOwners(t *testing.T) {
	_, d := newSettingsServer(t, func(svc *settingsFakeService) {
		svc.put = func(string, int64, json.RawMessage) (int64, time.Time, error) {
			return 1, time.Date(2026, 3, 9, 18, 4, 5, 0, time.UTC), nil
		}
	})

	for _, token := range []string{settingsTestTokenA, settingsTestTokenB} {
		rec := d.put(t, token, `{"theme":"dark"}`, "0")
		if rec.Code != http.StatusOK {
			t.Fatalf("PUT as %s = %d, want 200 (body %q)", token, rec.Code, rec.Body.String())
		}
	}

	if len(d.svc.writes) != 2 {
		t.Fatalf("the store was asked for %v, want two owners", d.svc.writes)
	}
	if d.svc.writes[0] != settingsTestUserA || d.svc.writes[1] != settingsTestUserB {
		t.Errorf("the two pushes reached the store as owners %v, want [%s %s]: the two "+
			"tenants converged on one row", d.svc.writes, settingsTestUserA, settingsTestUserB)
	}
	if d.svc.writes[0] == d.svc.writes[1] {
		t.Error("both pushes reached the store under one owner: the tenant boundary is gone")
	}
}

// TestSettingsNewServiceIsNilWhenEitherHalfIsMissing pins the constructor's whole
// job: both halves are built together or neither is, which is what makes the 503
// above the answer for exactly the two deployment facts and for nothing else.
//
// cmd/lever's buildSettings decides "is there a key" and this decides "are there
// both halves", and a keyless deployment has to be a nil at BOTH layers rather
// than only at one — so the two nil cases are asserted separately rather than
// collapsed into one.
func TestSettingsNewServiceIsNilWhenEitherHalfIsMissing(t *testing.T) {
	cipher := settingsTestCipher()

	if NewSettingsService(settingsFakeStore(), nil) != nil {
		t.Error("NewSettingsService(store, nil) returned a service: the \"no master key\" " +
			"cause would not be a nil at this layer")
	}
	if NewSettingsService(nil, cipher) != nil {
		t.Error("NewSettingsService(nil, cipher) returned a service: the \"no database\" " +
			"cause would not be a nil at this layer")
	}
	if NewSettingsService(nil, nil) != nil {
		t.Error("NewSettingsService(nil, nil) returned a service")
	}
	if NewSettingsService(settingsFakeStore(), cipher) == nil {
		t.Error("NewSettingsService(store, cipher) returned nil over two real halves: the " +
			"fixture every case in this package builds on would prove nothing")
	}
}

// TestSettingsRouteIsBehindTheDeviceTokenMiddleware is the wiring pin: the group
// is registered behind RequireDeviceToken, so an unknown credential is refused by
// the middleware and never reaches the handler.
//
// The credential is one settingsVerifier does not answer, so the middleware's
// verifier path answers 401 — which is a DIFFERENT fact from the missing-bearer
// arm above (that one is refused before the verifier runs) and from the 503 above
// (that one is the handler's, after the middleware passed).
func TestSettingsRouteIsBehindTheDeviceTokenMiddleware(t *testing.T) {
	_, d := newSettingsServer(t, func(svc *settingsFakeService) {
		svc.get = storedDocument()
	})

	rec := d.get(t, "lever_dev_settings-never-minted", "")
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("GET %s with an unknown credential = %d, want 401: the route must sit "+
			"behind RequireDeviceToken (body %q)", settingsPath, rec.Code, rec.Body.String())
	}
	if len(d.svc.reads) != 0 {
		t.Errorf("the store was asked for owners %v on a request the middleware refused",
			d.svc.reads)
	}
}

// TestSettingsTheResolverIsConsultedByTheGroup pins that the middleware the
// settings group mounts resolves the route's declared requirement rather than
// answering from a second copy of the table.
//
// It is driven through the router with a valid credential, so the resolver runs for
// real: a request whose route were absent from routeScopes would answer 503
// "route scope is not declared" and this test would see the 200 the fixture's
// stored document produces instead. scope_resolver_test.go's
// TestResolverResolvesEachProtectedRoute is the table-driven version; this one pins
// the wiring from the handler side.
func TestSettingsTheResolverIsConsultedByTheGroup(t *testing.T) {
	_, d := newSettingsServer(t, func(svc *settingsFakeService) {
		svc.get = storedDocument()
	})

	rec := d.get(t, settingsTestTokenA, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s with a valid credential = %d, want 200: a route absent from "+
			"routeScopes answers 503 to every caller, declared requirement or not (body %q)",
			settingsPath, rec.Code, rec.Body.String())
	}
}
