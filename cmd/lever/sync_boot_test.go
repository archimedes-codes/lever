package main

// THE NO-POSTGRES BOOT PROPERTY, RE-PINNED AFTER EIGHT NEW ROUTES LANDED.
//
// AGENTS.md claims it in as many words — "The server must run with no Postgres and
// no SMTP configured. `/healthz` answers, the log notifier is used." — and
// TestAppBootsWithNoDatabaseAndNoSMTP in main_test.go pins the half that is about
// the store and the notifier. This file pins the half that is about the ROUTE
// TABLE, which is the half six new routes can break: a leaf registered in a group
// that never mounted answers 404, and a 404 says the feature does not exist, which
// is a different fact from "the route is there and the database is not".
//
// NO BUILD TAG, AND THAT IS THE WHOLE POINT. cmd/lever/sync_e2e_test.go proves the
// same eight routes are mounted, but it is //go:build integration and it skips when
// LEVER_DATABASE_URL is unset — so on the default `go test ./...` loop, with no
// Postgres and no docker, it asserts nothing at all. The property this file exists
// for is a property of a deployment WITH NO DATABASE, so it has to be provable in
// one. That is the difference between the two files and the reason both exist.
//
// WHY THE ANSWERS ARE 401 AND 503, and why neither is 404 — both stated so a
// failure reads correctly rather than as a mystery:
//
//   - A request with NO bearer token answers 401. auth.RequireDeviceToken's bearer
//     check runs before any verifier and before any handler, so 401 is the evidence
//     the request reached the group at all. sync_e2e_test.go's
//     TestSyncRoutesAreMountedAndAnswer401WithoutACredential pins the same fact
//     against a MIGRATED database; this file pins it against a disabled store,
//     which is the configuration `make run` and CI actually use.
//   - A request WITH a bearer token answers 503, and the 503 is the MIDDLEWARE's,
//     not the handler's. buildSyncService returns nil for a store that is not a
//     *store.PG, so Deps.Sync is nil and every handler's first statement is a 503 —
//     but unconfiguredVerifier's "token lookup failed" fires one step earlier,
//     because a no-database deployment has no devices table to check a token
//     against. The handler's nil-collaborator arm is the second line of defence
//     here rather than the first, and internal/server's
//     TestNilSyncCollaboratorIs503 is the pin on it with a wired verifier.
//
// THE HELPERS ARE main_test.go's, not re-invented here. buildApp is the
// composition root's own path, startApp boots and stops it the way main does, and
// testConfig/quietLogger already bind loopback on an ephemeral port so this file
// can never collide with a developer's running lever. The deps served are the same
// values the shipping process would serve, which is what makes the statuses below a
// measurement of the wiring rather than of a fixture.
//
// STDLIB testing ONLY, and nothing here hand-rolls store.Open -> server.New: that
// would test a wiring that does not ship.

import (
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/config"
)

// The eight leaves routeSync registers, as the composition root mounts them.
//
// THE LIST IS EIGHT AND NOT SIX, and that is the shape worth knowing before
// someone "tidies" it: there are eight HANDLERS on six flat PATTERNS, because POST
// and GET /v1/sync/records share a pattern and GET and PUT /v1/sync/vault share
// one, while the snapshot pair is two leaves on two patterns — the collection
// path and the member path with its {id} parameter. internal/server/scope_resolver.go's
// routeScopes carries six keys for the same reason, and internal/server's
// TestEveryProtectedRouteHasADeclaredScope enumerates the same eight leaves from the
// router's side.
var syncBootRoutes = []struct{ method, path string }{
	{http.MethodPost, "/v1/sync/records"},
	{http.MethodGet, "/v1/sync/records"},
	{http.MethodGet, "/v1/sync/manifest"},
	{http.MethodGet, "/v1/sync/vault"},
	{http.MethodPut, "/v1/sync/vault"},
	{http.MethodGet, "/v1/sync/vault/key"},
	{http.MethodPost, "/v1/sync/snapshots"},
	{http.MethodGet, "/v1/sync/snapshots/sync-boot-probe-id/records"},
}

// TestAppBootsWithNoDatabaseAndEverySyncRouteAnswersNot404 is the no-Postgres
// property over the whole route table: with LEVER_DATABASE_URL unset the process
// still builds, still serves /healthz with 200, and every one of the eight
// /v1/sync leaves answers a status that says "this route exists and the database
// does not" — never 404, which would say the feature was never mounted, and never
// 500, which would say the disabled store leaked into a request goroutine.
func TestAppBootsWithNoDatabaseAndEverySyncRouteAnswersNot404(t *testing.T) {
	// THE PRECONDITION, asserted rather than assumed: store.Open's disabled branch
	// is the only thing buildSyncService can see, so Connected() false is what
	// makes every status below a no-database measurement. Without it this test
	// could be passing against a live Postgres on the developer's machine and
	// proving nothing.
	cfg := testConfig()
	cfg.DatabaseURL = ""
	cfg.SMTP = config.SMTP{}

	app, err := buildApp(t.Context(), cfg, quietLogger())
	if err != nil {
		t.Fatalf("buildApp() with no database returned an error: %v", err)
	}
	t.Cleanup(func() { app.store.Close() })
	if app.store.Connected() {
		t.Fatalf("store.Connected() = true with an empty LEVER_DATABASE_URL: this test " +
			"is about the no-database boot and would prove nothing against a live pool")
	}

	// The router is served over a real socket rather than through httptest, because
	// the claim is about a PROCESS booting — and because startApp is what proves
	// the process also stops inside its own timeout on the same wiring.
	base, stop := startApp(t, cfg)
	defer stop()

	client := &http.Client{Timeout: 2 * time.Second}

	// /healthz FIRST, over the same socket. A 503 on every sync route means little
	// if the process is not answering at all, and the headline claim in AGENTS.md
	// is about this route specifically.
	health, healthBody := do(t, client, mustGet(t, base+"/healthz"))
	_ = health.Body.Close()
	if health.StatusCode != http.StatusOK {
		t.Fatalf("GET /healthz = %d (body %q), want 200: the no-Postgres boot property "+
			"is about this route answering, and every sync assertion below is read "+
			"against a process that is up", health.StatusCode, healthBody)
	}

	// The probe credential is not a secret and not a real token: it is a string no
	// deployment issued, and the point of sending it is that the bearer check
	// PASSES so the request reaches the verifier, whose "I cannot check this" is
	// the 503 being asserted. A request with no credential never gets that far.
	const probeToken = "lever_dev_sync-boot-probe-never-issued"

	for _, route := range syncBootRoutes {
		t.Run(route.method+" "+route.path, func(t *testing.T) {
			for _, spelling := range []struct {
				name  string
				token string
				want  int
				why   string
			}{
				{
					name:  "with a bearer token",
					token: probeToken,
					want:  http.StatusServiceUnavailable,
					why: "the middleware's unconfiguredVerifier cannot check a token " +
						"against a table that does not exist, and that is the 503 — " +
						"the handler's own nil-collaborator 503 sits one step behind it",
				},
				{
					name:  "with no credential",
					token: "",
					want:  http.StatusUnauthorized,
					why: "auth.RequireDeviceToken's bearer check runs before any " +
						"verifier and before any handler, so 401 is the evidence the " +
						"route table reached the group at all",
				},
			} {
				t.Run(spelling.name, func(t *testing.T) {
					// The METHOD is part of the measurement: a GET-driven POST
					// route would answer 405, and 405 reads as "mounted" to any
					// check that only rules out 404.
					req, err := http.NewRequestWithContext(t.Context(), route.method,
						base+route.path, strings.NewReader(""))
					if err != nil {
						t.Fatalf("build %s %s: %v", route.method, route.path, err)
					}
					if spelling.token != "" {
						req.Header.Set("Authorization", "Bearer "+spelling.token)
					}

					resp, body := do(t, client, req)
					_ = resp.Body.Close()

					if resp.StatusCode == http.StatusNotFound {
						t.Fatalf("%s %s = 404 (body %q): the sync group is not mounted, "+
							"so the feature reads as absent rather than as unavailable. "+
							"That is the failure this file exists to catch",
							route.method, route.path, body)
					}
					if resp.StatusCode == http.StatusInternalServerError {
						t.Errorf("%s %s = 500 (body %q): a disabled store must answer "+
							"503, and a 500 means it reached a request goroutine that "+
							"assumed a pool", route.method, route.path, body)
					}
					if resp.StatusCode != spelling.want {
						t.Errorf("%s %s with %s = %d, want %d (body %q): %s",
							route.method, route.path, spelling.name,
							resp.StatusCode, spelling.want, body, spelling.why)
					}
					// The key-delivery route carries Cache-Control: no-store on
					// EVERY response, including the middleware's own 401 and 503
					// arms — the no-store middleware is mounted outside the auth
					// middleware for exactly this reason. The sibling sync routes
					// do NOT inherit it, and this assertion is scoped to the one
					// route that carries key material.
					if route.path == "/v1/sync/vault/key" {
						if got := resp.Header.Get("Cache-Control"); got != "no-store" {
							t.Errorf("%s %s with %s carried Cache-Control %q, want no-store on every arm",
								route.method, route.path, spelling.name, got)
						}
					}
				})
			}
		})
	}
}

// TestAppBootsWithNoDatabaseAndNoSMTPKeepsTheSyncDepsNil is the composition half of
// the same property, one level below the router: the eight routes answer 503 for
// the reason they SHOULD — the collaborator is a real nil — and it is a real nil
// rather than a typed one, which is the hazard buildSyncService's doc names.
//
// IT IS NOT A DUPLICATE of the router test above, and the distinction is worth
// keeping rather than folding the two together. Over the socket the MIDDLEWARE
// answers first (unconfiguredVerifier), so the handler's nil branch is never
// reached and Deps.Sync's nil-ness is unobserved. Here it is read directly, which
// is the only way to pin the typed-nil half: a `deps.Sync != nil` check passes for
// a non-nil interface holding a nil *SyncService, the handler proceeds, and the
// first call panics inside a request goroutine. NewSyncService returns an untyped
// nil and that is what makes the check meaningful; this test is what notices if it
// ever stops being.
func TestAppBootsWithNoDatabaseAndNoSMTPKeepsTheSyncDepsNil(t *testing.T) {
	cfg := testConfig()
	cfg.DatabaseURL = ""
	cfg.SMTP = config.SMTP{}

	app, err := buildApp(t.Context(), cfg, quietLogger())
	if err != nil {
		t.Fatalf("buildApp() with no database returned an error: %v", err)
	}
	defer app.store.Close()

	// THE TYPED-NIL CHECK, written the only way it can be written from outside the
	// server package: Deps.Sync is the SyncStore interface, so a plain `!= nil`
	// would be exactly the check the hazard defeats. reflect's IsNil reads the
	// value's kind, so it reports true for a nil *SyncService boxed in a non-nil
	// interface AND for a plain nil.
	if !isNilSyncCollaborator(app.deps.Sync) {
		t.Errorf("Deps.Sync is %#v with no database, want a nil collaborator: the eight "+
			"/v1/sync routes answer 503 on that nil, and a TYPED nil here (a non-nil "+
			"interface holding a nil *SyncService) passes a plain == nil check and "+
			"then panics on the first call", app.deps.Sync)
	}

	// And the reason it is nil: the store is the disabled one, which is not a
	// *store.PG, so buildSyncService's type assertion fails and it returns nil.
	// Stated so a failure above reads as a wiring regression rather than as a
	// missing collaborator by design.
	if app.store.Connected() {
		t.Error("store.Connected() = true with no LEVER_DATABASE_URL: buildSyncService " +
			"would have found a *store.PG and returned a live collaborator")
	}
}

// isNilSyncCollaborator reports whether a server.Deps.Sync is nil, INCLUDING the
// typed-nil case a plain `!= nil` comparison cannot see.
//
// It exists because Deps.Sync is an INTERFACE and Go's `== nil` on an interface
// reports false for a non-nil interface holding a nil pointer — which is exactly
// the hazard buildSyncService's doc names and NewSyncService's untyped-nil return
// is what keeps unreachable. reflect.Value.IsNil reads the value's kind, so it
// reports true for both shapes.
//
// A nil interface has no value to reflect on, and that case is handled here rather
// than by letting reflect panic: a plain nil is a nil, and the test asking about it
// wants true.
func isNilSyncCollaborator(deps any) bool {
	if deps == nil {
		return true
	}
	value := reflect.ValueOf(deps)
	switch value.Kind() {
	case reflect.Pointer, reflect.Interface, reflect.Map, reflect.Slice,
		reflect.Func, reflect.Chan:
		return value.IsNil()
	default:
		// A non-nil-able collaborator is by definition present. Returning false
		// rather than panicking keeps this helper usable from a test's assertion
		// rather than making it a second thing that can blow up a request path.
		return false
	}
}
