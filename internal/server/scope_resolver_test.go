// The pins on the route-scope table and on the lookup that reads it.
//
// Why this file exists. Nothing in the tree pinned any of this before the scope
// card. middleware_test.go requests /healthz on a server built by newTestServer,
// whose testDeps() supplies no Verifier — and auth.RequireDeviceToken's
// bearerToken check answers 401 before the verifier is consulted, so the
// resolver never runs for it. auth_middleware_test.go requests the right route,
// but its fake used to hand back an empty scope, so nothing asserted what the
// resolver was ASKED. So the property this card introduces — a per-route scope
// requirement resolved on a chi router without corrupting the request's routing
// state — had no test at all, and the hazard it guards against is not a log
// field: chi's Routes.Find appends to rctx.RoutePatterns, so a resolver that
// resolved on the request's own context doubled the request logger's route field
// and then 404'd every subsequent protected request. TestRequestLoggerRouteIsNotDoubled
// below is the pin, and its whole value is that it was verified to FAIL against a
// request-context resolver.
//
// Stdlib testing only, and no database: the router is built the way buildRouter
// builds one and the store behind it is a fake.
package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"

	"github.com/archimedes-codes/lever/internal/auth"
	"github.com/go-chi/chi/v5"
)

// The device-token surface is enumerated from the ROUTER by
// TestEveryProtectedRouteHasADeclaredScope, not from a list declared here: a
// second hand-maintained list of routes is the thing that lets a new leaf under
// routeDevices or routeNotifications pass green with no routeScopes entry and
// answer 503 to every caller. internal/web's own RequireHumanSession routes are
// likewise never enumerated here — they are never behind the device-token
// middleware, which is what TestWebsiteRoutesAreNotDeviceTokenRoutes measures.

// TestResolverResolvesEachProtectedRoute drives a real router built the way
// buildRouter builds one, and asserts the resolver answers what each protected
// route requires.
func TestResolverResolvesEachProtectedRoute(t *testing.T) {
	srv, _ := newTestServer(t)

	for _, rt := range []struct {
		method, path string
		want         auth.ScopeSet
	}{
		{http.MethodGet, "/v1/devices/current", auth.ScopeSet{auth.ScopeDevice}},
		{http.MethodPost, "/v1/notifications/test", auth.ScopeSet{auth.ScopeDevice}},
		// The REAL notification leaf, asserted as the FLAT spelling: chi.Walk reports
		// what the route registered, and a nested r.Route("/v1/notifications") +
		// r.Post("/") would report "/v1/notifications/" — a pattern routeScopes does
		// not carry, so this row would fail with the pattern the nested form
		// produces, which is exactly the failure mode the flat rule exists to
		// prevent. routes.go's routeNotifications doc carries the measured table.
		{http.MethodPost, "/v1/notifications", auth.ScopeSet{auth.ScopeDevice}},
		// BOTH settings verbs, asserted separately, because the route is
		// registered FLAT (routes.go's routeSettings doc carries the measured
		// chi.Walk table): a nested r.Route("/v1/settings") + r.Get("/") would
		// make the table lookup here miss on the trailing slash and fail this
		// row while the nested form still passed chi's own Find.
		{http.MethodGet, "/v1/settings", auth.ScopeSet{auth.ScopeDevice}},
		{http.MethodPut, "/v1/settings", auth.ScopeSet{auth.ScopeDevice}},
		// THE EIGHT SYNC LEAVES, and these are the first rows in this table that
		// assert a scope VALUE other than auth.ScopeDevice. The eight are one
		// verb-set over six PATTERNS — POST and GET /v1/sync/records share a
		// key, GET and PUT /v1/sync/vault do, /v1/sync/manifest and
		// /v1/sync/vault/key each have one verb, and the snapshot pair is two
		// leaves on two patterns — so eight method+path rows land on six keys,
		// which is what the widened entries below name.
		//
		// ⚠️ THE EXPECTED SET IS WRITTEN IN THE ORDER routeScopes HOLDS IT. The
		// assertion compares got.String() against rt.want.String() and
		// ScopeSet.String() joins the slice AS STORED rather than a sorted copy:
		// the widened keys are declared device-then-sync, so writing the same two
		// members sync-first would render them the other way round and fail on
		// the ORDER of a set whose MEMBERSHIP is correct.
		{http.MethodPost, "/v1/sync/records", auth.ScopeSet{auth.ScopeDevice, auth.ScopeSync}},
		{http.MethodGet, "/v1/sync/records", auth.ScopeSet{auth.ScopeDevice, auth.ScopeSync}},
		{http.MethodGet, "/v1/sync/manifest", auth.ScopeSet{auth.ScopeDevice, auth.ScopeSync}},
		{http.MethodGet, "/v1/sync/vault", auth.ScopeSet{auth.ScopeDevice, auth.ScopeSync}},
		{http.MethodPut, "/v1/sync/vault", auth.ScopeSet{auth.ScopeDevice, auth.ScopeSync}},
		{http.MethodGet, "/v1/sync/vault/key", auth.ScopeSet{auth.ScopeDevice, auth.ScopeSync}},
		// THE TWO SNAPSHOT LEAVES, on their two flat patterns: the collection
		// path (POST) and the member path (GET with the {id} path parameter).
		{http.MethodPost, "/v1/sync/snapshots", auth.ScopeSet{auth.ScopeDevice, auth.ScopeSync}},
		{http.MethodGet, "/v1/sync/snapshots/{id}/records", auth.ScopeSet{auth.ScopeDevice, auth.ScopeSync}},
	} {
		t.Run(rt.method+" "+rt.path, func(t *testing.T) {
			got, ok := resolveOn(t, srv, rt.method, rt.path)
			if !ok {
				t.Fatalf("resolveRouteScopes(%s %s) reported no requirement, want %v: an "+
					"undeclared route makes RequireDeviceToken answer 503 to every caller",
					rt.method, rt.path, rt.want)
			}
			if got.String() != rt.want.String() {
				t.Errorf("resolveRouteScopes(%s %s) = %q, want %q",
					rt.method, rt.path, got.String(), rt.want.String())
			}
		})
	}
}

// TestResolverReportsUnknownForAnUndeclaredRoute pins the fail-closed half: a
// route that is REGISTERED and protected but absent from routeScopes must
// resolve to false, so RequireDeviceToken answers 503 rather than granting the
// caller anything.
//
// The router is built with a temporary extra route rather than by editing
// routeScopes in the test and leaving it edited: the table is production state,
// and a test that mutates it would either leak into its siblings or be reverted
// by whoever runs the suite next.
func TestResolverReportsUnknownForAnUndeclaredRoute(t *testing.T) {
	srv, _ := newTestServer(t)

	const undeclared = "/v1/notifications/undeclared-for-this-test"
	r := chi.NewRouter()
	// The credential is resolved by a fake that answers auth.ScopeDevice, because
	// the lookup counter is the only thing that proves the middleware ran and
	// reached the resolver: a bare service over liveDeviceStore misses this token
	// and the middleware would answer 401 before resolving anything.
	r.Group(func(r chi.Router) {
		r.Use(auth.RequireDeviceToken(probeVerifier{t: t}, srv.resolveRouteScopes))
		r.Route("/v1/notifications", func(r chi.Router) {
			r.Post("/undeclared-for-this-test", scratchHandler)
		})
	})

	// The route really is registered — otherwise this proves nothing about the
	// table, only that an unregistered path resolves to "".
	req := httptest.NewRequest(http.MethodPost, undeclared, nil)
	req.Header.Set("Authorization", "Bearer "+liveDeviceToken)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code == http.StatusNotFound {
		t.Fatalf("%s answered 404, so the router in this test does not register the "+
			"undeclared route and the assertion below would pass vacuously", undeclared)
	}
	// 503 is the middleware's answer for an undeclared route: the credential may
	// be fine, the ROUTE has no declared requirement, and that is lever's fault
	// rather than the client's.
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("%s = %d, want 503 (body %q): an undeclared protected route must be "+
			"refused, not served and not blamed on the caller", undeclared, rec.Code, rec.Body.String())
	}
	// A pattern the middleware cannot find in the table must not leak into the
	// response: the 503 body is a fixed string by contract.
	if strings.Contains(rec.Body.String(), undeclared) {
		t.Errorf("the 503 body %q names the route pattern, and a pattern is a leak of "+
			"server internals", rec.Body.String())
	}

	if _, ok := resolveOn(t, srv, http.MethodPost, undeclared); ok {
		t.Errorf("resolveRouteScopes(POST %s) reported a requirement for a route that is "+
			"not in routeScopes: the fail-closed rule is gone", undeclared)
	}
	if _, ok := routeScopes[undeclared]; ok {
		t.Errorf("routeScopes carries %s: the temporary route must not become a table entry", undeclared)
	}
}

// TestRequestLoggerRouteIsNotDoubled is THE HAZARD PIN.
//
// A resolver that resolved on the request's own context does two things, both
// measured against chi v5.5.0: chi's Routes.Find appends to rctx.RoutePatterns
// and Context.RoutePattern joins them, so the request logger's route field goes
// from "/v1/notifications/test" to
// "/v1/notifications/v1/notifications/test"; and Find sets rctx.RoutePath
// through nextRoutePath, which makes every SUBSEQUENT protected request 404.
//
// So this test asserts both halves, on a route where the resolver genuinely
// runs. POST /v1/notifications/test with a VALID token: the middleware resolves,
// passes, and the handler answers. /healthz would be a control that proves
// nothing on its own, because testDeps() supplies no Verifier and the 401 answers
// before the resolver is ever consulted.
//
// THE CONTROL STATUS CHANGED WHEN THE SEAM WAS BUILT, and the reason it has to be
// re-chosen rather than merely re-typed: the 501 was a status the handler produced
// and NOTHING ELSE did, so "not 501" could only mean the routing state was
// corrupted. The replacement has to keep that one-sidedness. A 400 from an absent
// body does — it is decodeNotificationBody's refusal, no middleware produces it,
// and no success path on this route can reach it. A 204 would NOT do, because 204 is
// also what a recipient MISS answers, so a corrupting resolver that somehow reached
// a 204 would read as success.
//
// This pin was verified to fail against a request-context resolver — both the
// doubled route and the 404 — before the scratch context was committed.
func TestRequestLoggerRouteIsNotDoubled(t *testing.T) {
	logger, buf := newTestLogger()
	srv := newTestServerWithVerifier(t, logger, &liveDeviceStore{
		id:   "device-under-test",
		name: "work-laptop",
	})

	// A corrupting resolver does not merely double a log field: Find also sets
	// rctx.RoutePath through nextRoutePath, and the very next request on the same
	// mux 404s. So the requests are driven one at a time and BOTH observations are
	// reported — the logged route and the status — rather than bailing on the
	// first non-400, which would hide the doubled pattern that is the measurement
	// the resolver's doc comment records.
	wantRoute := "/v1/notifications/test"
	for i := range 2 {
		// NO BODY, so the 400 below is the handler's own decode refusal rather than a
		// send: this file's Deps wires no NotifierAddress, and a valid body would
		// answer 503 from that nil instead and stop being about the resolver.
		req := httptest.NewRequest(http.MethodPost, "/v1/notifications/test", nil)
		req.Header.Set("Authorization", "Bearer "+liveDeviceToken)
		rec := httptest.NewRecorder()
		srv.Router().ServeHTTP(rec, req)

		record := lastJSONRecord(t, buf.String())
		if got := record["route"]; got != wantRoute {
			t.Errorf("request %d: request log route = %v, want %q: chi's Find was called on "+
				"the REQUEST's route context, which appends to RoutePatterns and Context"+
				".RoutePattern joins them, so the logged pattern doubles", i+1, got, wantRoute)
		}
		if rec.Code != http.StatusBadRequest {
			t.Errorf("request %d: POST /v1/notifications/test with a valid device token and no "+
				"body = %d, want 400 (body %q): the resolver's own chi lookup corrupted the "+
				"routing state, which is what a request-context Find does", i+1, rec.Code,
				rec.Body.String())
		}
	}
}

// deviceTokenProtectedRoutes walks the REAL router and reports every
// "METHOD /pattern" registered behind the device-token middleware.
//
// Function code pointers cannot identify these closures reliably: the compiler
// may inline the same constructor at different call sites, so two values built
// by the same auth.RequireDeviceToken call can have different code addresses.
// Instead, this helper asks the router a behavioral question. For every route
// chi.Walk reports, it sends a request with no credential through the SAME
// router and records the route only when the response is the device-token
// middleware's fixed 401 {"error":"missing bearer token"}. Public routes and
// the website's human-session routes do not produce that response. This keeps
// the enumeration tied to actual request behavior rather than compiler
// details, and it works for group middleware and chi.ChainHandler entries alike.
//
// chi.Walk takes chi.Routes and Server.Router() hands back an http.Handler, so
// the concrete *chi.Mux has to be recovered. Server.router is unexported and
// Server lives in this package, so reading it is available here and nowhere
// outside; buildRouter() is the alternative and it builds a SECOND tree, which is
// the wrong thing to walk when the question is about the router that serves.
func deviceTokenProtectedRoutes(t *testing.T, srv *Server) map[string]bool {
	t.Helper()

	routes, ok := srv.router.(*chi.Mux)
	if !ok {
		t.Fatalf("Server.router is %T, want *chi.Mux: chi.Walk needs the routing tree, "+
			"not an http.Handler wrapper", srv.router)
	}

	protected := map[string]bool{}
	total := 0
	err := chi.Walk(routes, func(method, pattern string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		total++

		// A walked pattern can contain a path parameter or a mount wildcard.
		// Substitute a concrete value so the request exercises the same route
		// through the real router rather than merely comparing pattern strings.
		path := probePath(pattern)
		req := httptest.NewRequest(method, path, nil)
		rec := httptest.NewRecorder()
		routes.ServeHTTP(rec, req)
		if rec.Code == http.StatusUnauthorized && rec.Body.String() == `{"error":"missing bearer token"}` {
			protected[method+" "+pattern] = true
		}
		return nil
	})
	if err != nil {
		t.Fatalf("chi.Walk over the router returned an error: %v", err)
	}
	if total == 0 {
		t.Fatal("chi.Walk reported no routes at all: the walk is broken, and every " +
			"assertion built on it would pass without checking anything")
	}
	return protected
}

// probePath turns a chi pattern into a concrete request path for the behavioral
// probe. Path parameters and mount wildcards are replaced with an ordinary
// segment; the route's middleware and authentication behavior are unchanged.
func probePath(pattern string) string {
	path := pattern
	for {
		start := strings.Index(path, "{")
		if start < 0 {
			break
		}
		end := strings.Index(path[start:], "}")
		if end < 0 {
			break
		}
		end += start
		path = path[:start] + "probe" + path[end+1:]
	}
	return strings.ReplaceAll(path, "*", "probe")
}

// TestEveryProtectedRouteHasADeclaredScope drives the router's observable
// authentication contract instead of comparing Go function code addresses.
// For each route chi.Walk reports, the probe sends a no-credential request
// through the same router. The production device-token middleware answers 401
// "missing bearer token"; public routes and website human-session routes do not
// produce that response. This observes the behaviour routes.go mounts, works
// for closures and chi.ChainHandler entries alike, and leaves website
// human-session routes unclaimed.
//
// TestEveryProtectedRouteHasADeclaredScope is the fail-closed rule made
// executable, and it enumerates the ROUTER rather than a list of routes: every
// method+pattern chi actually registered behind the device-token middleware must
// name a routeScopes key.
//
// THE HOLE IT REPLACES. The previous version of this test iterated a
// hand-maintained []struct{method, path} declared in this file, so a route added
// under routeDevices or routeNotifications WITHOUT a row in that slice was never
// looked at: the test passed green while the new route answered "route scope is
// not declared" to every caller. A list kept in step with routes.go by hand is
// not the route table, and "Every" in the name was overclaiming what it walked.
//
// HOW THE ENUMERATION WORKS, in three steps, each of them a measurement:
//
//  1. chi.Walk recurses the real mux and reports one call per registered METHOD
//     and fully-joined PATTERN, together with the middleware chain in front of
//     the leaf. Those patterns are exactly the strings resolveRouteScopes reads
//     the table with — chi's Routes.Find returns the same key Walk builds — so
//     "the router has this route" and "the table has this key" are compared in
//     one vocabulary rather than two.
//  2. "Behind the device-token middleware" is decided by sending a no-credential
//     request through the same router for each walked route. The production
//     middleware answers 401 "missing bearer token"; public and website routes
//     do not produce that response. This observes the mounted route's behavior
//     rather than comparing function code addresses, which are compiler details
//     rather than middleware identity.
//  3. Each pair step 2 proved protected is looked up in routeScopes.
//
// The probe covers both group-level r.Use middleware and middleware carried by
// a chi.ChainHandler, because requests through the real router exercise either
// form. The website is why this is not scoped to a path prefix instead. internal/web
// IS mounted on the same router in a composition that has one, and its routes DO
// surface in the same Walk — measured, not assumed. A "/v1/"-prefix rule would
// have to be justified by "no website route lives under /v1", which is a
// property of another package's route table; the middleware-contract rule needs
// no such promise, and it also leaves /healthz, /v1/version and
// /v1/pairing/claim — all unauthenticated, all correctly absent from the table —
// out of the assertion for the right reason instead of by a prefix accident.
func TestEveryProtectedRouteHasADeclaredScope(t *testing.T) {
	srv, _ := newTestServer(t)
	protected := deviceTokenProtectedRoutes(t, srv)

	keys := make([]string, 0, len(protected))
	for key := range protected {
		keys = append(keys, key)
	}
	sort.Strings(keys)

	if len(keys) == 0 {
		t.Fatal("the middleware-contract probe found no route behind device-token authentication, so this " +
			"test would pass without asserting anything: routes.go mounts requireDeviceToken on SIX groups and this router should show their leaves")
	}

	for _, key := range keys {
		// The key is "METHOD /pattern"; chi registers no pattern containing a
		// space, so the first space is the boundary. Cutting there rather than
		// stripping a list of known verbs means a method this test has never heard
		// of still yields its pattern, instead of the whole key being looked up in
		// the table and reported as missing.
		method, pattern, found := strings.Cut(key, " ")
		if !found {
			t.Fatalf("walked key %q has no method/pattern separator, so the enumeration "+
				"produced something this test cannot read", key)
		}
		if _, ok := routeScopes[pattern]; !ok {
			t.Errorf("routeScopes has no entry for %s %s: the router registers it behind "+
				"the device-token middleware, so it answers 503 \"route scope is not "+
				"declared\" to every caller. Add it to the table in "+
				"internal/server/scope_resolver.go, which is where a protected route's "+
				"requirement is declared", method, pattern)
		}
	}

	// The TWENTY-ONE routes the protected groups register today, asserted to
	// have been FOUND. This is not a second hand-maintained list to keep in step
	// with routes.go: each name is checked against what the walk actually reported,
	// so it cannot drift into being one. If chi's shape changes, or the leaves move,
	// these fail loudly instead of the test shrinking to nothing and passing.
	//
	// The two settings rows are asserted as the FLAT spelling: chi.Walk reports
	// what the route registered, and the nested r.Route("/v1/settings") +
	// r.Get("/") form reports "/v1/settings/" — these two rows would then fail
	// with the pattern the nested form produces, which is the failure mode this
	// list exists to name.
	//
	// THE EIGHT /v1/sync ROWS WERE ADDED WITH routeSync (six) and the snapshot
	// card (two), and this list is the enumeration's anti-drift mechanism: the
	// claim above ("the five routes the three protected groups register today")
	// became false the moment the sync group landed, and the test would still
	// have PASSED without this edit — nothing else would catch the stale claim.
	// Eight handlers, eight method rows on six patterns, because POST and GET
	// /v1/sync/records and GET and PUT /v1/sync/vault are separate leaves on
	// shared patterns, while the snapshot pair is two leaves on two patterns —
	// the collection path and the member path with its {id} parameter.
	//
	// THE SEVEN /v1/control ROWS WERE ADDED WITH routeControl, and they carry the
	// same warning one feature later: eleven rows became eighteen, and the
	// enumeration would have stayed green without this edit. SEVEN handlers, SEVEN
	// method rows, because every control leaf is one verb on one pattern — there is
	// no GET on /v1/control/commands, and adding one to "complete the pair" would
	// be an eighth row that TestUndeclaredRouteScopeTableHasNoWebEntries does not
	// allow either.
	for _, want := range []string{
		http.MethodGet + " /v1/devices/current",
		http.MethodDelete + " /v1/devices/current",
		http.MethodPost + " /v1/notifications",
		http.MethodPost + " /v1/notifications/test",
		http.MethodGet + " /v1/settings",
		http.MethodPut + " /v1/settings",
		http.MethodPost + " /v1/sync/records",
		http.MethodGet + " /v1/sync/records",
		http.MethodGet + " /v1/sync/manifest",
		http.MethodGet + " /v1/sync/vault",
		http.MethodPut + " /v1/sync/vault",
		http.MethodGet + " /v1/sync/vault/key",
		http.MethodPost + " /v1/sync/snapshots",
		http.MethodGet + " /v1/sync/snapshots/{id}/records",
		http.MethodGet + " /v1/control/stream",
		http.MethodPost + " /v1/control/beat",
		http.MethodPost + " /v1/control/release",
		http.MethodGet + " /v1/control/targets",
		http.MethodPost + " /v1/control/commands",
		http.MethodGet + " /v1/control/commands/recent",
		http.MethodPost + " /v1/control/decisions",
	} {
		if !protected[want] {
			t.Errorf("the walk did not report %s as device-token protected, so the "+
				"enumeration above is not looking at the surface it claims to: %v", want, keys)
		}
	}
}

// TestWebsiteRoutesAreNotDeviceTokenRoutes is the reason the enumeration above
// can ignore the website without a prefix rule, measured rather than assumed.
//
// internal/web is mounted at "/" in a composition that has one, and its routes
// surface in the SAME Walk — nine of them, not five: GET /, GET /devices,
// POST /devices/revoke, GET /mint and POST /mint behind RequireHumanSession,
// plus the unauthenticated front door at GET /auth/login, GET
// /auth/login/{label}, GET /auth/login/callback and POST /auth/logout. None of
// them is behind the device-token middleware, so none is demanded a table entry,
// and none may be given one: TestUndeclaredRouteScopeTableHasNoWebEntries is the
// pin on the other side of that, and this is the pin on this side.
func TestWebsiteRoutesAreNotDeviceTokenRoutes(t *testing.T) {
	website := chi.NewRouter()
	for _, r := range []struct{ method, path string }{
		{http.MethodGet, "/"},
		{http.MethodGet, "/devices"},
		{http.MethodPost, "/devices/revoke"},
		{http.MethodGet, "/mint"},
		{http.MethodPost, "/mint"},
		{http.MethodGet, "/auth/login"},
		{http.MethodGet, "/auth/login/{label}"},
		{http.MethodGet, "/auth/login/callback"},
		{http.MethodPost, "/auth/logout"},
	} {
		switch r.method {
		case http.MethodGet:
			website.Get(r.path, scratchHandler)
		default:
			website.Post(r.path, scratchHandler)
		}
	}

	deps := testDeps()
	deps.Web = website
	srv, err := New(testConfig(), quietTestLogger(), deps)
	if err != nil {
		t.Fatalf("New() with a mounted website returned an error: %v", err)
	}

	protected := deviceTokenProtectedRoutes(t, srv)
	for key := range protected {
		_, pattern, _ := strings.Cut(key, " ")
		if !strings.HasPrefix(pattern, "/v1/") {
			t.Errorf("a website route reads as device-token protected: %q. The website "+
				"authenticates a browser through RequireHumanSession in internal/web and "+
				"may not even import internal/auth, so no entry for it belongs in "+
				"routeScopes", key)
		}
	}
	// THE TWENTY-ONE, and the arithmetic is stated explicitly because the
	// intermediate baseline matters: before the sync key-delivery leaf landed,
	// this test already demanded EIGHTEEN rows — the eleven it originally
	// demanded (devices 2, notifications 2, settings 2, sync 5) plus the seven
	// /v1/control rows routeControl added. The sync key-delivery leaf took the
	// count from eighteen to nineteen, and the two snapshot leaves — POST
	// /v1/sync/snapshots and GET /v1/sync/snapshots/{id}/records — took it from
	// nineteen to twenty-one.
	// The number is a hardcode on purpose and the plan names it as one of the
	// pins that must move in the same commit: a
	// website route that became readable as protected would show up HERE as a
	// count change, which is a louder failure than the prefix loop above produces
	// when a route is added to the /v1 side rather than to the website's.
	//
	// It is a count of METHOD+PATTERN pairs, not of patterns: GET and DELETE
	// /v1/devices/current are two, GET and PUT /v1/settings are two, and every
	// control leaf is one verb on one pattern. The snapshot pair is two pairs on
	// two patterns — the collection path and the member path.
	if len(protected) != 21 {
		t.Errorf("the mounted website changed the device-token protected set to %v, want "+
			"the same twenty-one /v1 leaves the unmounted router reports: a website route "+
			"has become readable as protected", protected)
	}
}

// TestUndeclaredRouteScopeTableHasNoWebEntries guards the boundary the table's
// doc comment states: routeScopes is device-token scope and nothing else.
//
// internal/web is mounted at "/" and authenticates a BROWSER with a session
// cookie through its own middleware; a device-token scope for a browser is not
// a policy, it is dead config that reads like one. So the table's keys are
// checked against the device, notification, settings, sync and control routes and
// against nothing else — the check is that no entry lives outside internal/server's
// own /v1 device, notification, settings, sync and control surface.
//
// THE CASE LIST BELOW IS AN ALLOWLIST AND A NEW KEY MUST BE ADDED TO IT OR THIS
// TEST FAILS. That is the point of it rather than a nuisance: a key that appears
// without anyone editing this list is a key nobody decided about, which is exactly
// the state routeScopes' own header refuses to allow.
func TestUndeclaredRouteScopeTableHasNoWebEntries(t *testing.T) {
	for pattern := range routeScopes {
		switch pattern {
		case "/v1/devices/current", "/v1/notifications", "/v1/notifications/test",
			"/v1/settings", "/v1/sync/records", "/v1/sync/manifest", "/v1/sync/vault",
			"/v1/sync/vault/key", "/v1/sync/snapshots", "/v1/sync/snapshots/{id}/records",
			"/v1/control/stream", "/v1/control/beat", "/v1/control/release",
			"/v1/control/targets", "/v1/control/commands", "/v1/control/commands/recent",
			"/v1/control/decisions":
		default:
			t.Errorf("routeScopes carries %q, which is not a device-token route: this table "+
				"is consulted by auth.RequireDeviceToken alone, mounted on routeNotifications, "+
				"routeDevices, routeSettings, routeSync and routeControl and nowhere else. A "+
				"website route behind RequireHumanSession belongs in no map here", pattern)
		}
	}
}

// resolveOn drives one request through a real router and returns what the
// resolver answered for it, read from inside the middleware chain.
//
// It has to run inside the request: chi's route context is per-request state, so
// a test cannot ask resolveRouteScopes about a path from outside a request. The
// probe middleware is mounted on the SAME router buildRouter builds, so the
// patterns it resolves are the patterns the router registered.
func resolveOn(t *testing.T, srv *Server, method, path string) (auth.ScopeSet, bool) {
	t.Helper()

	var got auth.ScopeSet
	var ok bool
	probe := auth.RequireDeviceToken(probeVerifier{t: t}, func(r *http.Request) (auth.ScopeSet, bool) {
		got, ok = srv.resolveRouteScopes(r)
		return got, ok
	})

	r := chi.NewRouter()
	r.Group(func(r chi.Router) {
		r.Use(probe)
		r.Route("/v1/devices", func(r chi.Router) {
			r.Get("/current", scratchHandler)
			r.Delete("/current", scratchHandler)
		})
		r.Route("/v1/notifications", func(r chi.Router) {
			r.Post("/test", scratchHandler)
		})
		// The REAL notification leaf, FLAT — the registration routes.go's
		// routeNotifications uses, for the reason routeSettings' doc gives: the
		// table is keyed on what chi.Walk reports, and only the flat form makes
		// Walk and Find agree on "/v1/notifications". The leaf has to exist here
		// or the new table row's Fatalf fires on a 404 for a path this scratch
		// router never registered, which would read as a resolver bug rather than
		// as a missing fixture.
		r.Post("/v1/notifications", scratchHandler)
		// FLAT, on the group rather than inside an r.Route("/v1/settings")
		// wrapper — the same registration routes.go's routeSettings uses, for
		// the same reason: the table is keyed on what chi.Walk reports, and only
		// the flat form makes Walk and Find agree on "/v1/settings". The leaf
		// has to exist here or the Fatalf below fires on a 404 for a path this
		// scratch router never registered, which would read as a resolver bug
		// rather than as a missing fixture.
		r.Get("/v1/settings", scratchHandler)
		r.Put("/v1/settings", scratchHandler)
		// THE EIGHT SYNC LEAVES, FLAT AND METHOD-BY-METHOD, matching routes.go's
		// routeSync registration exactly. A table row alone is not sufficient:
		// the scratch router has to REGISTER the path or chi's Find answers no
		// route and the 404/405 guard below fires.
		//
		// ⚠️ NESTING THESE WOULD BREAK A DIFFERENT TEST, which is why they are
		// flat rather than inside an r.Route("/v1/sync"). This function never
		// calls chi.Walk, so routeSettings' trailing-slash story does not apply
		// here: resolveOn resolves through chi.Find, and a nested
		// r.Route("/v1/sync") + r.Post("/records") makes resolveRouteScopes
		// miss the key so ok comes back false and the CALLER's guard in
		// TestResolverResolvesEachProtectedRoute fires with "reported no
		// requirement" — not a 404, which is what the guard at the bottom of
		// this function catches. chi.Walk's flat rule is
		// TestEveryProtectedRouteHasADeclaredScope's business, via
		// deviceTokenProtectedRoutes. Register all eight flat, for BOTH reasons.
		r.Post("/v1/sync/records", scratchHandler)
		r.Get("/v1/sync/records", scratchHandler)
		r.Get("/v1/sync/manifest", scratchHandler)
		r.Get("/v1/sync/vault", scratchHandler)
		r.Put("/v1/sync/vault", scratchHandler)
		r.Get("/v1/sync/vault/key", scratchHandler)
		// THE TWO SNAPSHOT LEAVES, FLAT, matching routes.go's routeSync
		// registration: the collection path and the member path with its {id}
		// path parameter.
		r.Post("/v1/sync/snapshots", scratchHandler)
		r.Get("/v1/sync/snapshots/{id}/records", scratchHandler)
	})

	req := httptest.NewRequest(method, path, nil)
	req.Header.Set("Authorization", "Bearer "+liveDeviceToken)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)

	if rec.Code == http.StatusNotFound || rec.Code == http.StatusMethodNotAllowed {
		t.Fatalf("%s %s = %d (body %q): the probe router does not register this route, so "+
			"the resolver was never reached", method, path, rec.Code, rec.Body.String())
	}
	return got, ok
}

// probeVerifier answers one fixture token, so the resolver is reached: a request
// with no credential is refused by bearerToken before any verifier or resolver
// runs.
type probeVerifier struct{ t *testing.T }

// VerifyDeviceToken implements auth.TokenVerifier for the resolver probes.
func (v probeVerifier) VerifyDeviceToken(context.Context, string) (auth.Device, error) {
	v.t.Helper()
	return auth.Device{ID: testDeviceID, Name: testDeviceName, Scope: auth.ScopeDevice}, nil
}
