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
	"reflect"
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
		// THE FIVE SYNC LEAVES, and these are the first rows in this table that
		// assert a scope VALUE other than auth.ScopeDevice. The five are one
		// verb-set over three PATTERNS — POST and GET /v1/sync/records share a
		// key, GET and PUT /v1/sync/vault do, /v1/sync/manifest has one verb — so
		// five method+path rows land on three keys, which is what the widened
		// entries below name.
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

// deviceTokenProbe stands in for auth.RequireDeviceToken when this file needs to
// prove WHICH routes sit behind it, without depending on auth's internals or on a
// token being valid.
//
// It is captured by nothing, so the runtime gives it a single addressable value
// and every reference to it is the same func — which is what makes it usable as
// a marker. Its real job is to let the identification be SELF-CHECKED before it
// is trusted: deviceTokenProtectedRoutes mounts it in the same r.Use position
// routes.go uses, on a scratch router with a control group beside it, and fails
// outright if the comparison cannot tell them apart. A middleware mounted through
// r.With(...) instead would be wrapped in a *chi.ChainHandler and this comparison
// would not see it, which is the one way the enumeration can go quiet.
func deviceTokenProbe(_ http.Handler) http.Handler { return http.NotFoundHandler() }

// middlewareCode is the identity of a middleware, as a comparable value.
//
// Go will not let two func values be compared with ==, and erasing one into an
// interface panics at runtime with "comparing uncomparable type" — a named func
// type does not lift that either, because the compiler special-cases func.
// reflect.Value.Pointer() is the sanctioned way to get a func's code address, and
// for a middleware that captures nothing it is that single address, so every
// reference to it compares equal.
//
// The nil case returns 0 rather than panicking, so a chain entry that is nil
// cannot be mistaken for a match: no real middleware has code address 0.
func middlewareCode(m func(http.Handler) http.Handler) uintptr {
	if m == nil {
		return 0
	}
	return reflect.ValueOf(m).Pointer()
}

// deviceTokenProtectedRoutes walks the REAL router and reports every
// "METHOD /pattern" registered behind the device-token middleware.
//
// The middleware compared against is the one routes.go actually mounts, built by
// calling srv.requireDeviceToken() here. That matters: auth.RequireDeviceToken's
// inner closure captures its verifier and resolver, so each call returns a
// DISTINCT func, and comparing against a second call to auth's constructor would
// compare two different closures that happen to behave the same. Building it
// through the same method the route table uses is what makes the comparison exact.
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

	// The self-check, run BEFORE the real router is walked. A scratch router
	// shaped exactly like a protected group in routes.go: the probe in the
	// group's r.Use position, and a second group beside it mounted with a
	// different middleware as the control.
	scratch := chi.NewRouter()
	scratch.Group(func(r chi.Router) {
		r.Use(deviceTokenProbe)
		r.Route("/v1/protected", func(r chi.Router) {
			r.Get("/yes", scratchHandler)
		})
	})
	scratch.Group(func(r chi.Router) {
		r.Use(func(next http.Handler) http.Handler { return next })
		r.Route("/v1/open", func(r chi.Router) {
			r.Get("/no", scratchHandler)
		})
	})
	scratchProtected, _, err := walkProtected(scratch, deviceTokenProbe)
	if err != nil {
		t.Fatalf("chi.Walk over the scratch router returned an error: %v", err)
	}
	if !scratchProtected[http.MethodGet+" /v1/protected/yes"] {
		t.Fatalf("chi.Walk did not report a route mounted with r.Use on a group: %v. The "+
			"identification this file uses compares middleware by value, so if chi ever "+
			"stops carrying a group's r.Use value through to Walk, the enumeration below "+
			"would find nothing protected and pass vacuously", scratchProtected)
	}
	if scratchProtected[http.MethodGet+" /v1/open/no"] {
		t.Fatalf("the identification matched a route that mounted a DIFFERENT middleware: "+
			"%v. It is not comparing middleware identity", scratchProtected)
	}

	protected, total, err := walkProtected(routes, srv.requireDeviceToken())
	if err != nil {
		t.Fatalf("chi.Walk over the router returned an error: %v", err)
	}
	if total == 0 {
		t.Fatal("chi.Walk reported no routes at all: the walk is broken, and every " +
			"assertion built on it would pass without checking anything")
	}
	return protected
}

// walkProtected walks r and returns the set of "METHOD /pattern" keys whose
// middleware chain carries the given middleware, plus the total number of
// method+pattern pairs the walk reported.
//
// The walk's error is returned rather than ignored: a Walk that failed halfway
// would report a partial protected set, and a partial set is exactly what a
// vacuous pass looks like.
func walkProtected(r chi.Routes, want func(http.Handler) http.Handler) (map[string]bool, int, error) {
	protected := map[string]bool{}
	total := 0
	wantCode := middlewareCode(want)

	err := chi.Walk(r, func(method, pattern string, _ http.Handler, mws ...func(http.Handler) http.Handler) error {
		total++
		for _, mw := range mws {
			if middlewareCode(mw) == wantCode {
				protected[method+" "+pattern] = true
				break
			}
		}
		return nil
	})
	return protected, total, err
}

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
//  2. "Behind the device-token middleware" is decided by comparing each chain
//     entry's CODE pointer against the one routes.go's requireDeviceToken()
//     builds. That is the only thing Walk can report about middleware, and it is
//     enough here because routes.go mounts the middleware with r.Use(...) on the
//     group, which is the position whose identity Walk carries through.
//  3. Each pair step 2 proved protected is looked up in routeScopes.
//
// WHAT IT CANNOT PROVE, said plainly rather than waved at. Step 2 is only sound
// while requireDeviceToken is mounted with r.Use on a group. A future leaf
// mounted with r.With(auth.RequireDeviceToken(...), ...) would carry a
// *chi.ChainHandler whose middleware Walk flattens by value, and the code-pointer
// comparison would miss it: the route would be walked, not recognised as
// protected, and would go unclaimed. deviceTokenProtectedRoutes turns that
// failure mode from silent into loud — it runs the same comparison against a
// scratch router built in the r.Use shape first, and fails the test outright if
// the comparison cannot see the probe there. A reader who changes how routes.go
// mounts the middleware should expect that guard to be what starts asking
// questions.
//
// The website is why this is not scoped to a path prefix instead. internal/web
// IS mounted on the same router in a composition that has one, and its routes DO
// surface in the same Walk — measured, not assumed. A "/v1/"-prefix rule would
// have to be justified by "no website route lives under /v1", which is a
// property of another package's route table; the middleware-identity rule needs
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
		t.Fatal("chi.Walk found no route behind the device-token middleware, so this " +
			"test would pass without asserting anything: routes.go mounts " +
			"requireDeviceToken on FIVE groups and this router should show their leaves")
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

	// The EIGHTEEN routes the five protected groups register today, asserted to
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
	// THE FIVE /v1/sync ROWS WERE ADDED WITH routeSync, and this list is the
	// enumeration's anti-drift mechanism: the claim above ("the five routes the
	// three protected groups register today") became false the moment the sync
	// group landed, and the test would still have PASSED without this edit —
	// nothing else would catch the stale claim. Five handlers, ten method rows,
	// because POST and GET /v1/sync/records and GET and PUT /v1/sync/vault are
	// separate leaves on three patterns.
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
	// THE EIGHTEEN, which is the eleven this test used to demand plus the seven
	// /v1/control rows routeControl added. The number is a hardcode on purpose and
	// the plan names it as one of the pins that must move in the same commit: a
	// website route that became readable as protected would show up HERE as a
	// count change, which is a louder failure than the prefix loop above produces
	// when a route is added to the /v1 side rather than to the website's.
	//
	// It is a count of METHOD+PATTERN pairs, not of patterns: GET and DELETE
	// /v1/devices/current are two, GET and PUT /v1/settings are two, and every
	// control leaf is one verb on one pattern.
	if len(protected) != 18 {
		t.Errorf("the mounted website changed the device-token protected set to %v, want "+
			"the same eighteen /v1 leaves the unmounted router reports: a website route "+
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
		// THE FIVE SYNC LEAVES, FLAT AND METHOD-BY-METHOD, matching routes.go's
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
		// deviceTokenProtectedRoutes. Register all five flat, for BOTH reasons.
		r.Post("/v1/sync/records", scratchHandler)
		r.Get("/v1/sync/records", scratchHandler)
		r.Get("/v1/sync/manifest", scratchHandler)
		r.Get("/v1/sync/vault", scratchHandler)
		r.Put("/v1/sync/vault", scratchHandler)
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
