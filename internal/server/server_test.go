package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/archimedes-codes/lever/internal/config"
	"github.com/archimedes-codes/lever/internal/store"
)

// newTestServer builds a server the way main does, but with the disabled store
// and a capturing logger: no database, no SMTP, no network.
func newTestServer(t *testing.T) (*Server, *bytes.Buffer) {
	t.Helper()
	logger, buf := newTestLogger()
	srv, err := New(testConfig(), logger, testDeps())
	if err != nil {
		t.Fatalf("New() returned an error: %v", err)
	}
	return srv, buf
}

func testConfig() *config.Config {
	return &config.Config{
		Address:         "127.0.0.1:0",
		Env:             config.EnvDev,
		LogLevel:        "debug",
		BaseURL:         "http://localhost:8080",
		ShutdownTimeout: defaultShutdownTimeout,
	}
}

func testDeps() Deps {
	return Deps{
		Store:    store.NewDisabled(),
		Notifier: nil, // the server must supply a working default
		Version:  "v0.0.0-test",
		Commit:   "abc1234",
	}
}

func TestNewRejectsMissingDependencies(t *testing.T) {
	logger, _ := newTestLogger()

	// A nil config would panic on the first field read deep inside chi setup;
	// New must say so at construction time.
	if _, err := New(nil, logger, testDeps()); err == nil {
		t.Error("New(nil config) returned no error, want one")
	}

	// A nil store is the one dependency the router genuinely dereferences.
	if _, err := New(testConfig(), logger, Deps{Notifier: nil}); err == nil {
		t.Error("New() with a nil Store returned no error, want one")
	}
}

func TestNewDefaultsTheNotifier(t *testing.T) {
	// The server must never be able to drop a notification silently: with no
	// notifier wired it falls back to the log notifier.
	srv, buf := newTestServer(t)

	if srv.Notifier() == nil {
		t.Fatal("Notifier() = nil, want the log notifier by default")
	}
	if err := srv.Notifier().Send(t.Context(), testMessage()); err != nil {
		t.Fatalf("default notifier Send() returned an error: %v", err)
	}
	if !strings.Contains(buf.String(), "notify") {
		t.Errorf("default notifier wrote %q, want a notify log record", buf.String())
	}
}

func TestRouterAnswersHealthz(t *testing.T) {
	srv, _ := newTestServer(t)
	rec := serve(srv, http.MethodGet, "/healthz")

	if rec.Code != http.StatusOK {
		t.Fatalf("GET /healthz status = %d, want 200", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}

	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("body %q is not JSON: %v", rec.Body.String(), err)
	}
	if body["status"] != "ok" {
		t.Errorf("body = %v, want status ok", body)
	}
}

func TestRouterHealthzDoesNotRequireADatabase(t *testing.T) {
	// The single most important property of the skeleton: the disabled store
	// must not stop /healthz from answering 200. Every later card's test
	// harness depends on this.
	srv, _ := newTestServer(t)
	if srv.Deps().Store.Connected() {
		t.Fatal("test server reports a connected database, want the disabled store")
	}
	if err := srv.Deps().Store.Ping(t.Context()); err == nil {
		t.Fatal("the disabled store pinged successfully, the test is not testing what it claims")
	}

	rec := serve(srv, http.MethodGet, "/healthz")
	if rec.Code != http.StatusOK {
		t.Errorf("GET /healthz with no database = %d, want 200", rec.Code)
	}
}

func TestRouterVersion(t *testing.T) {
	srv, _ := newTestServer(t)
	rec := serve(srv, http.MethodGet, "/v1/version")

	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/version status = %d, want 200", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}

	var body versionResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("body %q does not match versionResponse: %v", rec.Body.String(), err)
	}
	if body.Version != "v0.0.0-test" {
		t.Errorf("version = %q, want the value injected through Deps", body.Version)
	}
	if body.Commit != "abc1234" {
		t.Errorf("commit = %q, want the value injected through Deps", body.Commit)
	}
}

func TestRouterUnknownRoute(t *testing.T) {
	srv, _ := newTestServer(t)
	rec := serve(srv, http.MethodGet, "/nope")

	if rec.Code != http.StatusNotFound {
		t.Errorf("GET /nope = %d, want 404", rec.Code)
	}
	// A JSON API answers 404 in JSON too, so clients can parse every response.
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("404 Content-Type = %q, want application/json", ct)
	}
}

func TestRouterWrongMethod(t *testing.T) {
	srv, _ := newTestServer(t)
	rec := serve(srv, http.MethodPost, "/healthz")

	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST /healthz = %d, want 405 (chi distinguishes this from 404)", rec.Code)
	}
}

func TestRouterHeadHealthz(t *testing.T) {
	// chi routes GET only, so HEAD must not 404 — monitoring probes use it.
	srv, _ := newTestServer(t)
	rec := serve(srv, http.MethodHead, "/healthz")
	if rec.Code != http.StatusOK && rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("HEAD /healthz = %d, want 200 or a deliberate 405", rec.Code)
	}
}

func TestRouterServesAllRegisteredGroups(t *testing.T) {
	// The route table is the contract the next cards build on. This test fails
	// if a group is renamed or dropped, which is the point: a later card must
	// add a line here, not restructure the router.
	//
	// THE MINT ROW IS THE ONE THIS CARD CHANGED. POST /v1/pairing/code used to
	// sit in this table at 501; the website card MOVED the route out of /v1 —
	// its real handler lives in internal/web behind RequireHumanSession,
	// mounted by the composition root at "/" — so the row now asserts the fact
	// that replaced it: the route is GONE from /v1 and answers the router's 404
	// in JSON, the same shape every unmatched /v1 path answers. A later card
	// that re-adds a route here must add a line, and the 404-is-not-the-answer
	// property is kept everywhere: the rows below still prove each EXISTING
	// route answers its real status rather than a 404.
	srv, _ := newTestServer(t)

	routes := []struct {
		method, path string
		want         int
	}{
		{http.MethodGet, "/healthz", http.StatusOK},
		// THE 503 ON THIS ROW IS THE DISABLED STORE ANSWERING HONESTLY, AND IT IS
		// NOT A DEFECT TO FIX. /readyz asks "can this process serve the requests
		// that need a database"; testDeps() supplies store.NewDisabled(), whose
		// Ping always fails, so the honest answer is no. "Tidying" this to 200
		// would collapse readiness back into liveness, which is the one thing the
		// route exists to keep distinct from /healthz. handlers_readiness_test.go
		// pins the 200 arm over a store that answers and the 503 body's shape.
		{http.MethodGet, "/readyz", http.StatusServiceUnavailable},
		{http.MethodGet, "/v1/version", http.StatusOK},
		// Moved out of /v1 by the website card: the mint route's real handler
		// is in internal/web now, so this path is unmatched and answers 404.
		{http.MethodPost, "/v1/pairing/code", http.StatusNotFound},
		// Claim is implemented; with testDeps() supplying no Pairing the route
		// answers 503, which still proves the route exists. handlers_pairing_test.go
		// covers what it answers when a service is wired.
		{http.MethodPost, "/v1/pairing/claim", http.StatusServiceUnavailable},
		// The two self-management routes, implemented like the claim row above but
		// answering 401 rather than 503 — and the difference is the header, not the
		// route's implementation.
		//
		// serve() in helpers_test.go sends no Authorization header, and
		// auth.RequireDeviceToken's bearerToken check runs BEFORE the verifier is
		// ever consulted: a request with no credential is a 401 "missing bearer
		// token" no matter what the verifier is. testDeps() supplies no Verifier, so
		// the 503 ("token lookup failed") the notifications row and
		// TestProtectedRouteRequiresAToken's second arm depend on needs a PRESENT
		// token, which the table's rows do not carry.
		//
		// 401 is therefore the stronger of the two answers for this table: it proves
		// the route is registered AND that it sits behind RequireDeviceToken, in the
		// same move the notifications row makes. handlers_devices_test.go covers the
		// rest — a wired fake verifier that authenticates, which is the only way to
		// reach the handlers at all — including the 503 each handler answers for a
		// nil collaborator.
		{http.MethodGet, "/v1/devices/current", http.StatusUnauthorized},
		{http.MethodDelete, "/v1/devices/current", http.StatusUnauthorized},
		{http.MethodPost, "/v1/notifications/test", http.StatusUnauthorized},
		// The two settings routes, added by the settings-sync card, and for the
		// SAME reason as the three above: serve() carries no Authorization header
		// and auth.RequireDeviceToken's bearer check runs before the verifier, so
		// 401 is the stronger of the two answers — it proves the group is
		// registered AND that it sits behind RequireDeviceToken. Note that this
		// row can NOT prove the handler's 503: with testDeps() supplying no
		// Verifier the middleware answers before Deps.Settings is ever read, so
		// the nil-collaborator 503 needs a wired verifier, which is what
		// settings_routing_test.go builds.
		{http.MethodGet, "/v1/settings", http.StatusUnauthorized},
		{http.MethodPut, "/v1/settings", http.StatusUnauthorized},
	}

	for _, r := range routes {
		t.Run(r.method+" "+r.path, func(t *testing.T) {
			rec := serve(srv, r.method, r.path)
			if rec.Code != r.want {
				t.Errorf("%s %s = %d, want %d (body %q)",
					r.method, r.path, rec.Code, r.want, rec.Body.String())
			}
		})
	}
}

func TestSeamRoutesReportNotImplementedNotNotFound(t *testing.T) {
	// A seam that 404s looks like a missing deployment. A seam that 501s tells
	// the client the route exists and the feature is not built yet.
	//
	// Pairing's claim endpoint is implemented, so it is no longer in this set;
	// handlers_pairing_test.go proves it answers 503 when Deps.Pairing is nil
	// and never 404.
	//
	// THE LOOP HAD EXACTLY ONE MEMBER AND THIS CARD EMPTIED IT: the mint route
	// moved out of /v1 (its row in TestRouterServesAllRegisteredGroups now
	// asserts 404), so /v1/pairing/code is no longer a seam. The loop is
	// re-pointed at /v1/notifications/test, which is STILL a seam — a registered
	// route whose handler answers 501 — so the convention this test exists to
	// pin keeps a member to pin it against. An empty loop would pass while
	// proving nothing, which is why it is re-pointed rather than deleted.
	//
	// THE REQUEST CARRIES A BEARER TOKEN, AND THAT IS NOT DECORATION. The
	// notifications route sits behind RequireDeviceToken, so a request with no
	// credential answers 401 "missing bearer token" before the handler is ever
	// reached — the seam's 501 would be unobservable. The verifier is wired the
	// same way auth_middleware_test.go wires it: a real auth.PairingService over
	// a live-device store, presenting the file's existing liveDeviceToken. With
	// the credential resolved, the middleware passes and the handler's 501 is
	// what the loop sees.
	srv := newTestServerWithVerifier(t, quietTestLogger(), &liveDeviceStore{
		id:   "device-under-test",
		name: "work-laptop",
	})

	for _, path := range []string{"/v1/notifications/test"} {
		req := httptest.NewRequest(http.MethodPost, path, nil)
		req.Header.Set("Authorization", "Bearer "+liveDeviceToken)
		rec := httptest.NewRecorder()
		srv.Router().ServeHTTP(rec, req)

		if rec.Code != http.StatusNotImplemented {
			t.Errorf("POST %s = %d, want 501 (body %q)", path, rec.Code, rec.Body.String())
		}
		var body map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("body %q is not JSON: %v", rec.Body.String(), err)
		}
		if body["error"] == nil || body["error"] == "" {
			t.Errorf("body %v has no error message", body)
		}
		if !strings.Contains(rec.Body.String(), "not implemented") {
			t.Errorf("body %q should say the route is not implemented", rec.Body.String())
		}
	}
}

func TestProtectedRouteRequiresAToken(t *testing.T) {
	srv, _ := newTestServer(t)

	// No header at all.
	rec := serve(srv, http.MethodPost, "/v1/notifications/test")
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("without Authorization = %d, want 401", rec.Code)
	}

	// With one, against the not-yet-implemented verifier: 503, because the
	// server cannot check the credential. Not 401 — that would blame the client
	// for our unbuilt feature.
	req := httptest.NewRequest(http.MethodPost, "/v1/notifications/test", nil)
	req.Header.Set("Authorization", "Bearer anything")
	rec2 := httptest.NewRecorder()
	srv.Router().ServeHTTP(rec2, req)
	if rec2.Code != http.StatusServiceUnavailable {
		t.Errorf("with a token but no verifier = %d, want 503", rec2.Code)
	}
}

func TestMiddlewareChainRecoversFromAPanic(t *testing.T) {
	// A handler panic must produce a 500 and keep the server alive, not take
	// the process down with the connection. The chain is exercised through the
	// same builder the router uses, so this tests the real stack.
	logger, buf := newTestLogger()
	handler := buildMiddlewareChain(logger, nil)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic("handler exploded")
	}))

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/boom", nil))

	if rec.Code != http.StatusInternalServerError {
		t.Errorf("panicky handler = %d, want 500", rec.Code)
	}
	if !strings.Contains(buf.String(), "panic") {
		t.Errorf("panic was not logged: %q", buf.String())
	}
}

func TestRequestLoggingMiddleware(t *testing.T) {
	srv, buf := newTestServer(t)
	serve(srv, http.MethodGet, "/healthz")

	record := lastJSONRecord(t, buf.String())
	for _, field := range []string{"method", "path", "status", "duration", "request_id"} {
		if _, ok := record[field]; !ok {
			t.Errorf("request log record %v is missing the %q field", record, field)
		}
	}
	if record["method"] != "GET" {
		t.Errorf("method = %v, want GET", record["method"])
	}
	if record["path"] != "/healthz" {
		t.Errorf("path = %v, want /healthz", record["path"])
	}
	if code, ok := record["status"].(float64); !ok || int(code) != http.StatusOK {
		t.Errorf("status = %v, want 200", record["status"])
	}
}

func TestRequestLoggingAssignsAndPropagatesARequestID(t *testing.T) {
	srv, buf := newTestServer(t)

	// Supplied by the caller (a proxy sets X-Request-ID): must be honoured and
	// echoed back so a client can correlate its own log with ours.
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	req.Header.Set("X-Request-ID", "caller-supplied-id")
	rec := httptest.NewRecorder()
	srv.Router().ServeHTTP(rec, req)

	if got := rec.Header().Get("X-Request-ID"); got != "caller-supplied-id" {
		t.Errorf("X-Request-ID response header = %q, want the caller's id echoed back", got)
	}
	record := lastJSONRecord(t, buf.String())
	if record["request_id"] != "caller-supplied-id" {
		t.Errorf("logged request_id = %v, want caller-supplied-id", record["request_id"])
	}
}

func TestRequestLoggingGeneratesARequestIDWhenAbsent(t *testing.T) {
	srv, buf := newTestServer(t)
	serve(srv, http.MethodGet, "/healthz")

	id, _ := lastJSONRecord(t, buf.String())["request_id"].(string)
	if id == "" {
		t.Fatal("no request_id was logged, want a generated one")
	}
	if got := serve(srv, http.MethodGet, "/healthz"); got.Header().Get("X-Request-ID") == "" {
		t.Error("response is missing the X-Request-ID header")
	}
}

func TestRequestLoggingDoesNotLogQueryStringOrSecrets(t *testing.T) {
	// A token or database URL that arrives in a query string must not be
	// copied into the log by the path field: the middleware logs URL.Path, not
	// the raw target.
	srv, buf := newTestServer(t)

	serve(srv, http.MethodGet, "/healthz?token=super-secret-value&database_url=postgres://u:p@h/db")

	out := buf.String()
	for _, secret := range []string{"super-secret-value", "postgres://u:p@h/db"} {
		if strings.Contains(out, secret) {
			t.Errorf("request log leaks %q: %s", secret, out)
		}
	}
	record := lastJSONRecord(t, out)
	if record["path"] != "/healthz" {
		t.Errorf("logged path = %v, want the bare /healthz with no query string", record["path"])
	}
}

func TestRouterIsSafeForConcurrentUse(t *testing.T) {
	// chi builds its tree at construction and only reads it while serving, so
	// concurrent ServeHTTP must be clean under -race.
	srv, _ := newTestServer(t)
	handler := srv.Router()

	const workers = 32
	done := make(chan bool, workers)
	for range workers {
		go func() {
			for range 20 {
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
				if rec.Code != http.StatusOK {
					done <- false
					return
				}
			}
			done <- true
		}()
	}
	for range workers {
		if !<-done {
			t.Fatal("a concurrent request did not return 200")
		}
	}
}

func TestNotFoundAndMethodNotAllowedAreJSON(t *testing.T) {
	srv, _ := newTestServer(t)

	for _, tc := range []struct {
		method, path string
		want         int
	}{
		{http.MethodGet, "/nope", http.StatusNotFound},
		{http.MethodPost, "/healthz", http.StatusMethodNotAllowed},
	} {
		rec := serve(srv, tc.method, tc.path)
		var body map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Errorf("%s %s body %q is not JSON: %v", tc.method, tc.path, rec.Body.String(), err)
		}
	}
}
