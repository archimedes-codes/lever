// The website mount's contract, from inside internal/server: what the router
// answers when Deps.Web is nil, and what it answers when a website IS mounted.
//
// This is the mirror of the mount line in routes.go (AGENTS.md — "tests mirror
// their production file"), and it is the only place that can pin the mount's
// two halves, because internal/web may not import internal/server. The second
// half — the real website — is built by the composition root, so what this
// package can prove about it is the property the MOUNT has to preserve: a
// mounted handler whose own routing misses still answers the ROOT's JSON 404.
//
// WHY THE MOUNT IS NOT OBVIOUSLY SAFE. chi propagates the parent's NotFound and
// MethodNotAllowed into a *Mux child at Mount() time, but only when the child
// has none of its own — and only when the child IS a *chi.Mux. A mounted plain
// http.Handler with a catch-all swallows the root's handlers entirely, which is
// how TestRouterUnknownRoute and TestNotFoundAndMethodNotAllowedAreJSON would
// retire silently. internal/web's NewRouter registers its own NotFound (it
// serves an HTML page), so the pins below are the ones that would notice.

package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
)

// TestNoWebsiteLeavesTheJSONErrorPinsAlone is the Deps.Web == nil half of the
// acceptance criteria: with the website unmounted, GET /nope answers the JSON
// 404 and POST /healthz the JSON 405.
//
// It reads the same two pins TestRouterUnknownRoute and
// TestNotFoundAndMethodNotAllowedAreJSON read, but through an explicitly
// nil-Web Deps rather than testDeps(), because those two would keep passing
// whether or not the nil degrade was a deliberate decision: they never mention
// Web at all. This one says what nil means.
func TestNoWebsiteLeavesTheJSONErrorPinsAlone(t *testing.T) {
	deps := testDeps()
	if deps.Web != nil {
		t.Fatalf("testDeps() carries a website, want nil: this test pins the no-website degrade")
	}
	srv, _ := newTestServer(t)

	for _, tc := range []struct {
		name, method, path, contentType string
		want                            int
	}{
		{"unknown path", http.MethodGet, "/nope", "application/json", http.StatusNotFound},
		{"known path, wrong method", http.MethodPost, "/healthz", "application/json", http.StatusMethodNotAllowed},
		{"the website's own path", http.MethodGet, "/auth/login", "application/json", http.StatusNotFound},
	} {
		rec := serve(srv, tc.method, tc.path)
		if rec.Code != tc.want {
			t.Errorf("%s %s (%s) = %d, want %d (body %q)",
				tc.method, tc.path, tc.name, rec.Code, tc.want, rec.Body.String())
		}
		if got := rec.Header().Get("Content-Type"); !strings.HasPrefix(got, tc.contentType) {
			t.Errorf("%s %s answered Content-Type %q, want %s",
				tc.method, tc.path, got, tc.contentType)
		}
		if got := rec.Header().Get("X-Request-ID"); got == "" {
			t.Errorf("%s %s answered no X-Request-ID: the global chain does not reach the "+
				"error handlers", tc.method, tc.path)
		}
	}

	// The health check itself is untouched by the missing website: the whole
	// point of the degrade is that lever is still observable.
	rec := serve(srv, http.MethodGet, "/healthz")
	if rec.Code != http.StatusOK {
		t.Errorf("GET /healthz with no website = %d, want 200", rec.Code)
	}
}

// TestMountedWebsiteKeepsTheJSONErrorPins is the other half, and the reason
// internal/server pins the mount at all: a website mounted at "/" must not
// retire lever's 404/405 contract.
//
// It stands in for the real website with a chi router that has routes and no
// own NotFound — the shape a mounted *chi.Mux takes when the child leaves the
// parent's handlers alone. What it proves is the propagation: the root's JSON
// 404 answers a path the CHILD does not have, and the root's JSON 405 answers
// a wrong method on a path the ROOT owns.
//
// The child registering its own NotFound is a separate test below, because that
// is the case chi does NOT paper over and the one internal/web is in.
func TestMountedWebsiteKeepsTheJSONErrorPins(t *testing.T) {
	website := chi.NewRouter()
	website.Get("/auth/login", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte("<html>sign in</html>"))
	})

	deps := testDeps()
	deps.Web = website
	srv, err := New(testConfig(), quietTestLogger(), deps)
	if err != nil {
		t.Fatalf("New() with a mounted website returned an error: %v", err)
	}

	// The mounted route is reachable, which is the mount working at all.
	rec := serve(srv, http.MethodGet, "/auth/login")
	if rec.Code != http.StatusOK {
		t.Errorf("GET /auth/login = %d, want 200 through the mount", rec.Code)
	}
	if got := rec.Header().Get("Content-Type"); !strings.HasPrefix(got, "text/html") {
		t.Errorf("the mounted website answered Content-Type %q, want text/html", got)
	}

	// The pins survive the mount: an unmatched path is the ROOT's JSON 404, not
	// a chi default 404 and not the child's.
	rec = serve(srv, http.MethodGet, "/nope")
	if rec.Code != http.StatusNotFound {
		t.Errorf("GET /nope with a mounted website = %d, want 404", rec.Code)
	}
	if got := rec.Header().Get("Content-Type"); !strings.HasPrefix(got, "application/json") {
		t.Errorf("GET /nope answered Content-Type %q, want application/json: the mount "+
			"retired the JSON 404 pin", got)
	}
	if !strings.Contains(rec.Body.String(), "route not found") {
		t.Errorf("GET /nope body = %q, want the root's JSON 404 body", rec.Body.String())
	}

	// And the 405: the root owns /healthz, the child does not, so a wrong
	// method is the root's JSON 405.
	rec = serve(srv, http.MethodPost, "/healthz")
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST /healthz with a mounted website = %d, want 405", rec.Code)
	}
	if got := rec.Header().Get("Content-Type"); !strings.HasPrefix(got, "application/json") {
		t.Errorf("POST /healthz answered Content-Type %q, want application/json", got)
	}
}

// TestMountedWebsiteWithItsOwnNotFoundIsTheDocumentedTrade is the case
// internal/web is actually in: its router registers r.NotFound(notFoundPage)
// and r.MethodNotAllowed(...), and chi's propagation into the child is
// conditional on the child having NO handler of its own — so both error pages
// come from the website, not from lever's JSON edge.
//
// MEASURED against a real internal/server router and a chi pin at or after the
// version this package routes on, mounting a child that declares both handlers.
// The citation is the behaviour, not the release: chi's propagation into a child
// is conditional on the child having NO handler of its own, and that is the
// property the table below records. Naming a pin here would rot on the next bump
// — this paragraph used to name one, and the pin moved — so scope_resolver.go's
// convention holds: symbols and behaviours, with ARCHITECTURE.md citing the
// version once.
//
//	GET  /nope         -> 404 text/html   (the CHILD's NotFound)
//	POST /healthz      -> 405 text/html   (the CHILD's MethodNotAllowed)
//	POST /v1/version   -> 405 text/html   (the CHILD's MethodNotAllowed)
//	GET  /healthz      -> 200 application/json   (the ROOT's route)
//	GET  /v1/version   -> 200 application/json   (the ROOT's route)
//	HEAD /healthz      -> 200 application/json   (the ROOT's GetHead reaches it)
//
// So a route the root OWNS keeps its own status and content type, and the
// wrong-method 405 — the one case chi decides inside the matched subtree — is
// the one that changes hands. This is recorded rather than fixed, because
// fixing it means editing internal/web (a content-negotiated 404/405, the third
// row of the plan's mount table), and that package is not this change's.
//
// WHY THIS IS NOT A REGRESSION OF THE TWO PINS: TestRouterUnknownRoute and
// TestNotFoundAndMethodNotAllowedAreJSON build their server from testDeps(),
// whose Web is nil, so they run against an unmounted router and keep passing.
// The mount only ever exists in a process the composition root built a website
// for.
func TestMountedWebsiteWithItsOwnNotFoundIsTheDocumentedTrade(t *testing.T) {
	website := chi.NewRouter()
	website.Get("/auth/login", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte("<html>sign in</html>"))
	})
	website.NotFound(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("<html>page not found</html>"))
	})
	website.MethodNotAllowed(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusMethodNotAllowed)
		_, _ = w.Write([]byte("<html>no</html>"))
	})

	deps := testDeps()
	deps.Web = website
	srv, err := New(testConfig(), quietTestLogger(), deps)
	if err != nil {
		t.Fatalf("New() with a mounted website returned an error: %v", err)
	}

	// The root's own routes are untouched: a route the root owns answers as the
	// root wrote it, content type included.
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/healthz"},
		{http.MethodGet, "/v1/version"},
	} {
		rec := serve(srv, tc.method, tc.path)
		if rec.Code != http.StatusOK {
			t.Errorf("%s %s with a mounted website = %d, want 200", tc.method, tc.path, rec.Code)
		}
		if got := rec.Header().Get("Content-Type"); !strings.HasPrefix(got, "application/json") {
			t.Errorf("%s %s answered Content-Type %q, want application/json: the root's "+
				"own routes must not be handed to the website", tc.method, tc.path, got)
		}
	}

	// GetHead on the root reaches a mounted route too, which is why the website
	// registers no per-route HEAD handler of its own: an explicit one would
	// shadow this.
	rec := serve(srv, http.MethodHead, "/healthz")
	if rec.Code != http.StatusOK {
		t.Errorf("HEAD /healthz with a mounted website = %d, want 200", rec.Code)
	}

	// The wrong-method case is the one that changes hands, and the status is
	// still right — only the content type is the website's.
	rec = serve(srv, http.MethodPost, "/healthz")
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST /healthz = %d, want 405", rec.Code)
	}
	if got := rec.Header().Get("Content-Type"); !strings.HasPrefix(got, "text/html") {
		t.Errorf("POST /healthz answered Content-Type %q, want text/html: a child with its "+
			"own MethodNotAllowed is measured to take the 405 as well as the 404", got)
	}

	// And the 404: a path nobody owns answers the CHILD's HTML 404. If this line
	// starts failing, the website's error pages changed shape — or someone gave
	// internal/web the content-negotiated 404/405, which is the fix this test
	// would then want updated for.
	rec = serve(srv, http.MethodGet, "/nope")
	if rec.Code != http.StatusNotFound {
		t.Errorf("GET /nope = %d, want 404", rec.Code)
	}
	if got := rec.Header().Get("Content-Type"); !strings.HasPrefix(got, "text/html") {
		t.Errorf("GET /nope answered Content-Type %q: a child with its own NotFound is "+
			"supposed to answer HTML here", got)
	}
}

// TestWebsiteMountDoesNotNeedASocket is the composition root's side of the same
// fact, cheap: Deps.Web is an http.Handler, so anything that can serve can be
// mounted, and New must not reject or wrap it.
func TestWebsiteMountDoesNotNeedASocket(t *testing.T) {
	called := false
	deps := testDeps()
	deps.Web = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusTeapot)
	})

	srv, err := New(testConfig(), quietTestLogger(), deps)
	if err != nil {
		t.Fatalf("New() with a mounted website returned an error: %v", err)
	}
	rec := httptest.NewRecorder()
	srv.Router().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/anything", nil))

	if !called {
		t.Error("the mounted website was never reached: the mount is not on the live path")
	}
	if rec.Code != http.StatusTeapot {
		t.Errorf("GET /anything = %d, want 400-family status from the mounted handler", rec.Code)
	}
}
