// The OIDC front door's tests, third half: the un-configured deployment. Split
// out of oidc_handlers_test.go under AGENTS.md's file-size rule — 600-800 lines
// is the breakpoint, and the file crossed it in the commit that created it.
//
// The subject is the deployment that has NO OIDC adapter wired at all, which is
// a different configuration from an adapter over an empty registry, and the two
// are kept apart here rather than blurred: NewRouter fills Flows from Registry
// only when a Registry is set, so this file's routers answer out of the handlers'
// own nil checks. What every test below pins is that the front door stays MOUNTED
// and answers a fixed 503 — never a 500, never a 404, never a panic.
//
// The panic instrument in serveWithoutPanicking is an INSTRUMENT, not a defence:
// production code must never recover. AGENTS.md forbids recover in place of a
// nil check.
package web

import (
	"net/http"
	"net/http/httptest"
	"runtime/debug"
	"strings"
	"testing"

	"github.com/archimedes-codes/lever/internal/oidc"
)

// frontDoorCookie builds a pre-login cookie carrying a well-formed pending flow,
// so a test can reach the part of the callback PAST the cookie check. A cookie
// that fails to parse is refused earlier and never reaches the collaborator
// lookup these tests are about, so the cookie here is one this package wrote,
// shape-wise.
func frontDoorCookie(label string) *http.Cookie {
	encoded, err := encodePendingFlow(label, "nonce", oidc.PendingFlow{
		State:     "state",
		Nonce:     "nonce",
		Verifier:  "verifier",
		Challenge: "challenge",
		Method:    "S256",
	})
	if err != nil {
		// Encoding a struct of strings cannot fail, and a test fixture that
		// cannot build itself has no business running.
		panic(err)
	}
	return &http.Cookie{Name: preLoginCookieName, Value: encoded}
}

// serveWithoutPanicking serves one request through a handler, turning a panic
// into a test failure that carries the stack.
//
// IT IS AN INSTRUMENT, NOT A DEFENCE. The production handlers answer 503 on
// their own; this exists so a regression says "panicked, here is the stack"
// rather than crashing the test binary and taking every other test in the
// package down with it. Production code must NEVER recover: AGENTS.md forbids
// recover in place of a nil check, because a recover here would hide the NEXT
// nil rather than prevent this one.
func serveWithoutPanicking(t *testing.T, handler http.Handler, req *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	func() {
		defer func() {
			if v := recover(); v != nil {
				t.Fatalf("%s %s PANICKED: %v\n\n%s", req.Method, req.URL.Path, v, debug.Stack())
			}
		}()
		handler.ServeHTTP(rec, req)
	}()
	return rec
}

// TestNilFlowsNeverPanicsOnTheFrontDoor drives every front-door route through a
// router built with a nil Flows seam and asserts the answer is the 503
// loginHandler gives — never a 500, never a 404, never a panic.
//
// A NIL ADAPTER AND AN EMPTY REGISTRY ARE DIFFERENT CONFIGURATIONS, and the
// tests below keep them apart. This one is the nil adapter: NewRouter fills
// Flows from Registry only when a Registry is set, so a WebsiteConfig with no
// registry at all leaves the seam nil and the handlers' nil checks are what
// answer. The empty-registry configuration — which is what cmd/lever's
// buildOIDC actually returns when no provider is configured — gets an adapter

// TestNilFlowsNeverPanicsOnTheFrontDoor drives every front-door route through a
// router built with a nil Flows seam and asserts the answer is the 503
// loginHandler gives — never a 500, never a 404, never a panic.
//
// A NIL ADAPTER AND AN EMPTY REGISTRY ARE DIFFERENT CONFIGURATIONS, and the
// tests below keep them apart. This one is the nil adapter: NewRouter fills
// Flows from Registry only when a Registry is set, so a WebsiteConfig with no
// registry at all leaves the seam nil and the handlers' nil checks are what
// answer. The empty-registry configuration — which is what cmd/lever's
// buildOIDC actually returns when no provider is configured — gets an adapter
// over an empty registry, so it takes the START's 503 and the callback's 401;
// TestUnconfiguredDeploymentWithAnEmptyRegistryNeverPanics pins that.
func TestNilFlowsNeverPanicsOnTheFrontDoor(t *testing.T) {
	router := NewRouter(WebsiteConfig{})

	cases := []struct {
		name string
		path string
	}{
		{"the login page", loginPath},
		{"a per-provider start", loginPath + "/any-label"},
		{"the callback", loginPath + "/callback"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := serveWithoutPanicking(t, router, httptest.NewRequest(http.MethodGet, tc.path, nil))
			if rec.Code != http.StatusServiceUnavailable {
				t.Fatalf("GET %s = %d, want 503 (body %q)", tc.path, rec.Code, rec.Body.String())
			}
			// 404 would mean the route was never mounted, and 500 would mean a
			// panic reached the recoverer: an un-configured deployment answers
			// neither. The front door stays wired either way.
			if rec.Code == http.StatusNotFound || rec.Code == http.StatusInternalServerError {
				t.Fatalf("GET %s = %d, want 503: the front door must stay mounted and "+
					"must never panic on a pre-authentication route", tc.path, rec.Code)
			}
			if ct := rec.Header().Get("Content-Type"); ct != htmlContentType {
				t.Errorf("Content-Type = %q, want %q", ct, htmlContentType)
			}
			if body := rec.Body.String(); !strings.Contains(body, loginUnavailableMessage) {
				t.Errorf("body does not carry loginHandler's fixed message %q:\n%s",
					loginUnavailableMessage, body)
			}
		})
	}
}

// TestUnconfiguredDeploymentWithAnEmptyRegistryNeverPanics is the deployment
// cmd/lever actually builds when a database exists and no provider is
// configured: buildOIDC returns a real registry holding no providers, so
// NewRouter fills Flows with an adapter over an EMPTY registry.
//
// Neither half may panic, and the two halves are allowed to differ: the start
// asks the adapter for a flow and gets an error, so it answers 503 like the
// login page; the callback's cookie check comes first and refuses a browser
// with no pre-login cookie, so it answers its own 401. Both are fixed answers
// on a route that is mounted and working — that is the property here.
func TestUnconfiguredDeploymentWithAnEmptyRegistryNeverPanics(t *testing.T) {
	registry, err := oidc.New(t.Context(), nil, nil)
	if err != nil {
		t.Fatalf("oidc.New(nil, nil): %v", err)
	}
	// The registry is EMPTY as well as present, or the fixture below would prove
	// nothing about the un-configured case.
	if labels := registry.Labels(); len(labels) != 0 {
		t.Fatalf("the un-configured registry holds %v, want no providers", labels)
	}
	router := NewRouter(WebsiteConfig{Registry: registry})

	cases := []struct {
		name string
		path string
		want int
	}{
		{"the login page", loginPath, http.StatusServiceUnavailable},
		{"a per-provider start", loginPath + "/any-label", http.StatusServiceUnavailable},
		{"the callback with no cookie", loginPath + "/callback", http.StatusUnauthorized},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := serveWithoutPanicking(t, router, httptest.NewRequest(http.MethodGet, tc.path, nil))
			if rec.Code != tc.want {
				t.Fatalf("GET %s = %d, want %d (body %q)", tc.path, rec.Code, tc.want, rec.Body.String())
			}
			if rec.Code == http.StatusInternalServerError {
				t.Fatal("a pre-authentication route answered 500, which means a panic " +
					"reached the recoverer")
			}
			if ct := rec.Header().Get("Content-Type"); ct != htmlContentType {
				t.Errorf("Content-Type = %q, want %q", ct, htmlContentType)
			}
		})
	}
}

// TestStartWithNoFlowsIsTheSame503AsTheLoginPage: the per-provider start must
// agree with its sibling. loginHandler answers 503 with loginUnavailableMessage
// as its first act when nothing is configured, and the start route is one hop
// away on the same un-authenticated front door — anyone who can reach the login
// page can reach the start route with any label they like.
func TestStartWithNoFlowsIsTheSame503AsTheLoginPage(t *testing.T) {
	router := NewRouter(WebsiteConfig{})

	rec := serveWithoutPanicking(t, router, httptest.NewRequest(http.MethodGet, loginPath+"/any-label", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("GET %s/any-label = %d, want 503 (body %q)", loginPath, rec.Code, rec.Body.String())
	}
	if body := rec.Body.String(); !strings.Contains(body, loginUnavailableMessage) {
		t.Errorf("body does not carry loginHandler's fixed message %q:\n%s",
			loginUnavailableMessage, body)
	}
}

// TestStartWithNoFlowsAnswers503WhateverTheLabelIs: the label is caller-
// controlled and reaches the handler before any collaborator does, so no value
// of it may turn the answer into a 500. An unknown label and an un-configured
// deployment were already the same fact; with no adapter at all they must stay
// the same fact.
func TestStartWithNoFlowsAnswers503WhateverTheLabelIs(t *testing.T) {
	router := NewRouter(WebsiteConfig{})

	for _, label := range []string{"any-label", "no-such-provider", "corp-sso", "a-b-c", ".."} {
		t.Run(label, func(t *testing.T) {
			rec := serveWithoutPanicking(t, router,
				httptest.NewRequest(http.MethodGet, loginPath+"/"+label, nil))
			if rec.Code != http.StatusServiceUnavailable {
				t.Errorf("GET %s/%s = %d, want 503 (body %q)",
					loginPath, label, rec.Code, rec.Body.String())
			}
		})
	}
}

// TestCallbackWithNoFlowsAnswersTheSame503AsTheStart: the callback dereferences
// the same nil-able collaborator as the start, and it is the more reachable of
// the two — a provider sends an unauthenticated browser there with an
// attacker-chosen query string.
//
// It answers loginUnavailableMessage rather than callbackFailedMessage because
// it is the SAME fact as the start's 503, in the same handler family: an un-
// configured deployment has no flow to complete, which is a missing
// collaborator and not a rejected callback. The 401 callbackFailedMessage stays
// reserved for a flow that exists and was refused, which is the enumeration
// defence TestCallbackFailuresAreIndistinguishable pins.
func TestCallbackWithNoFlowsAnswersTheSame503AsTheStart(t *testing.T) {
	router := NewRouter(WebsiteConfig{})

	cases := []struct {
		name   string
		cookie *http.Cookie
	}{
		{"with no cookie at all", nil},
		{"with an unparsable cookie", &http.Cookie{Name: preLoginCookieName, Value: "not-a-flow"}},
		{"with a well-formed cookie naming a provider", frontDoorCookie("any-label")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, loginPath+"/callback", nil)
			if tc.cookie != nil {
				req.AddCookie(tc.cookie)
			}
			rec := serveWithoutPanicking(t, router, req)
			if rec.Code != http.StatusServiceUnavailable {
				t.Fatalf("%s: callback = %d, want 503 (body %q)", tc.name, rec.Code, rec.Body.String())
			}
			if body := rec.Body.String(); !strings.Contains(body, loginUnavailableMessage) {
				t.Errorf("%s: body does not carry loginHandler's fixed message %q:\n%s",
					tc.name, loginUnavailableMessage, body)
			}
		})
	}
}

// TestCallbackWithNoFlowsIsTheSame503ThroughThePublicPath pins the callback's
// REAL path, which is this package's own: NewRouter registers it at
// loginPath+"/callback", i.e. /auth/login/callback, NOT at /auth/callback. An
// unauthenticated browser arrives there from the provider, so the fix has to
// hold on the path that actually exists.
func TestCallbackWithNoFlowsIsTheSame503ThroughThePublicPath(t *testing.T) {
	router := NewRouter(WebsiteConfig{})

	rec := serveWithoutPanicking(t, router,
		httptest.NewRequest(http.MethodGet, "/auth/login/callback?code=x&state=y", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("GET /auth/login/callback = %d, want 503 (body %q)", rec.Code, rec.Body.String())
	}
	// And the 404 route is untouched: an unknown path still answers 404, so the
	// nil check is a collaborator answer and not a blanket refusal.
	missing := serveWithoutPanicking(t, router, httptest.NewRequest(http.MethodGet, "/no-such-page", nil))
	if missing.Code != http.StatusNotFound {
		t.Errorf("GET /no-such-page = %d, want 404", missing.Code)
	}
}
