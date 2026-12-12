//go:build integration

package main

// The login budget's mount, seen from outside the process: what a real socket
// answers when one client address keeps asking GET /auth/login, and what it
// answers on the routes that must carry no budget.
//
// WHY THIS FILE IS INTEGRATION-TAGGED AND THE OTHERS ARE NOT. Every assertion
// here drives buildWeb's OWN output, and buildWeb returns nil without a
// database — so there is nothing to probe in a unit test. The gap-recording test
// in login_budget_test.go could only ever probe the middleware in isolation for
// that reason; this file is the probe that follows the real router, and it is the
// one that would have caught the budget being built and joined but never mounted.
//
// It goes through buildApp rather than calling buildWeb directly, because the
// property is about the SHIPPED wiring: the limiter built from configuration,
// handed to the website, mounted on the leaf, and swept by run.
//
// It needs a database, so it skips when LEVER_DATABASE_URL is unset. The
// schema is the same private one devices_test.go creates and devicesTestURL
// rewrites for, and the helper IS shared — same package, one definition — but
// this file uses it, not the fixture: it calls buildApp directly rather than
// devices_test.go's buildLiveApp or buildMigratedLiveApp, so it owns its own
// create-and-drop of the schema through the app's lifecycle instead of a
// fixture it does not call.

import (
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"
)

// fixtureProviderLabel is the provider label the mount test starts a flow for.
// The deployment under test has no providers configured, so the start route
// answers something OTHER than the budget's 429 — which is the point: the
// assertion is that it does NOT answer 429, and whatever it answers instead
// (503 on a healthy deployment, 500 on this one, see the test below) is exactly
// the distinction that tells them apart.
const fixtureProviderLabel = "corp"

// loginBudgetTestBurst is the budget this file configures: one initiation, then
// refusal. A burst of one is the shortest thing that still distinguishes
// "mounted" from "not mounted" in two requests.
const loginBudgetTestBurst = 1

// liveWebRouter boots the app with a configured login budget over the private
// schema and returns the router buildApp assembled — the real chain, no socket,
// per ARCHITECTURE.md's "adding an endpoint".
func liveWebRouter(t *testing.T) http.Handler {
	t.Helper()

	rawURL := os.Getenv("LEVER_DATABASE_URL")
	if rawURL == "" {
		t.Skip("LEVER_DATABASE_URL is unset, skipping the login budget's mount test")
	}

	cfg := testConfig()
	cfg.DatabaseURL = devicesTestURL(rawURL)
	cfg.LoginBurst = loginBudgetTestBurst
	cfg.LoginInterval = time.Minute

	// buildApp is the composition root's own path: the limiter is built from this
	// configuration and handed to buildWeb exactly as run does it, so a router
	// that answers 429 here answers 429 in production. Going around it would test
	// a wiring that does not ship.
	app, err := buildApp(t.Context(), cfg, quietLogger())
	if err != nil {
		t.Fatalf("buildApp() with the private-schema database returned an error: %v", err)
	}
	t.Cleanup(app.store.Close)

	if app.deps.Web == nil {
		t.Fatal("Deps.Web is nil with a configured database: buildWeb did not mount " +
			"the website, so nothing below this point can run")
	}
	if app.loginLimiter == nil {
		t.Fatalf("app.loginLimiter is nil with LoginBurst %d: the budget this file "+
			"configures was never built", loginBudgetTestBurst)
	}

	srv, err := newServer(cfg, quietLogger(), app.deps)
	if err != nil {
		t.Fatalf("newServer() returned an error: %v", err)
	}
	return srv.Router()
}

// TestLoginBudgetIsMountedOnTheLeafSeenFromTheRouter: the budget buildApp built
// from configuration is MOUNTED on the /auth/login leaf. The first request from
// an address proceeds; the second, inside an exhausted burst, is refused with the
// same 429 the claim route answers with — read off internal/server's own
// taxonomy rather than invented here.
func TestLoginBudgetIsMountedOnTheLeafSeenFromTheRouter(t *testing.T) {
	router := liveWebRouter(t)

	first := httptest.NewRecorder()
	router.ServeHTTP(first, loginRequest("198.51.100.7:1234"))
	if first.Code == http.StatusTooManyRequests {
		t.Fatalf("the FIRST GET %s = 429: a fresh address has a full bucket, so the "+
			"budget either double-charged the first request or is mounted more than once",
			loginInitiationPath)
	}

	// The budget is one request wide, so the second from the same address is
	// refused. This is the assertion the gap-recording test could not make.
	second := httptest.NewRecorder()
	router.ServeHTTP(second, loginRequest("198.51.100.7:1234"))
	if second.Code != http.StatusTooManyRequests {
		t.Fatalf("the SECOND GET %s = %d, want %d: the login budget is built, swept "+
			"and joined but not mounted (body %q)",
			loginInitiationPath, second.Code, http.StatusTooManyRequests, second.Body.String())
	}

	// The refusal carries the wait the budget chose, capped the way
	// internal/server caps it.
	if got := second.Header().Get("Retry-After"); got == "" {
		t.Errorf("the refusal carried no Retry-After: a 429 with no wait tells a " +
			"client nothing about when to come back")
	}

	// A DIFFERENT address is untouched: the budget is keyed on the client address,
	// so refusing one address must not refuse another.
	other := httptest.NewRecorder()
	router.ServeHTTP(other, loginRequest("203.0.113.9:5555"))
	if other.Code == http.StatusTooManyRequests {
		t.Errorf("GET %s from a second address = 429: the budget is not keyed on the "+
			"client address, so one flood would refuse every address", loginInitiationPath)
	}
}

// TestLoginBudgetNeverReachesTheCallbackOrTheHealthCheck: the callback carries no
// budget, because every surveyed source puts the limit on INITIATION and refusing
// a human the completion of a flow they already started would be worse than the
// flood it prevents. /healthz is an operator's question and must never be rate
// limited.
func TestLoginBudgetNeverReachesTheCallbackOrTheHealthCheck(t *testing.T) {
	router := liveWebRouter(t)

	// Spend the leaf's whole budget first, so a leak onto the callback would be
	// visible as a refusal rather than hidden by a full bucket.
	for range loginBudgetTestBurst + 2 {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, loginRequest("198.51.100.7:1234"))
	}

	// The leaf itself is now exhausted, which is the setup's proof.
	exhausted := httptest.NewRecorder()
	router.ServeHTTP(exhausted, loginRequest("198.51.100.7:1234"))
	if exhausted.Code != http.StatusTooManyRequests {
		t.Fatalf("the exhausted leaf answered %d, want %d: the setup for this test "+
			"did not land", exhausted.Code, http.StatusTooManyRequests)
	}

	// The callback: no pre-login cookie, and this deployment has no OIDC
	// provider configured, so internal/web answers 503 — NOT the budget's 429.
	// A leak would answer 429 here and refuse a human the completion of a flow
	// they already started.
	//
	// WHAT THE STATUS IS AND WHY IT IS 503 RATHER THAN THE 401 IT USED TO BE:
	// buildOIDC returns a nil registry when no provider is configured, so
	// NewRouter leaves Flows nil and the callback answers the 503 its sibling
	// start route answers, as its FIRST statement. Before that was fixed the
	// callback reached cfg.Flows.Completer on a nil interface and panicked for
	// any request carrying a pre-login cookie, so the 401 this line once
	// expected was only ever reached by the no-cookie case. The status is not
	// what this test is about; the absence of 429 is.
	callback := httptest.NewRecorder()
	router.ServeHTTP(callback, httptest.NewRequest(http.MethodGet, loginInitiationPath+"/callback?code=x&state=y", nil))
	if callback.Code == http.StatusTooManyRequests {
		t.Errorf("GET %s/callback = 429: the login budget leaked onto the callback, "+
			"which carries no budget", loginInitiationPath)
	}
	if callback.Code != http.StatusServiceUnavailable {
		t.Errorf("GET %s/callback = %d, want the callback's own 503 for an un-"+
			"configured deployment", loginInitiationPath, callback.Code)
	}

	// The per-provider start: with no providers configured this deployment
	// answers 503 from the start handler's own nil-Flows check — the same fixed
	// message the login page gives. What this test pins is the scoping: whatever
	// the start route answers, it is NOT the budget's 429, so the budget did not
	// leak onto it. (It used to panic here and the recoverer answered 500; that
	// nil-Flows dereference is fixed, and the status is no longer this test's
	// subject.)
	start := httptest.NewRecorder()
	router.ServeHTTP(start, httptest.NewRequest(http.MethodGet, loginInitiationPath+"/"+fixtureProviderLabel, nil))
	if start.Code == http.StatusTooManyRequests {
		t.Errorf("GET %s/%s = 429: the login budget leaked onto the per-provider start",
			loginInitiationPath, fixtureProviderLabel)
	}
	if start.Code != http.StatusServiceUnavailable {
		t.Errorf("GET %s/%s = %d, want 503: an un-configured deployment's start route "+
			"answers the fixed unavailable message, never a 500 from a panic",
			loginInitiationPath, fixtureProviderLabel, start.Code)
	}

	// /healthz is never rate limited, before or after the flood.
	health := httptest.NewRecorder()
	router.ServeHTTP(health, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if health.Code != http.StatusOK {
		t.Errorf("GET /healthz after the login flood = %d, want 200: an operator's "+
			"question is never rate limited", health.Code)
	}
}
