// The login budget's MOUNT: what NewRouter does with a WebsiteConfig.LoginBudget,
// which route it reaches, and which routes it must never reach.
//
// This is the seam's own test, and it is the mirror of routes.go's front-door
// block (AGENTS.md — "tests mirror their production file"). The rendering of a
// ratelimit.Decision belongs to cmd/lever and is tested there; what belongs HERE
// is only the routing: that the middleware the composition root hands the
// website lands on the initiation leaf, that chi's With() reaches that leaf and
// nothing else, and that a nil seam costs no request anything.
//
// WHY THE MOUNT IS A SEAM AND NOT AN IMPORT. internal/web may import internal/
// config and internal/oidc only, so it cannot name internal/ratelimit, and
// chi's r.With(middleware) has to be written at the registration — which is in
// this package's route table. The seam is therefore a func field, and the
// composition root supplies the middleware.
package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// countingBudget is the stand-in the composition root's middleware would be: it
// refuses every request it is entered on and records the paths, so a refusal is
// observable without draining a real bucket and a LEAK onto another route is
// visible as an extra recorded path.
type countingBudget struct {
	calls []string
}

// middleware is the func(http.Handler) http.Handler the seam takes, built over
// this recorder. It is the shape cmd/lever's loginBudgetMiddleware returns, so
// what this test proves is about the ROUTING rather than about a stand-in's
// signature: chi's With() takes exactly this type and nothing else.
func (b *countingBudget) middleware(_ http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b.calls = append(b.calls, r.URL.Path)
		w.Header().Set("Retry-After", "45")
		w.WriteHeader(http.StatusTooManyRequests)
	})
}

// paths renders the recorded paths for a failure message.
func (b *countingBudget) paths() string {
	return strings.Join(b.calls, ",")
}

// get drives one request through router and returns the recorder.
func get(t *testing.T, router http.Handler, path string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
	return rec
}

// TestLoginBudgetMountsOnTheInitiationLeafOnlyIsTheMount: the middleware the
// composition root hands NewRouter is applied to GET /auth/login and to NO other
// route. A per-provider start, the callback, logout, the signed-in pages and an
// unmatched path are all untouched, because the budget bounds INITIATION and the
// initiation route is exactly the leaf.
func TestLoginBudgetMountsOnTheInitiationLeafOnlyIsTheMount(t *testing.T) {
	budget := &countingBudget{}
	router := NewRouter(WebsiteConfig{
		Registry:    fixtureRegistry(t),
		LoginBudget: budget.middleware,
	})

	rec := get(t, router, loginPath)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("GET %s with the budget mounted = %d, want the leaf's own 429 (body %q)",
			loginPath, rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Retry-After"); got != "45" {
		t.Errorf("Retry-After = %q, want the budget's own header to survive the mount", got)
	}
	if len(budget.calls) != 1 || budget.calls[0] != loginPath {
		t.Fatalf("the budget ran on %q, want exactly [%s]", budget.paths(), loginPath)
	}

	// Every other front-door path and every signed-in page is untouched, and the
	// budget is not even entered.
	for _, path := range []string{
		loginPath + "/" + fixtureLabel,
		loginPath + "/callback",
		logoutPath,
		homePath,
		devicesPath,
		mintPath,
		"/definitely-not-a-page",
	} {
		budget.calls = nil
		get(t, router, path)
		if len(budget.calls) != 0 {
			t.Errorf("GET %s entered the login budget (%q): only the initiation "+
				"leaf carries it", path, budget.paths())
		}
	}
}

// TestLoginBudgetNilLeavesTheLeafAnsweringItsOwnStatus pins the other half of the
// seam's contract: a deployment with no login budget pays nothing on the leaf and
// the leaf answers what the handler answers. The registry here is the fixture's,
// so the leaf's own answer is the rendered login page — a 200, never a 429 and
// never a 503.
func TestLoginBudgetNilLeavesTheLeafAnsweringItsOwnStatus(t *testing.T) {
	router := NewRouter(WebsiteConfig{Registry: fixtureRegistry(t)})

	rec := get(t, router, loginPath)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s with no budget = %d, want the handler's own 200 (body %q)",
			loginPath, rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Retry-After"); got != "" {
		t.Errorf("Retry-After = %q with no budget mounted, want none", got)
	}
}

// TestLoginBudgetMountSurvivesTheCallbackAndStartRoutesIsTheLeakPin: the
// composition root's callback and start routes keep answering their OWN statuses
// while the budget is mounted and exhausted on the leaf. A human mid-flow must
// never be refused the completion of a flow they already started, so a leak of
// the mount onto /auth/login/callback or /auth/login/{label} fails here rather
// than in production.
func TestLoginBudgetMountSurvivesTheCallbackAndStartRoutesIsTheLeakPin(t *testing.T) {
	budget := &countingBudget{}
	router := NewRouter(WebsiteConfig{
		Registry:    fixtureRegistry(t),
		LoginBudget: budget.middleware,
	})

	// Spend the leaf's budget for real, through the mount.
	get(t, router, loginPath)

	// The callback answers its own 401 — no pre-login cookie — not the budget's
	// 429, and the budget is not entered.
	callback := get(t, router, loginPath+"/callback?code=x&state=y")
	if callback.Code != http.StatusUnauthorized {
		t.Errorf("GET %s/callback = %d, want the callback's own 401 (body %q)",
			loginPath, callback.Code, callback.Body.String())
	}

	// The per-provider start begins a real flow and redirects; it is not the
	// initiation leaf and carries no budget.
	start := get(t, router, loginPath+"/"+fixtureLabel)
	if start.Code != http.StatusFound {
		t.Errorf("GET %s/%s = %d, want the start route's own 302 (body %q)",
			loginPath, fixtureLabel, start.Code, start.Body.String())
	}

	if len(budget.calls) != 1 {
		t.Errorf("the login budget ran %d times (%q), want exactly 1: the leak would "+
			"reach the callback or the start route", len(budget.calls), budget.paths())
	}
}
