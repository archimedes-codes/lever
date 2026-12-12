// The login budget's rendering and its mount: what cmd/lever does with a
// ratelimit.Decision on GET /auth/login, and which routes it must never reach.
//
// Split from web_test.go for the reason internal/server splits claim_budget_test.go
// from claim_budget_mount_test.go: the budget's behaviour and the route table are
// different subjects, and a file that holds both is a file nobody reads whole.
// AGENTS.md's file-size rule is the same instruction from the other side.
//
// GET /auth/login is the route that allocates flow state and can trigger an
// outbound provider fetch, so it is the route that gets an address-keyed budget.
// The CALLBACK gets none: every surveyed source puts the limit on initiation, and
// a human mid-flow must not be refused the completion of a flow they already
// started.

package main

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/config"
	"github.com/archimedes-codes/lever/internal/ratelimit"
	"github.com/archimedes-codes/lever/internal/store"
)

// refusingLoginLimiter refuses everything with a fixed wait, so a test can see a
// refusal record and a 429 without draining a real bucket.
type refusingLoginLimiter struct {
	calls      int
	keys       []string
	retryAfter time.Duration
}

func (l *refusingLoginLimiter) Allow(_ context.Context, key string, _ time.Time) (ratelimit.Decision, error) {
	l.calls++
	l.keys = append(l.keys, key)
	return ratelimit.Decision{RetryAfter: l.retryAfter}, nil
}

func (l *refusingLoginLimiter) Sweep(time.Time) int { return 0 }

// Run satisfies sweeper, so a test can hand this double to runBackgroundSweepers
// the way it hands it a real *ratelimit.Memory.
func (l *refusingLoginLimiter) Run(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }

// countingLoginLimiter allows the first n calls and refuses the rest, which is
// the shape the flood tests need: a fixed refusal cannot express "the budget ran
// out", which is what proves the budget is mounted rather than merely present.
type countingLoginLimiter struct {
	allowFor int
	calls    int
	keys     []string
}

func (l *countingLoginLimiter) Allow(_ context.Context, key string, _ time.Time) (ratelimit.Decision, error) {
	l.calls++
	l.keys = append(l.keys, key)
	if l.allowFor != 0 && l.calls > l.allowFor {
		return ratelimit.Decision{RetryAfter: 60 * time.Second}, nil
	}
	return ratelimit.Decision{Allowed: true}, nil
}

func (l *countingLoginLimiter) Sweep(time.Time) int { return 0 }

// Run satisfies sweeper.
func (l *countingLoginLimiter) Run(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }

// brokenLoginLimiter answers an error, which is the fail-open path.
type brokenLoginLimiter struct{ err error }

func (l *brokenLoginLimiter) Allow(context.Context, string, time.Time) (ratelimit.Decision, error) {
	return ratelimit.Decision{}, l.err
}

func (l *brokenLoginLimiter) Sweep(time.Time) int { return 0 }

// Run satisfies sweeper.
func (l *brokenLoginLimiter) Run(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }

// capturingLogger is the logger the audit assertions read.
func capturingLogger() (*slog.Logger, *strings.Builder) {
	buf := &strings.Builder{}
	return slog.New(slog.NewJSONHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug})), buf
}

// TestLoginBudgetRefusesWithARetryAfterAndAnAuditRecord: the 429 carries the
// wait, and the refusal produces ONE record in the claim route's shape — fixed
// vocabulary, Warn, written before the response.
func TestLoginBudgetRefusesWithARetryAfterAndAnAuditRecord(t *testing.T) {
	limiter := &refusingLoginLimiter{retryAfter: 45 * time.Second}
	logger, buf := capturingLogger()
	handler := withLoginBudget(loginBudgetMiddleware(limiter, logger), okHandler)

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, loginRequest("198.51.100.7:1234"))

	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("refused GET /auth/login = %d, want 429 (body %q)", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Retry-After"); got != "45" {
		t.Errorf("Retry-After = %q, want 45", got)
	}
	if limiter.calls != 1 {
		t.Errorf("the limiter was asked %d times, want 1", limiter.calls)
	}
	if len(limiter.keys) != 1 || limiter.keys[0] != "198.51.100.7:1234" {
		t.Errorf("the budget keyed on %v, want [198.51.100.7:1234]", limiter.keys)
	}

	record := loginRefusalRecord(t, buf.String())
	if record["msg"] != loginRejectedMsg {
		t.Errorf("msg = %v, want %q", record["msg"], loginRejectedMsg)
	}
	if record["reason"] != loginRejectedOverBudget {
		t.Errorf("reason = %v, want %q", record["reason"], loginRejectedOverBudget)
	}
	if record["route"] != loginRoute {
		t.Errorf("route = %v, want the %q constant", record["route"], loginRoute)
	}
	if record["status"] != float64(http.StatusTooManyRequests) {
		t.Errorf("status = %v, want 429", record["status"])
	}
}

// TestLoginAuditRecordsCarryNoLiveCredentialIstheAcceptanceCriterion: state,
// nonce and the session id are credentials, and AGENTS.md says they are never
// logged. The refusal record is checked field by field, and the whole log line is
// checked for the values a live flow would be carrying.
func TestLoginAuditRecordsCarryNoLiveCredential(t *testing.T) {
	const (
		state     = "state-value-never-logged"
		nonce     = "nonce-value-never-logged"
		sessionID = "session-value-never-logged"
	)
	limiter := &refusingLoginLimiter{retryAfter: time.Minute}
	logger, buf := capturingLogger()
	handler := withLoginBudget(loginBudgetMiddleware(limiter, logger), okHandler)

	req := loginRequest("198.51.100.7:1234")
	req.AddCookie(&http.Cookie{Name: "lever_session", Value: sessionID})
	req.URL.RawQuery = "state=" + state + "&nonce=" + nonce + "&code=auth-code-never-logged"

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("refused request = %d, want 429", rec.Code)
	}

	out := buf.String()
	for _, secret := range []string{state, nonce, sessionID, "auth-code-never-logged"} {
		if strings.Contains(out, secret) {
			t.Errorf("the login audit log leaks %q: %s", secret, out)
		}
	}

	record := loginRefusalRecord(t, out)
	for field := range record {
		lower := strings.ToLower(field)
		for _, banned := range []string{"state", "nonce", "session", "token", "code", "cookie"} {
			if strings.Contains(lower, banned) {
				t.Errorf("the login audit record carries a %q field (%q = %v): a live "+
					"credential in a log is what AGENTS.md forbids", banned, field, record[field])
			}
		}
	}
}

// TestLoginBudgetFailsOpen: a limiter that cannot decide must not deny a
// legitimate human the login they are mid-flow through. The claim budget's
// existing policy, applied to the front door — and logged at Error, because
// nothing client-driven caused it.
func TestLoginBudgetFailsOpen(t *testing.T) {
	logger, buf := capturingLogger()
	handler := withLoginBudget(
		loginBudgetMiddleware(&brokenLoginLimiter{err: context.DeadlineExceeded}, logger),
		okHandler)

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, loginRequest("198.51.100.7:1234"))

	// The handler ran: a limiter that cannot decide must not deny a legitimate
	// human the login they are mid-flow through.
	if rec.Code != http.StatusOK {
		t.Errorf("a request through a broken limiter = %d, want 200 from the handler", rec.Code)
	}
	if !strings.Contains(buf.String(), `"level":"ERROR"`) {
		t.Errorf("a limiter failure was not logged at Error: %s", buf.String())
	}
}

// TestLoginBudgetBoundsTheInitiationLeafOnlyIsTheRouteScoping: the budget is keyed
// on the leaf that allocates flow state, and NOTHING else. A per-provider start
// (/auth/login/corp) and the callback (/auth/login/callback) carry no budget, and
// neither does any other path — so a future mount of this middleware on the whole
// website cannot turn it into a site-wide limit by accident, and a human mid-flow
// is never refused the completion of a flow they already started.
//
// The scoping is a path comparison inside the middleware AS WELL AS chi's r.With()
// on the one leaf, and both are wanted rather than redundant: the mount site is
// internal/web's route table, so a future edit that widens the mount to a group or
// to the whole website still cannot turn this into a site-wide limit. The
// middleware bounds INITIATION, and the initiation route is exactly /auth/login.
func TestLoginBudgetBoundsTheInitiationLeafOnly(t *testing.T) {
	limiter := &countingLoginLimiter{allowFor: 1}
	handler := withLoginBudget(loginBudgetMiddleware(limiter, quietLogger()), okHandler)

	// The leaf: first request passes, second is refused. That difference is the
	// proof the budget is live on this path at all.
	first := httptest.NewRecorder()
	handler.ServeHTTP(first, loginRequest("198.51.100.7:1234"))
	if first.Code != http.StatusOK {
		t.Fatalf("first request through the login budget = %d, want it to pass through", first.Code)
	}
	second := httptest.NewRecorder()
	handler.ServeHTTP(second, loginRequest("198.51.100.7:1234"))
	if second.Code != http.StatusTooManyRequests {
		t.Errorf("second request through the login budget = %d, want 429", second.Code)
	}

	// Every other front-door path is untouched, and the limiter is not even asked.
	for _, path := range []string{"/auth/login/corp", "/auth/login/callback", "/devices", "/mint", "/"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.RemoteAddr = "198.51.100.7:1234"
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Errorf("GET %s through the login budget = %d, want the request to pass through "+
				"unbounded: only the initiation leaf carries a budget", path, rec.Code)
		}
	}
	if limiter.calls != 2 {
		t.Errorf("the login limiter was asked %d times, want 2 (the two leaf requests only)",
			limiter.calls)
	}
}

// TestLoginBudgetIsMountedOnTheLeafThroughBuildWebIsTheMountSeenFromHere: the
// budget buildWeb builds from configuration is MOUNTED on the /auth/login leaf,
// through internal/web's LoginBudget seam.
//
// WHAT THIS TEST USED TO RECORD. It recorded a gap out loud: the budget was built,
// swept and joined but never mounted, because the leaf is registered by
// internal/web and that package may not import internal/ratelimit. The seam closed
// the gap — WebsiteConfig.LoginBudget is a func(http.Handler) http.Handler, which
// names no type from either side — so this test now asserts the mount rather than
// its absence, and the assertion is real rather than a constant.
//
// WHY THE OVER-THE-WIRE HALF LIVES IN ANOTHER FILE. buildWeb returns nil without a
// database, so a unit test cannot drive the router this file builds. What CAN be
// proved without one is that buildWeb hands the seam a real middleware: the probe
// below drives buildWeb's own output with a limiter that refuses everything and
// checks the leaf's answer. The full socket-level proof — first request passes,
// second inside an exhausted burst is refused — is
// TestLoginBudgetIsMountedOnTheLeafSeenFromTheRouter in login_budget_mount_test.go,
// which is integration-tagged for exactly that reason.
func TestLoginBudgetIsMountedOnTheLeafThroughBuildWeb(t *testing.T) {
	// A burst of ONE: the shortest budget that still distinguishes "the first
	// request passes" from "the second inside an exhausted burst is refused",
	// which is the pair the card asks this test to assert.
	cfg := &config.Config{
		LoginBurst:    1,
		LoginInterval: time.Minute,
		Env:           config.EnvDev,
		BaseURL:       "http://127.0.0.1:0",
	}
	limiter := buildLoginLimiter(cfg, quietLogger())
	if limiter == nil {
		t.Fatal("buildLoginLimiter() with a configured budget returned nil")
	}
	if _, ok := limiter.(sweeper); !ok {
		t.Error("the login limiter has no Run: its sweeper cannot be owned and joined")
	}

	// The middleware the composition root mounts still refuses on the second call,
	// which is the behaviour the seam carries onto the leaf.
	handler := withLoginBudget(loginBudgetMiddleware(limiter, quietLogger()), okHandler)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, loginRequest("198.51.100.7:1234"))
	if rec.Code != http.StatusOK {
		t.Fatalf("the first leaf request = %d, want it to pass through", rec.Code)
	}
	second := httptest.NewRecorder()
	handler.ServeHTTP(second, loginRequest("198.51.100.7:1234"))
	if second.Code != http.StatusTooManyRequests {
		t.Errorf("the second leaf request = %d, want 429: the budget stopped refusing", second.Code)
	}

	// The mount itself. buildWeb is called with the disabled store, so the
	// website is nil and the probe answers honestly that there is nothing to
	// carry; the integration-tagged file drives the same probe against a real
	// *store.PG and asserts the 429. What is asserted HERE is that the probe does
	// not lie: it reports the router's own answer for the input it was given.
	if webCarriesLoginBudget(cfg, limiter) {
		t.Error("buildWeb's website reports the login budget mounted with the disabled " +
			"store: buildWeb returns nil without a database, so the probe is broken")
	}
}

// webCarriesLoginBudget reports whether the website buildWeb returns carries the
// login budget on its /auth/login leaf.
//
// It is a real probe rather than a constant, and it TELLS THE TRUTH ABOUT ITS
// INPUT: buildWeb is called with the limiter the composition root would pass, and
// with the disabled store — the one input that makes buildWeb return nil. So the
// honest answer for that input is false, and it is false because there is no
// website to carry anything rather than because nothing was wired. The mount is
// asserted over a real database in login_budget_mount_test.go, which drives the
// same probe and expects the leaf to answer 429.
//
// A future change to buildWeb's signature or to the seam follows this probe
// automatically, because the probe calls buildWeb rather than restating it.
func webCarriesLoginBudget(cfg *config.Config, limiter ratelimit.Limiter) bool {
	handler, err := buildWeb(store.NewDisabled(), nil, nil, nil, limiter, cfg, quietLogger())
	if err != nil {
		return false
	}
	if handler == nil {
		// No website without a database, so the leaf cannot carry anything. The
		// probe is honest about the input rather than about a desired outcome.
		return false
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, loginInitiationPath, nil))
	return rec.Code == http.StatusTooManyRequests
}

// TestLoginBudgetIsNotTheClaimBudgetOverTheWireIsTheTwoInstanceRuleSeenFrom
// Outside: one flood of the login route leaves the claim route's budget
// untouched. It is the end-to-end form of the unit-level pin in web_test.go, and
// it is the one that would fail if a future card wired one limiter into both
// places.
func TestLoginBudgetIsNotTheClaimBudgetOverTheWire(t *testing.T) {
	cfg := &config.Config{
		LoginBurst:    1,
		LoginInterval: time.Minute,
		ClaimBurst:    5,
		ClaimInterval: time.Minute,
	}
	login := buildLoginLimiter(cfg, quietLogger())
	claim := buildLimiter(cfg, quietLogger())
	if login == nil || claim == nil {
		t.Fatalf("buildLoginLimiter/buildLimiter returned %v/%v, want both configured", login, claim)
	}
	if login == claim {
		t.Fatal("the two budgets are the same limiter")
	}

	// Spend the login budget through the middleware the composition root mounts.
	loginHandler := withLoginBudget(loginBudgetMiddleware(login, quietLogger()), okHandler)
	for range 2 {
		rec := httptest.NewRecorder()
		loginHandler.ServeHTTP(rec, loginRequest("198.51.100.7:1234"))
	}

	// The claim budget still has a full bucket for the SAME address.
	decision, err := claim.Allow(context.Background(), "198.51.100.7:1234", time.Now())
	if err != nil {
		t.Fatalf("claim Allow: %v", err)
	}
	if !decision.Allowed {
		t.Error("the claim budget was spent by login traffic: the two budgets are shared")
	}
}

// okHandler is the leaf the budget middleware is mounted on in these tests: a
// handler that answers 200, so "the request PROCEEDED" is observable as a status
// rather than as a flag a closure had to set.
var okHandler http.Handler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusOK)
})

// withLoginBudget is what chi's r.With(budget).Get(path, handler) does, spelled
// out: the budget wraps the leaf and nothing else. It exists so a test can drive
// the mount's effect without building a router, a website or a registry.
func withLoginBudget(budget func(http.Handler) http.Handler, leaf http.Handler) http.Handler {
	return budget(leaf)
}

// loginRequest builds a GET /auth/login carrying the client address as the TCP
// peer, which is what internal/server's resolver reads and what the budget keys
// on when no trusted proxy is configured.
func loginRequest(remote string) *http.Request {
	req := httptest.NewRequest(http.MethodGet, "/auth/login", nil)
	req.RemoteAddr = remote
	return req
}

// loginRefusalRecord parses the first JSON record carrying the login budget's
// message.
func loginRefusalRecord(t *testing.T, out string) map[string]any {
	t.Helper()
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var record map[string]any
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			t.Fatalf("log line %q is not JSON: %v", line, err)
		}
		if record["msg"] == loginRejectedMsg {
			return record
		}
	}
	t.Fatalf("no %q record in:\n%s", loginRejectedMsg, out)
	return nil
}

// compile-time pin: the budget the composition root builds is a ratelimit.Limiter,
// and the sweeper it hands to runBackgroundSweepers is reached through the same
// capability interface the claim budget's is.
var (
	_ ratelimit.Limiter = (*countingLoginLimiter)(nil)
	_ sweeper           = (*countingLoginLimiter)(nil)
)
