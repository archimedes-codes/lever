// The claim attempt budget's rendering, mounting and pass-through tests: what
// internal/server does with a ratelimit.Decision, and what it must NOT do to
// the routes beside it.
//
// It is claim_budget.go's mirror (AGENTS.md — "tests mirror their production
// file"), and it is the one name for the end-to-end abuse tests: every flood,
// budget and pass-through test lives here rather than in a second file holding
// the other half of one subject.
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/config"
	"github.com/archimedes-codes/lever/internal/ratelimit"
)

// fakeLimiter is the Limiter the 429 renderer is driven with. It is a double on
// purpose: ratelimit.New's bucket CONSUMES on Allow, so a fake that handed out a
// fixed Decision would refuse the second of two requests and every test here
// would be about the bucket rather than the rendering. Task 1's own tests cover
// the arithmetic.
//
// allowFor is the flood's shape: the first allowFor calls are allowed and every
// call after is refused with refusedRetryAfter. A single fixed decision cannot
// express "the budget is spent", which is what the flood has to prove.
type fakeLimiter struct {
	decision ratelimit.Decision
	err      error
	// allowFor, when non-zero, allows that many calls and refuses the rest.
	allowFor int
	// refusedRetryAfter is the wait a refusal carries once allowFor is spent.
	refusedRetryAfter time.Duration

	calls  int
	keys   []string
	nows   []time.Time
	sweeps int
}

// Allow records the key and the clock it was asked about, then answers the
// decision this double was built with.
func (f *fakeLimiter) Allow(_ context.Context, key string, now time.Time) (ratelimit.Decision, error) {
	f.calls++
	f.keys = append(f.keys, key)
	f.nows = append(f.nows, now)
	if f.err != nil {
		return ratelimit.Decision{}, f.err
	}
	if f.allowFor != 0 && f.calls > f.allowFor {
		return ratelimit.Decision{RetryAfter: f.refusedRetryAfter}, nil
	}
	return f.decision, nil
}

// Sweep exists because ratelimit.Limiter declares it, NOT because anything in
// internal/server calls it: the request path never sweeps and
// TestClaimBudgetNeverSweeps proves that. It counts rather than returning a bare
// zero so the assertion has something to read. Do NOT wire it into claimBudget.
func (f *fakeLimiter) Sweep(time.Time) int { f.sweeps++; return 0 }

// postClaim drives one claim request through srv.Router(), which is the only way
// to reach the claim-route middleware at all: a test that called
// handlePairingClaim directly would skip the budget entirely.
func postClaim(srv *Server, body string, headers map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/v1/pairing/claim", strings.NewReader(body))
	for name, value := range headers {
		req.Header.Set(name, value)
	}
	rec := httptest.NewRecorder()
	srv.Router().ServeHTTP(rec, req)
	return rec
}

// decodeErrorBody asserts the response is the package's one JSON error shape and
// returns its message.
func decodeErrorBody(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()

	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("body %q is not JSON: %v", rec.Body.String(), err)
	}
	if len(body) != 1 {
		t.Errorf("body %q carries %d keys %v, want exactly one (error)",
			rec.Body.String(), len(body), body)
	}
	msg, _ := body["error"].(string)
	return msg
}

// refuseWith drives one refusal and checks the two things every refusal shares:
// the JSON 429 carrying the budget's message, and a Retry-After of want ("") when
// the header must be absent.
//
// It exists so the five Retry-After cases below stay about their arithmetic
// instead of repeating the same four assertions, and so the header is read off
// rec.Result() — the recorder's own Header is the same map, but reading through
// Result() is what makes "the header survived WriteHeader" the thing being read.
func refuseWith(t *testing.T, retryAfter time.Duration, want string) {
	t.Helper()

	deps := testDeps()
	deps.Limiter = &fakeLimiter{decision: ratelimit.Decision{RetryAfter: retryAfter}}
	srv, _, _ := newPairingServerWithDeps(t, nil, deps, testConfig())

	rec := postClaim(srv, claimBody, nil)

	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("an over-budget claim = %d, want 429 (body %q)", rec.Code, rec.Body.String())
	}
	if got := rec.Result().Header.Get("Retry-After"); got != want {
		t.Errorf("Retry-After = %q, want %q", got, want)
	}
	if got := decodeErrorBody(t, rec); got != claimTooManyRequestsMessage {
		t.Errorf("error message = %q, want %q", got, claimTooManyRequestsMessage)
	}
}

// TestClaimBudgetRendersARetryAfterInTheFuture pins the whole refusal: a JSON
// 429, and a Retry-After the client can act on.
//
// The header assertion is the load-bearing half. respondJSON writes the status
// from inside respondError, so a Retry-After set AFTER it is dropped and Go logs
// "superfluous WriteHeader call" — and a test that read only rec.Code would pass
// with no header at all. This one reads rec.Result().Header.
func TestClaimBudgetRendersARetryAfterInTheFuture(t *testing.T) {
	deps := testDeps()
	deps.Limiter = &fakeLimiter{decision: ratelimit.Decision{RetryAfter: 90 * time.Second}}
	srv, _, _ := newPairingServerWithDeps(t, nil, deps, testConfig())

	rec := postClaim(srv, claimBody, nil)

	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("an over-budget claim = %d, want 429 (body %q)", rec.Code, rec.Body.String())
	}
	if got := rec.Result().Header.Get("Retry-After"); got != "90" {
		t.Errorf("Retry-After = %q, want %q: the header must be set before respondError writes the status",
			got, "90")
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("Content-Type = %q, want the package's JSON type", ct)
	}
	if got := decodeErrorBody(t, rec); got != claimTooManyRequestsMessage {
		t.Errorf("error message = %q, want %q", got, claimTooManyRequestsMessage)
	}
}

// TestClaimBudgetRoundsTheRetryAfterUp pins the arithmetic direction: a partial
// second is rounded UP, so a client that honours the header never retries before
// the budget allows it.
func TestClaimBudgetRoundsTheRetryAfterUp(t *testing.T) {
	// Rounding down would tell a client to retry before the budget allows it.
	refuseWith(t, 1500*time.Millisecond, "2")
}

// TestClaimBudgetOmitsTheRetryAfterPastTheCap pins the over-cap behaviour: the
// header is OMITTED, not clamped to 600.
//
// The value is a defensive test rather than a reachable path: Decision.RetryAfter
// is Rate.Reservation.DelayFrom(now), which returns rate.InfDuration only when
// the reservation is not ok, and ok is unconditionally true for n = 1. A header
// promising 9223372036 seconds is not a number any client can honour, and
// clamping it would promise a retry the budget has not allowed yet.
func TestClaimBudgetOmitsTheRetryAfterPastTheCap(t *testing.T) {
	// Omitted, NOT clamped to maxRetryAfter: a clamped header would promise
	// a retry the budget has not allowed yet.
	refuseWith(t, 700*time.Second, "")
}

// TestClaimBudgetOmitsTheRetryAfterForInfDuration is the overflow guard's pin:
// rate.InfDuration is time.Duration(math.MaxInt64), and converting it with
// int(d.Seconds()) overflows. The seconds arithmetic divides instead.
//
// It is a test of respondRetryAfter's GUARD, not of the limiter: under Task 1's
// fixed mapping RetryAfter can never be InfDuration (DelayFrom returns it only
// when the reservation is not ok, and ok is unconditionally true for n = 1). What
// is pinned is that the guard survives a hand-built Decision.
func TestClaimBudgetOmitsTheRetryAfterForInfDuration(t *testing.T) {
	refuseWith(t, time.Duration(math.MaxInt64), "")
}

// TestClaimBudgetOmitsTheRetryAfterOfZero pins the other guard: a refused claim is
// never told to retry IMMEDIATELY, on the one route whose whole job is not to.
//
// The header is ABSENT, never "0" — respondRetryAfter returns early on a delay
// that is zero or negative. Assert absence; do not "fix" the implementation to
// emit "0".
func TestClaimBudgetOmitsTheRetryAfterOfZero(t *testing.T) {
	deps := testDeps()
	deps.Limiter = &fakeLimiter{decision: ratelimit.Decision{Allowed: false}}
	srv, _, _ := newPairingServerWithDeps(t, nil, deps, testConfig())

	rec := postClaim(srv, claimBody, nil)

	if got := rec.Result().Header.Get("Retry-After"); got != "" {
		t.Errorf("Retry-After = %q for a zero delay, want it absent: \"0\" is an "+
			"instruction to retry immediately", got)
	}
	if rec.Code != http.StatusTooManyRequests {
		t.Errorf("status = %d, want 429", rec.Code)
	}
}

// TestClaimBudgetPassesThroughWhenAllowed pins the happy path: the middleware
// asks, is told yes, and the claim proceeds all the way to 201.
func TestClaimBudgetPassesThroughWhenAllowed(t *testing.T) {
	deps := testDeps()
	fake := &fakeLimiter{decision: ratelimit.Decision{Allowed: true}}
	deps.Limiter = fake
	srv, _, _ := newPairingServerWithDeps(t, nil, deps, testConfig())

	rec := postClaim(srv, claimBody, nil)

	if rec.Code != http.StatusCreated {
		t.Fatalf("an allowed claim = %d, want 201 (body %q)", rec.Code, rec.Body.String())
	}
	if fake.calls != 1 {
		t.Errorf("the limiter was asked %d times, want exactly 1", fake.calls)
	}
}

// TestClaimBudgetPassesThroughWhenTheLimiterErrors pins the fail-open rule: a
// limiter that cannot decide must not deny a legitimate client the credential it
// is pairing with. The alternative is a budget bug that becomes an outage on the
// one route that has no other way in.
//
// Fail open does not mean fail silent: the failure is logged at Error, and
// nothing here is client-driven — the client did not ask for this.
func TestClaimBudgetPassesThroughWhenTheLimiterErrors(t *testing.T) {
	deps := testDeps()
	deps.Limiter = &fakeLimiter{err: errors.New("ratelimit: unavailable")}
	srv, buf, _ := newPairingServerWithDeps(t, nil, deps, testConfig())

	rec := postClaim(srv, claimBody, nil)

	if rec.Code != http.StatusCreated {
		t.Fatalf("a limiter error = %d, want 201: the budget must fail OPEN (body %q)",
			rec.Code, rec.Body.String())
	}
	if !strings.Contains(buf.String(), "claim: attempt budget unavailable") {
		t.Errorf("the limiter's failure was not logged, so a budget outage is invisible: %s",
			buf.String())
	}
}

// TestClaimBudgetIsIdentityWithoutALimiter is the contrast pin: the nil Deps
// field, not an exhausted bucket, is what disables the gate.
//
// testDeps() carries no Limiter, and keeping it that way is load-bearing — it is
// what TestRouterServesAllRegisteredGroups' claim -> 503 row and cmd/lever's
// real-socket 503 pin depend on.
//
// The implementation returns next itself when the limiter is nil, but that is not
// asserted here: pinning the identity would freeze an optimisation nobody asked
// for. What is pinned is the behaviour on both sides.
func TestClaimBudgetIsIdentityWithoutALimiter(t *testing.T) {
	t.Run("no limiter", func(t *testing.T) {
		deps := testDeps()
		srv, buf, _ := newPairingServerWithDeps(t, nil, deps, testConfig())

		for i := range 2 {
			rec := postClaim(srv, claimBody, nil)
			if rec.Code != http.StatusCreated {
				t.Fatalf("claim %d with no limiter = %d, want 201 (body %q)",
					i+1, rec.Code, rec.Body.String())
			}
		}
		if strings.Contains(buf.String(), `"reason"`) {
			t.Errorf("a deployment with no budget wrote a rejection record: %s", buf.String())
		}
	})

	t.Run("a real budget that has run out", func(t *testing.T) {
		deps := testDeps()
		// A real ratelimit.Limiter rather than a double, so this is the wiring
		// end to end: an address that has been knocking until its bucket is
		// empty. ratelimit.New's arithmetic is Task 1's to test; what is pinned
		// here is that a spent bucket produces the refusal, and that the nil
		// FIELD above — not this — is what disabled the gate.
		//
		// The wait is one hour, so the refusal is over maxRetryAfter and
		// respondRetryAfter OMITS the header rather than promising a retry the
		// budget has not allowed. TestClaimBudgetOmitsTheRetryAfterPastTheCap
		// pins that rule from the other side.
		deps.Limiter = newBudgetLimiter(5, time.Hour)
		srv, _, _ := newPairingServerWithDeps(t, nil, deps, testConfig())

		var refused bool
		for range 6 {
			rec := postClaim(srv, claimBody, nil)
			switch rec.Code {
			case http.StatusCreated:
			case http.StatusTooManyRequests:
				refused = true
				if got := rec.Result().Header.Get("Retry-After"); got != "" {
					t.Errorf("Retry-After = %q for a wait past maxRetryAfter, want it omitted", got)
				}
			default:
				t.Fatalf("claim answered %d, want 201 or 429 (body %q)", rec.Code, rec.Body.String())
			}
		}
		if !refused {
			t.Error("a real budget with a burst of 5 allowed six claims and never refused one")
		}
	})
}

// TestClaimBudgetAsksTheLimiterForTheClientAddressAndNow pins the two arguments:
// the key is the address RealIP resolved (post-middleware, bare — chi's RealIP
// replaces RemoteAddr with the parsed IP and no port), and the clock is the
// caller's, because ratelimit.Limiter.Allow takes now explicitly.
//
// The proxy header is what proves the first half: httptest.NewRequest sets
// RemoteAddr to 192.0.2.1:1234, and RealIP replaces it with the leftmost
// X-Forwarded-For. Until the proxy-trust card lands that value is
// attacker-renameable, which is why the record says what it says.
func TestClaimBudgetAsksTheLimiterForTheClientAddressAndNow(t *testing.T) {
	deps := testDeps()
	fake := &fakeLimiter{decision: ratelimit.Decision{Allowed: true}}
	deps.Limiter = fake
	srv, _, _ := newPairingServerWithDeps(t, nil, deps, testConfig())

	before := time.Now()
	postClaim(srv, claimBody, map[string]string{"X-Forwarded-For": "203.0.113.9"})
	postClaim(srv, claimBody, nil)
	after := time.Now()

	if len(fake.keys) != 2 {
		t.Fatalf("the limiter was asked %d times, want 2", len(fake.keys))
	}
	if got, want := fake.keys[0], "203.0.113.9"; got != want {
		t.Errorf("key from X-Forwarded-For = %q, want %q (post-RealIP, with no port)", got, want)
	}
	if got, want := fake.keys[1], "192.0.2.1:1234"; got != want {
		t.Errorf("key with no proxy header = %q, want httptest's RemoteAddr %q", got, want)
	}
	for i, now := range fake.nows {
		if now.Before(before.Add(-time.Second)) || now.After(after.Add(time.Second)) {
			t.Errorf("nows[%d] = %v is outside the request window [%v, %v]", i, now, before, after)
		}
	}
}

// TestClaimBudgetNeverSweeps is the boundary pin: internal/server makes ONE call
// to the limiter per request and it is Allow.
//
// A per-request Sweep(now) is an O(live addresses) map pass on the hot path of
// lever's only unauthenticated route, which is the opposite of what an abuse
// budget is for. Eviction belongs to ratelimit.Memory.Run, and cmd/lever owns
// that goroutine and joins it. Do not re-add a per-request sweep to make an older
// test pass.
func TestClaimBudgetNeverSweeps(t *testing.T) {
	deps := testDeps()
	fake := &fakeLimiter{
		decision:          ratelimit.Decision{Allowed: true},
		allowFor:          2,
		refusedRetryAfter: 30 * time.Second,
	}
	deps.Limiter = fake
	srv, _, _ := newPairingServerWithDeps(t, nil, deps, testConfig())

	for range 3 {
		postClaim(srv, claimBody, nil)
	}

	if fake.sweeps != 0 {
		t.Errorf("internal/server called Sweep %d times; the request path must never sweep", fake.sweeps)
	}
	if fake.calls != 3 {
		t.Errorf("the limiter was asked %d times, want 3 (one Allow per request)", fake.calls)
	}
}

// TestClaimBudgetNeverTouchesTheMintRoute is the claim-route-only pin, and the
// one that fails if the middleware is mounted on the /v1/pairing Route or Group
// instead of the leaf.
//
// Spending a client's claim budget on a route that answers 501 is self-inflicted
// denial of service: the mint seam is unauthenticated and unimplemented, so an
// attacker could exhaust every address's budget without ever reaching the claim.
//
// A sibling of, not a duplicate of, TestPairingCodeRouteIsStillNotImplemented and
// TestSeamRoutesReportNotImplementedNotNotFound, both of which run with NO
// limiter wired.
func TestClaimBudgetNeverTouchesTheMintRoute(t *testing.T) {
	deps := testDeps()
	fake := &fakeLimiter{decision: ratelimit.Decision{RetryAfter: 60 * time.Second}}
	deps.Limiter = fake
	srv, _, _ := newPairingServerWithDeps(t, nil, deps, testConfig())

	rec := serve(srv, http.MethodPost, "/v1/pairing/code")

	if rec.Code != http.StatusNotImplemented {
		t.Errorf("POST /v1/pairing/code with the budget exhausted = %d, want 501: the "+
			"mint route must not carry the claim budget (body %q)", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "not implemented") {
		t.Errorf("body %q does not say the route is not implemented", rec.Body.String())
	}
	if fake.calls != 0 {
		t.Errorf("the limiter was asked %d times by the mint route, want 0", fake.calls)
	}
}

// TestHealthzIsNeverRateLimited guards the buildMiddlewareChain-gains-nothing
// rule: /healthz is outside every limit, because an operator must be able to ask
// "is it up" when the answer is "no". A budget accidentally mounted on the global
// chain would make the health check itself refusably rate limited.
func TestHealthzIsNeverRateLimited(t *testing.T) {
	deps := testDeps()
	fake := &fakeLimiter{
		decision:          ratelimit.Decision{RetryAfter: 60 * time.Second},
		allowFor:          0,
		refusedRetryAfter: 60 * time.Second,
	}
	deps.Limiter = fake
	srv, _, _ := newPairingServerWithDeps(t, nil, deps, testConfig())

	// Three claims on the claim route first, so the address is already being
	// refused by a mounted limiter when /healthz is probed. The double never
	// allows anything here, so this is three refusals rather than a spent budget:
	// what the mount point needs is a limiter that IS refusing, not one whose
	// bucket has run dry.
	for range 3 {
		postClaim(srv, claimBody, nil)
	}

	rec := serve(srv, http.MethodGet, "/healthz")

	if rec.Code != http.StatusOK {
		t.Errorf("GET /healthz while the claim route is being refused = %d, want 200 (body %q)",
			rec.Code, rec.Body.String())
	}
	if got := rec.Result().Header.Get("Retry-After"); got != "" {
		t.Errorf("GET /healthz answered Retry-After %q; nothing that can refuse a "+
			"request belongs on the health check", got)
	}
}

// newBudgetLimiter builds a REAL ratelimit.Limiter, and exactly one test uses it:
// the nil-versus-not contrast in TestClaimBudgetIsIdentityWithoutALimiter, where
// a spent bucket is what an address that has been knocking looks like. Every
// other test here drives fakeLimiter, because a real bucket's Allow() CONSUMES
// and a fixed decision would make the second of two requests a refusal.
func newBudgetLimiter(burst int, interval time.Duration) ratelimit.Limiter {
	return ratelimit.New(config.PairingBudget{Burst: burst, Interval: interval})
}

// newClaimFloodServer is the flood's server: a real pairing service over the fake
// store, a limiter that allows n claims and then refuses the rest, and the
// capturing logger the flood counts records in.
//
// newPairingServerWithDeps builds the logger and the buffer internally and hands
// the buffer back, so the flood keeps that buffer rather than building a second
// server whose log it cannot see.
func newClaimFloodServer(t *testing.T, n int, retryAfter time.Duration) (*Server, *bytes.Buffer, *fakePairingStore, *fakeLimiter) {
	t.Helper()

	fake := &fakeLimiter{
		decision:          ratelimit.Decision{Allowed: true},
		allowFor:          n,
		refusedRetryAfter: retryAfter,
	}
	deps := testDeps()
	deps.Limiter = fake
	srv, buf, store := newPairingServerWithDeps(t, nil, deps, testConfig())
	return srv, buf, store, fake
}

// TestClaimFloodIsRefusedAfterTheBudget is the end-to-end shape of the control:
// a script posting guessed codes is refused once the budget is spent, and the
// database is not touched again after that.
//
// SEQUENTIAL, on purpose. fakePairingStore.codes is an unlocked slice append, so
// driving it from several goroutines is a data race the test would be creating
// rather than catching; the concurrency pin belongs to internal/ratelimit's own
// -race test.
//
// The limiter is a double rather than ratelimit.New: a real bucket CONSUMES, so a
// test asserting an exact count would be asserting Task 1's arithmetic. What is
// under test here is this package's rendering, logging and pass-through.
func TestClaimFloodIsRefusedAfterTheBudget(t *testing.T) {
	const (
		budget = 5
		total  = 12
	)

	srv, _, store, _ := newClaimFloodServer(t, budget, 45*time.Second)

	var allowed, refused int
	for range total {
		if rec := postClaim(srv, claimBody, nil); rec.Code == http.StatusCreated {
			allowed++
		} else if rec.Code != http.StatusTooManyRequests {
			t.Fatalf("a flood request answered %d, want 201 or 429 (body %q)",
				rec.Code, rec.Body.String())
		} else {
			refused++
			if got := rec.Result().Header.Get("Retry-After"); got != "45" {
				t.Fatalf("Retry-After = %q, want %q", got, "45")
			}
		}
	}

	if allowed != budget {
		t.Errorf("%d claims were allowed, want the budget's %d", allowed, budget)
	}
	if refused != total-budget {
		t.Errorf("%d claims were refused, want %d", refused, total-budget)
	}
	// The handler was reached exactly `budget` times: the refused ones never got
	// near it, so the store never saw their hashes.
	if len(store.codes) != budget {
		t.Errorf("the store saw %d claim hashes, want %d: the database must not be touched "+
			"once the budget is spent", len(store.codes), budget)
	}
}

// TestClaimFloodLeavesOneAuditRecordPerRejection pins the audit half of the same
// flood: every refusal is recorded, and nothing else is recorded as one.
//
// Two records per refused claim is deliberate — the request record at INFO and
// this one at WARN — and that is what keeps a rejection findable by level=warn
// without changing the request record's nine-field contract. The distinct
// request_id per refusal is the pin that the record really is per-request rather
// than one record the middleware keeps re-writing.
func TestClaimFloodLeavesOneAuditRecordPerRejection(t *testing.T) {
	const (
		budget  = 5
		total   = 12
		refused = total - budget
	)

	srv, buf, _, _ := newClaimFloodServer(t, budget, 45*time.Second)

	for range total {
		postClaim(srv, claimBody, nil)
	}

	out := buf.String()
	seen := map[string]bool{}
	rejections := 0
	requests := 0
	warns := 0

	for _, record := range jsonRecords(t, out) {
		level, _ := record["level"].(string)
		if level == "WARN" {
			warns++
		}
		switch record["msg"] {
		case claimRejectedMsg:
			rejections++
			if got := record["reason"]; got != claimRejectedOverBudget {
				t.Errorf("reason = %v, want %q", got, claimRejectedOverBudget)
			}
			if got := int(record["status"].(float64)); got != http.StatusTooManyRequests {
				t.Errorf("status = %d, want 429", got)
			}
			id, _ := record["request_id"].(string)
			if seen[id] {
				t.Errorf("request_id %q was reused by two refusals, so the record is not "+
					"per-request", id)
			}
			seen[id] = true
		case "request":
			requests++
		}
	}

	if rejections != refused {
		t.Errorf("%d \"claim rejected\" records, want exactly %d:\n%s", rejections, refused, out)
	}
	// The nine-field INFO record is written for a refused claim too, so a
	// flood of `total` requests leaves `total` request records.
	if requests != total {
		t.Errorf("%d request records, want %d: a refused claim still produces the "+
			"request record\n%s", requests, total, out)
	}
	if warns != refused {
		t.Errorf("%d WARN records, want %d: no fifth Warn may be smuggled in by the "+
			"500 or 503 arms\n%s", warns, refused, out)
	}
}
