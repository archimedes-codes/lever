// The claim budget's MOUNTING: which routes it reaches and which it must never
// reach.
//
// Split out of claim_budget_test.go, which crossed AGENTS.md's 600-line tripwire
// while the client-address resolver was landing. The seam is the one that file's
// own header already named — "the claim attempt budget's rendering, mounting and
// pass-through tests: … and what it must NOT do to the routes beside it" — so
// this is the mounting half, and claim_budget_test.go keeps the rendering, the
// pass-through arms and the flood.
//
// Nothing moved across the package boundary and no test changed: both files are
// in package server and share fakeLimiter, postClaim and the rest of the harness.
package server

import (
	"net/http"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/ratelimit"
)

// TestClaimBudgetNeverTouchesTheMintRoute is the claim-route-only pin, and the
// one that fails if the middleware is mounted on the /v1/pairing Route or Group
// instead of the leaf.
//
// Spending a client's claim budget on a route that is not the claim is
// self-inflicted denial of service: an attacker could exhaust every address's
// budget without ever reaching the claim.
//
// THE ROUTE MOVED, AND THE PIN'S POINT SURVIVES IT UNCHANGED. POST
// /v1/pairing/code used to answer 501 as a seam; the website card moved the
// mint route out of /v1 — its real handler lives in internal/web behind
// RequireHumanSession — so the route now answers the router's 404 here. What
// the test exists to prove is untouched: the claim budget is mounted on the
// claim LEAF and nowhere else, so a request to ANY other path in the pairing
// group spends nothing of the client's budget. That is why fake.calls == 0
// stays exactly as it was — it is the test's actual point — and only the status
// and the reason comment changed.
//
// A sibling of, not a duplicate of, TestPairingCodeRouteIsStillNotImplemented
// and TestSeamRoutesReportNotImplementedNotNotFound, both of which run with NO
// limiter wired.
func TestClaimBudgetNeverTouchesTheMintRoute(t *testing.T) {
	deps := testDeps()
	fake := &fakeLimiter{decision: ratelimit.Decision{RetryAfter: 60 * time.Second}}
	deps.Limiter = fake
	srv, _, _ := newPairingServerWithDeps(t, nil, deps, testConfig())

	rec := serve(srv, http.MethodPost, "/v1/pairing/code")

	if rec.Code != http.StatusNotFound {
		t.Errorf("POST /v1/pairing/code with the budget exhausted = %d, want 404: the "+
			"mint route moved out of /v1 and must not carry the claim budget (body %q)",
			rec.Code, rec.Body.String())
	}
	if fake.calls != 0 {
		t.Errorf("the limiter was asked %d times by the mint route, want 0", fake.calls)
	}
}

// TestHealthzIsNeverRateLimited guards the buildMiddlewareChain-gains-nothing
// rule: /healthz and /readyz are outside every limit, because an operator must be
// able to ask "is it up" when the answer is "no". A budget accidentally mounted on
// the global chain would make the health check itself refusably rate limited.
//
// THE TWO MONITORING ROUTES ARE PINNED TOGETHER BECAUSE THEY SHARE ONE PROPERTY
// AND NOT ONE STATUS. /healthz may never fail; /readyz may answer 503 for a store
// that will not answer. So this test asserts the ABSENCE OF Retry-After on both
// rather than the absence of a 503 on /readyz: a 503 from the store is the
// endpoint telling the truth about the database, which is not a refusal by a
// limit, and pinning it away would either break the readiness contract or force
// the handler to lie. What must never happen is a limit speaking on either route.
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

	// /readyz under the same refusals. The status arm is the load-bearing one and
	// the header arm is the refinement, which is the reverse of how the comment
	// here used to read ("the only assertion this half makes is the one the
	// property is about: no Retry-After").
	//
	// A limit's refusal is a 429 — that is what claimBudget answers and what
	// cmd/lever's login budget answers too — so the {200, 503} arm below already
	// excludes every status a limit can choose, INCLUDING a refusal that carries no
	// wait. respondRetryAfter and writeRetryAfter both OMIT Retry-After at zero, so
	// a zero-delay refusal is invisible to the header check and only the status
	// arm can see it. The header arm still earns its place: it catches a refusal
	// that DOES carry a wait, which is the case where a limit spoke and said when
	// to come back. Mounting s.claimBudget on /readyz reddens this test, via the
	// status arm, and that is the property.
	//
	// The 503 that arrives here is the disabled store telling the truth about the
	// database, which is not a refusal by a limit, and pinning it away would either
	// break the readiness contract or force the handler to lie.
	ready := serve(srv, http.MethodGet, "/readyz")
	if got := ready.Result().Header.Get("Retry-After"); got != "" {
		t.Errorf("GET /readyz answered Retry-After %q; a readiness probe that gets "+
			"refused cannot see the outage it was watching for (body %q)",
			got, ready.Body.String())
	}
	if ready.Code != http.StatusServiceUnavailable && ready.Code != http.StatusOK {
		t.Errorf("GET /readyz while the claim route is being refused = %d, want 200 or 503 "+
			"(the store's answer), never 429 or any other status a limit chose (body %q)",
			ready.Code, ready.Body.String())
	}
}
