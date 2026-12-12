// Rendering the attempt budget's decision as a response.
//
// This is the one middleware in internal/server mounted on ONE route, which is
// why it is a file of its own rather than another link in buildMiddlewareChain:
// that chain is the stack every request runs through, and /healthz must never be
// rate limited. The policy is internal/ratelimit's; this file only renders its
// Decision and logs the refusal, which is the split ARCHITECTURE.md's owner table
// draws and the design's Boundaries table states ("internal/ratelimit … never
// writes a response", "internal/server … bucket arithmetic: does not own").
package server

import (
	"net/http"
	"time"
)

// maxRetryAfter caps the Retry-After lever is willing to promise. Anything longer
// is OMITTED rather than clamped to it.
//
// The guard is defensive: ratelimit.Limiter's fixed mapping cannot produce
// rate.InfDuration (DelayFrom returns it only when the reservation is not ok,
// which is impossible for n = 1), but a cap three characters wide costs nothing
// and a future caller may not look the same.
const maxRetryAfter = 600 * time.Second

// The audit record's fixed vocabulary: one message, five reasons and one route.
// They are constants rather than string literals at five call sites so the wire,
// the log and a test reading either cannot drift apart.
const (
	claimRejectedMsg = "claim rejected"

	// claimRejectedOverBudget is the middleware's 429: the address has spent
	// its attempt budget.
	claimRejectedOverBudget = "over_budget"
	// claimRejectedBadRequest is both 400 arms — an unparseable body and an
	// empty code.
	claimRejectedBadRequest = "bad_request"
	// claimRejectedConsumed is the 409: a code claimed before, which is a
	// replay rather than a dead code.
	claimRejectedConsumed = "code_consumed"
	// claimRejectedUnusable is the 410: expired, unlabelled, or never
	// inserted, collapsed into one answer on purpose.
	claimRejectedUnusable = "code_unusable"
	// claimRejectedInternal is the 500 arm, and is where a claim-path deadline
	// expiry lands. A deadline is not a status the API has ever carried, so it
	// is distinguished by the reason rather than by inventing one.
	claimRejectedInternal = "internal"
)

// claimRoute is the route field of every claim-rejected record.
//
// A constant, and deliberately NOT chi.RouteContext(r.Context()).RoutePattern() —
// which chi v5.2.3 does export and which this package's request logger already
// calls on every request. The constant wins because this middleware mounts on
// this route and no other: the mount site is then pinned at compile time and
// cannot drift without an edit review sees, whereas the lookup returns the same
// value and adds a runtime dependency on chi's routing internals for no gain.
const claimRoute = "POST /v1/pairing/claim"

// claimBudget bounds POST /v1/pairing/claim's attempt rate for one client
// address, and is mounted on that leaf and nowhere else.
//
// What it bounds is the RESOURCE cost of a claim — a transaction and two round
// trips against a pool with MaxConns: 10 — and it produces the audit record that
// makes a scanning script visible. It does not protect against guessing a code:
// pairing codes are 256 bits, so guessing is dead at every constructible rate.
//
// Its key is the client address ClientIPFrom resolved, which is the TCP peer
// unless an operator has configured a trusted proxy in LEVER_TRUSTED_PROXIES.
// With no allowlist — the default — an X-Forwarded-For header cannot rename it,
// so the budget cannot be evaded by sending one. Behind a configured proxy the
// key is the rightmost untrusted entry of the chain, which is the address that
// proxy connected from; see clientip.go for the walk and for why it runs
// right-to-left.
//
// A nil Deps.Limiter is a configuration answer and returns next untouched, so a
// deployment with no budget pays nothing on this route.
func (s *Server) claimBudget(next http.Handler) http.Handler {
	// No limiter is a configuration answer, not a missing dependency: the claim
	// route simply carries no budget. Return next itself — the one place this
	// middleware is free of a branch on every request.
	if s.deps.Limiter == nil {
		return next
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// ONE call to the limiter per request, and it is Allow — never Sweep.
		// Eviction of idle per-address entries is ratelimit.Memory.Run's job,
		// and cmd/lever owns that goroutine and joins it. Sweeping here would
		// put an O(live addresses) map pass on the hot path of the one /v1
		// route an unauthenticated client can reach with no session and no
		// device token, which is the opposite of what an abuse budget
		// is for. TestClaimBudgetNeverSweeps pins this.
		decision, err := s.deps.Limiter.Allow(r.Context(), ClientIPFrom(r.Context()), time.Now())
		if err != nil {
			// Fail OPEN. A limiter that cannot decide must not deny a
			// legitimate client the credential it is pairing with; the
			// alternative is a budget bug that turns into an outage on the one
			// route that has no other way in. The failure is logged so it is
			// visible rather than silent, and it is Error because nothing here
			// is client-driven: the client did not ask for this.
			s.logger.Error("claim: attempt budget unavailable", "error", err)
			next.ServeHTTP(w, r)
			return
		}
		if decision.Allowed {
			next.ServeHTTP(w, r)
			return
		}

		// The record BEFORE the response: see claimRejected's doc comment.
		s.claimRejected(r, claimRejectedOverBudget, http.StatusTooManyRequests)

		// Header first, response second. respondRetryAfter omits the header
		// when the delay is zero, negative, or past maxRetryAfter;
		// TestClaimBudgetOmitsTheRetryAfterOfZero pins the zero case.
		respondRetryAfter(w, decision.RetryAfter)
		respondError(w, http.StatusTooManyRequests, claimTooManyRequestsMessage)
	})
}

// claimRejected writes the ONE audit record every rejected claim produces: 400,
// 409, 410 and 500 from the handler's arms, and 429 from the middleware above.
//
// The ownership is split because the arms are: the 400 arms answer from
// inside handlePairingClaim after decoding, so no middleware can see them, and
// the 429 is decided outside the handler, so the handler cannot see it. One
// helper is what keeps the five fields identical across both halves.
//
// The 500 arm is in the list because it always was in the vocabulary, and it was
// the one that never called this until the review that added it. claimRejectedInternal
// is declared and documented as "the 500 arm, and is where a claim-path deadline
// expiry lands", so a rejection there produced no record at all and a deadline
// expiry -- the one failure mode the attempt budget itself introduces -- could not
// be found by the level=warn search this record exists for. A reason constant with
// no emitter is a worse shape than no constant: it reads as coverage.
//
// It writes to the logger and NOTHING else. It must never touch w: a second
// WriteHeader is what ships a 429 with no Retry-After, and a helper that answered
// would make every status test in the package a coin flip.
//
// It carries no code and no HASH of the code. A pairing code is 256 bits and
// single-use, so its hash identifies nothing an operator can act on — GitHub's
// hashed_token works because its codes are long-lived revocable tokens — and
// putting one here would be a second copy of a secret-shaped value in a log
// AGENTS.md says never holds one. No user_id either: it is "" (ADR 0001), and an
// empty field is worse than an absent one. No counter field: OWASP's records key
// on an account, and there is none.
//
// Written BEFORE the request record, which requestLogger writes after
// next.ServeHTTP returns. Tests find this record with the "reason" key, which is
// unique to it; "status", "remote" and "request_id" are on both records.
//
// Warn, not Error and not Debug. An attacker drives Error at will and would
// train operators to ignore ERROR; Debug is invisible in production, because the
// default LEVER_LOG_LEVEL is info and "every rejection is logged" would then be
// true only for an operator who knows to raise it. The handler's separate
// Error-level record for an unreadable body stays at Error: that one is one
// record per request and maxClaimBodyBytes bounds what it can carry.
func (s *Server) claimRejected(r *http.Request, reason string, status int) {
	s.logger.Warn(claimRejectedMsg,
		"reason", reason,
		"status", status,
		// The constant claimRoute: see its doc comment for why it is not a
		// RoutePattern() lookup.
		"route", claimRoute,
		// The address the budget keyed on, read from the same context the
		// Allow call above used, so the record and the bucket cannot disagree.
		// It is not r.RemoteAddr: the two differ whenever a trusted proxy is
		// configured, and this record has to name the address the budget acted
		// on rather than the connection's own.
		//
		// The field keeps the name "remote" for the reason requestLogger states
		// where it writes the same field: it is a wire contract two tests pin and
		// README.md documents, while CONTEXT.md's ban is on "remote IP" as a
		// TERM in prose and identifiers.
		"remote", ClientIPFrom(r.Context()),
		"request_id", RequestIDFrom(r.Context()),
	)
}
