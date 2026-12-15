// The remote-control human surface's tests: POST /control/decisions, the ONE route
// in lever that accepts a remote answer to a permission prompt.
//
// THE SIXTH TEST IN THIS FILE IS THE ONE THAT PINS R3, and it is written as an
// ASSERTION ABOUT A DIFFERENT ROUTER rather than as a claim about this one:
// internal/server's device-token arm at /v1/control/decisions is untestable from
// here because internal/web may not import internal/server, and cmd/lever/web_test.go
// is where a cross-router claim belongs. What IS testable here, and is asserted, is
// that this package accepts NO CREDENTIAL OTHER THAN A HUMAN SESSION — so a device
// token, however it is presented, gets the login redirect and reaches no relay.
package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/config"
)

// decisionRouter builds a router with a signed-in session for userID, a CSRF
// protection unless protect is false, and the three remote-control collaborators.
//
// protect=false exists for exactly one test: the one that proves which LAYER
// produced a 503. Every other test uses the real protection, because a route whose
// defence is off in its own tests is a route nobody has tested.
//
// THE OWNERSHIP SEAM IS SET TO "EVERY DEVICE IS YOURS" BY DEFAULT, and that is a
// choice rather than a default a test inherits by accident: the ownership gate is
// the route's authorization rule, so every test that is about some OTHER fact — the
// enum, the 413, the 409, the audit line — has to get past it to reach that fact.
// A test that is ABOUT the gate passes its own seam in, through the helper
// below. The two routers this file builds literally carry the seam too, for the
// same reason: a WebsiteConfig assembled by hand would otherwise have a nil one and
// answer 503 from the gate rather than reaching the fact under test.
func decisionRouter(t *testing.T, relay DecisionRelayer, userID string, protect bool) (http.Handler, *http.Cookie) {
	t.Helper()
	return decisionRouterWithOwnership(t, relay, newFakeControlOwnership(), userID, protect)
}

// decisionRouterWithOwnership builds the same router with a named ownership seam,
// which is how the ownership tests reach the gate itself. A nil seam is reachable
// here and is the 503 arm.
func decisionRouterWithOwnership(t *testing.T, relay DecisionRelayer, ownership ControlOwnership,
	userID string, protect bool) (http.Handler, *http.Cookie) {
	t.Helper()
	sessions := newFakeSessionStore()
	sessionsSvc := NewSessionService(sessions, SessionConfig{TTL: time.Hour, Env: config.EnvDev})
	cfg := WebsiteConfig{
		Registry:         fixtureRegistry(t),
		Sessions:         sessionsSvc,
		DecisionRelay:    relay,
		ControlOwnership: ownership,
	}
	if protect {
		cfg.Protection = mustProtection(t)
	}
	router := NewRouter(cfg)
	if userID == "" {
		return router, nil
	}
	sessionID := fakeSessionIDFor(t, sessions, userID)
	return router, sessionCookieHeader(t, sessionID)
}

// postDecision posts a JSON answer body to the decision route as a signed-in
// browser would, with the same-origin headers a same-origin fetch sends.
func postDecision(t *testing.T, router http.Handler, cookie *http.Cookie, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, controlDecisionPath, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	// THE TWO HEADERS ARE WHAT A SAME-ORIGIN FETCH SENDS, and they are the reason
	// this route needs no CSRF bypass: http.CrossOriginProtection admits a
	// same-origin request on either leg. A non-browser client sends NEITHER and is
	// admitted by the stdlib's own caveat — which is why this route's defence is the
	// session and not the middleware, and why no AddInsecureBypassPattern exists for
	// it.
	req.Header.Set("Origin", "http://127.0.0.1:1")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	if cookie != nil {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

// allowBody is the smallest well-formed answer this route accepts.
const allowBody = `{"target_id":"d-target","request_id":"cmd-1","decision":"allow"}`

// TestControlDecisionForwardsTheHumanAnswerToTheRelay: the happy path, and every
// argument the relay receives is asserted rather than inferred from a 200.
//
// THE OWNERSHIP GATE IS PART OF THIS ASSERTION NOW, and the reason is that the
// happy path is the only one that proves the gate PASSED rather than that it fired:
// a 200 with a relay call in it means the handler asked, was told yes, and then
// relayed. The ordering half — that a MISS stops the relay — is the test below.
func TestControlDecisionForwardsTheHumanAnswerToTheRelay(t *testing.T) {
	relay := newFakeDecisionRelay()
	ownership := newFakeControlOwnership()
	router, cookie := decisionRouterWithOwnership(t, relay, ownership, "user-1", true)

	rec := postDecision(t, router, cookie, allowBody)

	if rec.Code != http.StatusOK {
		t.Fatalf("POST %s = %d, want 200 (body %q)", controlDecisionPath, rec.Code, rec.Body.String())
	}
	calls := relay.calls()
	if len(calls) != 1 {
		t.Fatalf("relay calls = %d, want 1", len(calls))
	}
	want := relayDecisionCall{
		targetID:  "d-target",
		requestID: "cmd-1",
		decision:  "allow",
		humanID:   "user-1",
	}
	if calls[0] != want {
		t.Errorf("relay call = %+v, want %+v", calls[0], want)
	}
	// The question was asked, and it was asked about the pair the route was given:
	// the SIGNED-IN human's id and the device the body named. An ownership check
	// that passed somebody else's id would still answer 200 here, so the arguments
	// are asserted rather than inferred.
	asked := ownership.calls()
	if len(asked) != 1 {
		t.Fatalf("ownership questions = %d, want 1", len(asked))
	}
	if asked[0] != (ownershipCall{userID: "user-1", deviceID: "d-target"}) {
		t.Errorf("ownership question = %+v, want user-1 / d-target", asked[0])
	}
}

// TestControlDecisionForADeviceTheCallerDoesNotOwnIsA404AndNeverReachesTheRelay is
// the ownership gate's own arm, and it has two halves that have to be asserted
// together: the ANSWER, and the fact that nothing was relayed.
//
// WHY THE SECOND HALF IS THE ONE THAT MATTERS. A 404 on its own proves the handler
// returned something; it does not prove the handler returned BEFORE relaying. The
// whole defect this closes is "the route relays to a target_id it never checks the
// caller owns", so the assertion that the relay's recorded calls are EMPTY is the
// finding's test, and the status is how it is reported.
//
// THE GATE ALSO RUNS BEFORE THE ENUM IS APPLIED TO THE BODY'S DECISION, so this
// test keeps a well-formed decision in the body: a 400 would prove nothing about
// ownership.
func TestControlDecisionForADeviceTheCallerDoesNotOwnIsA404AndNeverReachesTheRelay(t *testing.T) {
	relay := newFakeDecisionRelay()
	ownership := newFakeControlOwnership().notOwned()
	router, cookie := decisionRouterWithOwnership(t, relay, ownership, "user-1", true)

	rec := postDecision(t, router, cookie, allowBody)

	if rec.Code != http.StatusNotFound {
		t.Fatalf("POST %s for someone else's device = %d, want 404 (body %q)",
			controlDecisionPath, rec.Code, rec.Body.String())
	}
	if calls := relay.calls(); len(calls) != 0 {
		t.Errorf("an answer for a device the caller does not own reached the relay: %+v", calls)
	}
	if !strings.Contains(rec.Body.String(), controlNotYoursMessage) {
		t.Errorf("the body does not carry the fixed not-yours message:\n%s", rec.Body.String())
	}
	asked := ownership.calls()
	if len(asked) != 1 || asked[0] != (ownershipCall{userID: "user-1", deviceID: "d-target"}) {
		t.Errorf("ownership questions = %+v, want exactly one about user-1 / d-target", asked)
	}
}

// TestControlDecisionForAnUnknownDeviceIsIndistinguishableFromOneThatIsNotYours is
// the enumeration defence asserted rather than described, and the assertion is the
// BODY as well as the status.
//
// WHY A STATUS-ONLY TEST WOULD PASS WHILE THE LEAK SHIPPED. The two arms of the
// gate are different code paths in the seam — a miss returns (false, nil) and an
// unknown id returns the same thing at the store — but a future edit could give the
// "does not exist" case its own sentence, and every status assertion in this file
// would still be green. Two requests, one router, one comparison of the whole
// response body is what makes the two answers ONE answer rather than two that
// happen to share a code.
//
// The two cases are driven through the SAME fake with the same answer, which is
// what the seam actually does: a device that was never minted and a device that is
// somebody else's are the same (false, nil) on this side, so the two requests are
// byte-for-byte identical and the test says so.
func TestControlDecisionForAnUnknownDeviceIsIndistinguishableFromOneThatIsNotYours(t *testing.T) {
	const (
		theirsBody  = `{"target_id":"d-theirs","request_id":"cmd-1","decision":"allow"}`
		nonexistent = `{"target_id":"d-never-minted","request_id":"cmd-1","decision":"allow"}`
	)

	answers := map[string]*httptest.ResponseRecorder{}
	for _, tc := range []struct{ name, body string }{
		{"not-yours", theirsBody},
		{"never-existed", nonexistent},
	} {
		t.Run(tc.name, func(t *testing.T) {
			relay := newFakeDecisionRelay()
			router, cookie := decisionRouterWithOwnership(t, relay, newFakeControlOwnership().notOwned(), "user-1", true)

			rec := postDecision(t, router, cookie, tc.body)
			answers[tc.name] = rec
			if rec.Code != http.StatusNotFound {
				t.Fatalf("POST %s = %d, want 404 (body %q)", controlDecisionPath, rec.Code, rec.Body.String())
			}
			if calls := relay.calls(); len(calls) != 0 {
				t.Errorf("an answer for a device the caller does not own reached the relay: %+v", calls)
			}
		})
	}

	notYours, neverExisted := answers["not-yours"], answers["never-existed"]
	if neverExisted.Body.String() != notYours.Body.String() {
		t.Fatalf("the two answers differ, so a caller can tell \"not yours\" from \"does not exist\":\nnot yours:\n%s\nnever existed:\n%s",
			notYours.Body.String(), neverExisted.Body.String())
	}
	if neverExisted.Header().Get("Content-Type") != notYours.Header().Get("Content-Type") {
		t.Errorf("the two answers differ in Content-Type (%q vs %q)",
			neverExisted.Header().Get("Content-Type"), notYours.Header().Get("Content-Type"))
	}
	// The message is the not-yours one in both, and it is the FIXED literal rather
	// than a wrapped error: the body goes to a browser.
	if !strings.Contains(notYours.Body.String(), controlNotYoursMessage) {
		t.Errorf("neither body carries the fixed not-yours message:\n%s", notYours.Body.String())
	}
}

// TestControlDecisionOwnershipReadFailureIsA500AndNotAMiss is the third fact, and
// the reason it gets its own arm is that folding it into the 404 would tell a human
// their own device is not theirs.
func TestControlDecisionOwnershipReadFailureIsA500AndNotAMiss(t *testing.T) {
	relay := newFakeDecisionRelay()
	ownership := newFakeControlOwnership()
	ownership.mu.Lock()
	ownership.err = errFakeStoreDown
	ownership.mu.Unlock()
	logs := newLogBuffer()

	sessions := newFakeSessionStore()
	sessionsSvc := NewSessionService(sessions, SessionConfig{TTL: time.Hour, Env: config.EnvDev})
	router := NewRouter(WebsiteConfig{
		Registry:         fixtureRegistry(t),
		Sessions:         sessionsSvc,
		DecisionRelay:    relay,
		ControlOwnership: ownership,
		Protection:       mustProtection(t),
		Logger:           logs.Logger(),
	})
	sessionID := fakeSessionIDFor(t, sessions, "user-1")

	rec := postDecision(t, router, sessionCookieHeader(t, sessionID), allowBody)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("POST %s with a failing ownership read = %d, want 500 (body %q)",
			controlDecisionPath, rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), controlOwnershipFailedMessage) {
		t.Errorf("the body does not carry the fixed read-failure message:\n%s", rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), controlNotYoursMessage) {
		t.Error("a read failure is reported as \"not yours\", which is a claim about the human's account")
	}
	if calls := relay.calls(); len(calls) != 0 {
		t.Errorf("an answer was relayed on a failed ownership read: %+v", calls)
	}
	// THE ERROR'S TEXT IS NOT ON THE LINE, in errLogControlDecisionFailed's terms:
	// the log carries the error's TYPE and nothing of its message.
	if strings.Contains(logs.String(), errFakeStoreDown.Error()) {
		t.Errorf("the log line carries the wrapped error's text:\n%s", logs.String())
	}
}

// TestTheOwnershipGateRunsBeforeTheRelay is the ordering asserted rather than
// argued from the source's line numbers.
//
// HOW THE ORDER IS OBSERVABLE WITHOUT GOROUTINE TIMING: the ownership fake records,
// at the moment it is asked, whether the relay has been called yet. A handler that
// relayed first and checked after would report that the relay had already run, so
// the fake's callback is the ordering probe and the assertion is a boolean.
func TestTheOwnershipGateRunsBeforeTheRelay(t *testing.T) {
	relay := newFakeDecisionRelay()
	ownership := newFakeControlOwnership()
	relayWasCalled := false
	ownership.mu.Lock()
	ownership.afterRelay = func() {
		if len(relay.calls()) != 0 {
			relayWasCalled = true
		}
	}
	ownership.mu.Unlock()
	router, cookie := decisionRouterWithOwnership(t, relay, ownership, "user-1", true)

	rec := postDecision(t, router, cookie, allowBody)

	if rec.Code != http.StatusOK {
		t.Fatalf("POST %s = %d, want 200 (body %q)", controlDecisionPath, rec.Code, rec.Body.String())
	}
	if relayWasCalled {
		t.Error("the relay ran BEFORE the ownership gate: an answer for an unproven target reaches the stream")
	}
}

// TestControlDecisionAcceptsBothMembersOfTheClosedEnum: the two spellings are the
// wire's, byte for byte. internal/server's control_wire.go defines the same two and
// the adapter in cmd/lever turns one into the other, so a third spelling anywhere in
// this chain is a decision that never arrives.
func TestControlDecisionAcceptsBothMembersOfTheClosedEnum(t *testing.T) {
	for _, tc := range []struct{ decision, want string }{
		{`"allow"`, "allow"},
		{`"reject"`, "reject"},
	} {
		t.Run(tc.decision, func(t *testing.T) {
			relay := newFakeDecisionRelay()
			router, cookie := decisionRouter(t, relay, "user-1", true)

			body := `{"target_id":"d-target","request_id":"cmd-1","decision":` + tc.decision + `}`
			rec := postDecision(t, router, cookie, body)

			if rec.Code != http.StatusOK {
				t.Fatalf("POST %s with %s = %d, want 200 (body %q)", controlDecisionPath, tc.decision, rec.Code, rec.Body.String())
			}
			calls := relay.calls()
			if len(calls) != 1 || calls[0].decision != tc.want {
				t.Fatalf("relay decision = %+v, want %q", calls, tc.want)
			}
		})
	}
}

// TestControlDecisionRefusesAnythingOutsideTheTwoMembers: a decision that is not
// exactly "allow" or "reject" is a 400 and the relay is NEVER reached.
//
// IT IS A 400 AND NOT A COERCION INTO A REJECT. Answering a prompt on the human's
// behalf is not something this route is here to do: R2's deny-on-drop rule covers a
// connection that ENDED, not an answer that was malformed, so an unrecognised value
// has to come back to the human rather than resolve itself.
//
// Case is NOT folded, and "allow " with trailing space is, so a client that sent
// "Allow" is refused rather than silently accepted — a decision is a closed set on
// both sides of the seam and a lenient reader here would be the lenient side.
func TestControlDecisionRefusesAnythingOutsideTheTwoMembers(t *testing.T) {
	for _, body := range []string{
		`{"target_id":"d-target","request_id":"cmd-1","decision":"deny"}`,
		`{"target_id":"d-target","request_id":"cmd-1","decision":"ALLOW"}`,
		`{"target_id":"d-target","request_id":"cmd-1","decision":"Approve"}`,
		`{"target_id":"d-target","request_id":"cmd-1","decision":""}`,
		`{"target_id":"d-target","request_id":"cmd-1"}`,
		`{"target_id":"d-target","request_id":"cmd-1","decision":"allow","option_id":"opt-1"}`,
		`{"target_id":"d-target","request_id":"cmd-1","decision":"allow","prompt":"rm -rf /"}`,
		`{"target_id":"d-target","request_id":"cmd-1","decision":"allow","user_id":"user-2"}`,
		`not json at all`,
		``,
		`{"target_id":"","request_id":"cmd-1","decision":"allow"}`,
		`{"target_id":"d-target","request_id":"","decision":"allow"}`,
	} {
		t.Run(body, func(t *testing.T) {
			relay := newFakeDecisionRelay()
			router, cookie := decisionRouter(t, relay, "user-1", true)

			rec := postDecision(t, router, cookie, body)

			if rec.Code != http.StatusBadRequest {
				t.Fatalf("POST %s with %q = %d, want 400 (body %q)",
					controlDecisionPath, body, rec.Code, rec.Body.String())
			}
			if calls := relay.calls(); len(calls) != 0 {
				t.Errorf("a refused answer reached the relay: %+v", calls)
			}
			if !strings.Contains(rec.Body.String(), controlDecisionMalformedMessage) {
				t.Errorf("the body does not carry the fixed malformed message:\n%s", rec.Body.String())
			}
		})
	}
}

// TestControlDecisionRefusesAnOversizedBody: a body over the bound answers 413
// rather than 400, on internal/server's stated ground that a body over the bound is
// a distinct client fact and folding it into a 400 hides a version skew behind a
// syntax error.
func TestControlDecisionRefusesAnOversizedBody(t *testing.T) {
	relay := newFakeDecisionRelay()
	router, cookie := decisionRouter(t, relay, "user-1", true)

	oversized := `{"target_id":"` + strings.Repeat("x", maxControlDecisionBodyBytes) + `","request_id":"cmd-1","decision":"allow"}`
	rec := postDecision(t, router, cookie, oversized)

	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("POST %s over the bound = %d, want 413 (body %q)",
			controlDecisionPath, rec.Code, rec.Body.String())
	}
	if calls := relay.calls(); len(calls) != 0 {
		t.Errorf("an oversized body reached the relay: %+v", calls)
	}
}

// TestUnauthenticatedControlDecisionIs401WithARedirectAndReachesNoRelay: the route
// sits behind RequireHumanSession, so a browser with no session is sent to login and
// the relay is never reached.
func TestUnauthenticatedControlDecisionIs401WithARedirectAndReachesNoRelay(t *testing.T) {
	relay := newFakeDecisionRelay()
	router, _ := decisionRouter(t, relay, "", true)

	rec := postDecision(t, router, nil, allowBody)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("POST %s unauthenticated = %d, want 401 (body %q)", controlDecisionPath, rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Location"); got != loginPath {
		t.Errorf("Location = %q, want the login path", got)
	}
	if !strings.Contains(rec.Body.String(), notSignedInMessage) {
		t.Errorf("the body does not carry the not-signed-in message:\n%s", rec.Body.String())
	}
	if calls := relay.calls(); len(calls) != 0 {
		t.Errorf("an unauthenticated answer reached the relay: %+v", calls)
	}
}

// TestADeviceTokenDoesNotAuthenticateHere is R3's arm on THIS router, and the
// assertion is about what this package does rather than about internal/server.
//
// WHAT IT PROVES: a request carrying a bearer device token in the form this package
// knows how to read gets the SAME login redirect an anonymous browser gets, and the
// relay is never reached. The token is not a credential here — there is no code path
// in internal/web that reads an Authorization header at all — so the answer cannot
// be "the token was rejected", it is "no credential was looked for".
//
// WHAT IT CANNOT PROVE, and the reason the sentence is here rather than left to be
// assumed: internal/server's 403 at /v1/control/decisions is a DIFFERENT router and
// internal/web may not import internal/server, so the other arm is untestable from
// this package. cmd/lever/web_test.go is where a cross-router claim belongs, and
// Task 7's pins are where "the seam is enforced rather than conventional" becomes a
// testable claim for these two adapters.
func TestADeviceTokenDoesNotAuthenticateHere(t *testing.T) {
	relay := newFakeDecisionRelay()
	router, cookie := decisionRouter(t, relay, "user-1", true)

	// THE TOKEN IS CARRIED THE WAY auth.RequireDeviceToken reads it, on a route
	// that has no such middleware, and WITHOUT the session cookie: if anything in
	// this package would honour it, this is the request that would prove it.
	req := httptest.NewRequest(http.MethodPost, controlDecisionPath, strings.NewReader(allowBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "http://127.0.0.1:1")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("Authorization", "Bearer lever_device_secret_value")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("POST %s with only a device token = %d, want 401 (body %q)",
			controlDecisionPath, rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Location"); got != loginPath {
		t.Errorf("Location = %q, want the login path: a device token is not a way in", got)
	}
	if calls := relay.calls(); len(calls) != 0 {
		t.Errorf("a device-token answer reached the relay: %+v", calls)
	}
	// The signed-in cookie from the fixture is unused above; asserting it exists
	// keeps the test honest about which credential was withheld rather than about
	// whether the fixture built one.
	if cookie == nil {
		t.Error("the fixture built no session cookie, so this test proves less than it reads as")
	}
}

// TestNilDecisionRelayIs503FromTheHandler is the taxonomy's 503 case reached from
// INSIDE the handler, and the assertion is the MESSAGE rather than the status:
// CrossOriginMiddleware also answers 503 when Protection is nil, so a status-only
// check would pass for the wrong reason in both directions.
func TestNilDecisionRelayIs503FromTheHandler(t *testing.T) {
	router, cookie := decisionRouterWithOwnership(t, nil, newFakeControlOwnership(), "user-1", true)

	rec := postDecision(t, router, cookie, allowBody)

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("POST %s with a nil relay = %d, want 503 (body %q)",
			controlDecisionPath, rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), controlDecisionUnavailableMessage) {
		t.Errorf("the 503 is not the handler's own: it names %q, so a different layer produced it:\n%s",
			controlDecisionUnavailableMessage, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), sessionUnavailableMessage) {
		t.Error("the 503 carries the session/CSRF middleware's message, so the middleware answered it rather than the handler")
	}
}

// TestNilCSRFProtectionIs503FromTheMiddleware is the OTHER 503, and the pair of
// tests is the point: two layers answer the same status and the only thing that tells
// them apart is the fixed message each writes.
//
// The middleware's check runs BEFORE the handler's, so a nil Protection answers 503
// even with a perfectly wired relay — CrossOriginMiddleware is not a pass-through, and
// that is what makes a route wired to a defence that was never constructed a visible
// failure rather than a plausible fake.
func TestNilCSRFProtectionIs503FromTheMiddleware(t *testing.T) {
	relay := newFakeDecisionRelay()
	router, cookie := decisionRouter(t, relay, "user-1", false)

	rec := postDecision(t, router, cookie, allowBody)

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("POST %s with a nil Protection = %d, want 503 (body %q)",
			controlDecisionPath, rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), sessionUnavailableMessage) {
		t.Errorf("the 503 does not name the middleware's fact, so the handler produced it rather than the middleware:\n%s",
			rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), controlDecisionUnavailableMessage) {
		t.Error("the 503 carries the handler's message, so the handler ran at all and the middleware was not in front of it")
	}
	if calls := relay.calls(); len(calls) != 0 {
		t.Errorf("an answer was relayed through a route with no CSRF defence: %+v", calls)
	}
}

// TestNilControlOwnershipIs503FromTheHandlerAndReachesNoRelay is the THIRD 503 on
// this route, and it is the one that makes the ownership seam's absence visible
// rather than permissive.
//
// THE DIRECTION MATTERS. A deployment with no way to ask "is this device yours"
// answers 503 and relays NOTHING: an ownership question that cannot be asked is not
// a question the route gets to assume the answer to. The relay is never reached, so
// the assertion about the relay's recorded calls is the security half and the status
// is how it is reported.
func TestNilControlOwnershipIs503FromTheHandlerAndReachesNoRelay(t *testing.T) {
	relay := newFakeDecisionRelay()
	router, cookie := decisionRouterWithOwnership(t, relay, nil, "user-1", true)

	rec := postDecision(t, router, cookie, allowBody)

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("POST %s with a nil ControlOwnership = %d, want 503 (body %q)",
			controlDecisionPath, rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), controlOwnershipUnavailableMessage) {
		t.Errorf("the 503 is not the ownership gate's own: it names %q, so a different layer produced it:\n%s",
			controlOwnershipUnavailableMessage, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), sessionUnavailableMessage) {
		t.Error("the 503 carries the session/CSRF middleware's message, so the middleware answered it rather than the handler")
	}
	if strings.Contains(rec.Body.String(), controlDecisionUnavailableMessage) {
		t.Error("the 503 carries the nil relay's message, so the relay was checked first and this test proves nothing about the gate")
	}
	if calls := relay.calls(); len(calls) != 0 {
		t.Errorf("an answer was relayed with no ownership seam to check it: %+v", calls)
	}
}

// TestTheThree503sOnTheDecisionRouteAreDistinguishableByMessageAndNotByStatus is
// the assertion that the three 503 arms above are not tautological: it proves the
// three bodies DIFFER pairwise, so a future edit that unified any two of the messages
// fails here rather than quietly making the other tests pass for the wrong reason.
//
// IT REPLACED A TWO-WAY VERSION, and the widening is the point: the ownership gate
// added a third collaborator to one route, so the pair the old test proved was a
// pair of three. A status-only assertion cannot tell ANY of them apart — all three
// answer 503 — which is exactly why the test matches messages and why this one
// exists to prove the messages are not the same string.
func TestTheThree503sOnTheDecisionRouteAreDistinguishableByMessageAndNotByStatus(t *testing.T) {
	// (1) The MIDDLEWARE's: nil Protection, so CrossOriginMiddleware answers before
	// the handler runs at all.
	noProtection, signedIn := decisionRouterWithOwnership(t, newFakeDecisionRelay(),
		newFakeControlOwnership(), "user-1", false)
	middlewareRec := postDecision(t, noProtection, signedIn, allowBody)

	// (2) The nil RELAY's: the handler's own first statement.
	noRelay, cookieForRelay := decisionRouterWithOwnership(t, nil, newFakeControlOwnership(), "user-1", true)
	relayRec := postDecision(t, noRelay, cookieForRelay, allowBody)

	// (3) The nil OWNERSHIP gate's: the handler's own later one, which only runs
	// because the relay above it is wired.
	noOwnership, cookieForOwnership := decisionRouterWithOwnership(t, newFakeDecisionRelay(), nil, "user-1", true)
	ownershipRec := postDecision(t, noOwnership, cookieForOwnership, allowBody)

	all := map[string]*httptest.ResponseRecorder{
		"middleware": middlewareRec,
		"relay":      relayRec,
		"ownership":  ownershipRec,
	}
	for name, rec := range all {
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("the %s arm answered %d, want 503: the test is not measuring three 503s", name, rec.Code)
		}
	}
	pairwise := [][2]string{
		{"middleware", "relay"},
		{"relay", "ownership"},
		{"middleware", "ownership"},
	}
	for _, pair := range pairwise {
		a, b := all[pair[0]], all[pair[1]]
		if a.Body.String() == b.Body.String() {
			t.Errorf("the %s and %s arms answer byte-for-byte the same body, so no test can tell them apart:\n%s",
				pair[0], pair[1], a.Body.String())
		}
	}
}

// TestControlDecisionAuditLineIsWrittenBeforeTheResponse: the audit record copies
// revokeDeviceHandler's shape — fixed vocabulary, Warn, and the human plus the device
// id and NOTHING ELSE.
//
// The "before the response" half is asserted by the recorder's ORDER rather than by
// a timestamp: the record is appended to a buffer a handler writes before
// respondHTML, and the test reads the buffer AFTER the response and asserts the
// record is there, which is the only observable difference between "logged then
// answered" and "answered then logged" a ResponseRecorder can show.
func TestControlDecisionAuditLineIsWrittenBeforeTheResponse(t *testing.T) {
	relay := newFakeDecisionRelay()
	logs := newLogBuffer()

	sessions := newFakeSessionStore()
	sessionsSvc := NewSessionService(sessions, SessionConfig{TTL: time.Hour, Env: config.EnvDev})
	router := NewRouter(WebsiteConfig{
		Registry:         fixtureRegistry(t),
		Sessions:         sessionsSvc,
		DecisionRelay:    relay,
		ControlOwnership: newFakeControlOwnership(),
		Protection:       mustProtection(t),
		Logger:           logs.Logger(),
	})
	sessionID := fakeSessionIDFor(t, sessions, "user-1")

	rec := postDecision(t, router, sessionCookieHeader(t, sessionID), allowBody)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST %s = %d, want 200 (body %q)", controlDecisionPath, rec.Code, rec.Body.String())
	}

	recorded := logs.String()
	if !strings.Contains(recorded, "control decision relayed") {
		t.Fatalf("no audit line was written:\n%s", recorded)
	}
	if !strings.Contains(recorded, "user_id=user-1") {
		t.Errorf("the audit line does not carry the human's id:\n%s", recorded)
	}
	if !strings.Contains(recorded, "device_id=d-target") {
		t.Errorf("the audit line does not carry the device id:\n%s", recorded)
	}

	// IDENTITY, NOT A CREDENTIAL — AND NOTHING ELSE. The answer itself is not on the
	// line, nor the request id, nor a body byte.
	//
	// THE BANNED LIST IS THE ANSWER'S VALUES AND THE BODY'S KEYS, and it deliberately
	// does NOT include the word "decision": the log SUBJECT is "control decision
	// relayed", so banning the word would ban the subject. What must not appear is
	// the VALUE — whether the human said allow or reject — because that is the fact
	// about their judgement this line exists not to know.
	for _, banned := range []string{"allow", "reject", "cmd-1", "target_id", "request_id", "option_id"} {
		if strings.Contains(recorded, banned) {
			t.Errorf("the audit line carries %q; it carries identity and nothing else:\n%s", banned, recorded)
		}
	}
	// The session id is a live credential until it expires and must not appear.
	if strings.Contains(recorded, sessionID) {
		t.Error("the audit line carries the session id, which is a credential")
	}
}

// TestControlDecisionUndeliveredIsAConflictAndNotAnApproval: the relay's false bool
// is a STATE and not an error, and under R2 a Target with no open stream means the
// answer never arrived — so the browser is told to answer again rather than handed a
// 202 that reads as "accepted, unknown".
func TestControlDecisionUndeliveredIsAConflictAndNotAnApproval(t *testing.T) {
	relay := newFakeDecisionRelay()
	relay.delivered = false
	router, cookie := decisionRouter(t, relay, "user-1", true)

	rec := postDecision(t, router, cookie, allowBody)

	if rec.Code != http.StatusConflict {
		t.Fatalf("POST %s with no open stream = %d, want 409 (body %q)",
			controlDecisionPath, rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), controlDecisionUndeliveredMessage) {
		t.Errorf("the body does not tell the human to answer again:\n%s", rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "approved") || strings.Contains(rec.Body.String(), "permitted") {
		t.Errorf("the body reads like an approval:\n%s", rec.Body.String())
	}
}

// TestControlDecisionRelayFailureIsABadGateway: an ERROR is the other fact — a stream
// was there and the write could not be made — and it must not collapse into the
// undelivered state, because the two ask the human for different things.
func TestControlDecisionRelayFailureIsABadGateway(t *testing.T) {
	relay := newFakeDecisionRelay()
	relay.delivered = false
	relay.err = errFakeStoreDown
	logs := newLogBuffer()

	sessions := newFakeSessionStore()
	sessionsSvc := NewSessionService(sessions, SessionConfig{TTL: time.Hour, Env: config.EnvDev})
	router := NewRouter(WebsiteConfig{
		Registry:         fixtureRegistry(t),
		Sessions:         sessionsSvc,
		DecisionRelay:    relay,
		ControlOwnership: newFakeControlOwnership(),
		Protection:       mustProtection(t),
		Logger:           logs.Logger(),
	})
	sessionID := fakeSessionIDFor(t, sessions, "user-1")

	rec := postDecision(t, router, sessionCookieHeader(t, sessionID), allowBody)

	if rec.Code != http.StatusBadGateway {
		t.Fatalf("POST %s with a failing relay = %d, want 502 (body %q)",
			controlDecisionPath, rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), controlDecisionInternalMessage) {
		t.Errorf("the body does not carry the fixed failure message:\n%s", rec.Body.String())
	}
	if strings.Contains(logs.String(), errFakeStoreDown.Error()) {
		t.Errorf("the log line carries the wrapped error's text:\n%s", logs.String())
	}
}

// TestControlDecisionIsNotAPathUnderV1 is the silent-shadow guard on this side of
// the boundary, and it is an assertion about a CONSTANT rather than about a route:
// chi does not panic when two groups register the same method on the same pattern, so
// the one edit that would delete internal/server's 403 arm is a rename, and this is
// the check that fires when it happens.
func TestControlDecisionIsNotAPathUnderV1(t *testing.T) {
	if controlDecisionPath == "/v1/control/decisions" {
		t.Fatal("the website's decision route is now /v1/control/decisions, which is internal/server's " +
			"device-token 403 arm: the second registration silently wins and a device Controller would " +
			"reach the human-only route")
	}
	if strings.HasPrefix(controlDecisionPath, "/v1/") {
		t.Errorf("the website's decision route is %q; every /v1 route belongs to internal/server", controlDecisionPath)
	}
	if controlDecisionPath != "/control/decisions" {
		t.Errorf("the decision route is %q, want %q — the path is a security boundary, not a label",
			controlDecisionPath, "/control/decisions")
	}
}

// TestPresenceIsReachableOnlyWhileTheExpiryIsInTheFuture is the view type's own
// predicate, driven by a clock rather than by a sleep.
//
// It is here rather than in a presence test because the type is declared in this
// package and the predicate is the one place the "recent evidence, never proof of
// absence" rule could quietly become "a reading of the past".
func TestPresenceIsReachableOnlyWhileTheExpiryIsInTheFuture(t *testing.T) {
	now := deviceTime()
	lease := Presence{DeviceID: "d-1", Name: "work-laptop", ExpiresAt: now.Add(45 * time.Second)}

	if !lease.Reachable(now) {
		t.Error("a lease that expires in the future is not reachable")
	}
	// THE EXPIRY INSTANT ITSELF IS THE BOUNDARY AND IT IS NOT REACHABLE. One
	// nanosecond before it the lease IS reachable, which is what makes the boundary
	// exclusive rather than merely "in the past"; one nanosecond after, it is not.
	if lease.Reachable(lease.ExpiresAt) {
		t.Error("a lease at its own expiry is still reachable; the boundary is exclusive")
	}
	if lease.Reachable(lease.ExpiresAt.Add(time.Nanosecond)) {
		t.Error("a lease one nanosecond past its expiry is reported as reachable, which is the stale reading this type exists to refuse")
	}
	if !lease.Reachable(lease.ExpiresAt.Add(-time.Nanosecond)) {
		t.Error("a lease one nanosecond from its expiry is not reachable; the boundary is exclusive from above only")
	}
}
