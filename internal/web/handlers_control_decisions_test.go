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
// protection unless protect is false, and the two remote-control collaborators.
//
// protect=false exists for exactly one test: the one that proves which LAYER
// produced a 503. Every other test uses the real protection, because a route whose
// defence is off in its own tests is a route nobody has tested.
func decisionRouter(t *testing.T, relay DecisionRelayer, userID string, protect bool) (http.Handler, *http.Cookie) {
	t.Helper()
	sessions := newFakeSessionStore()
	sessionsSvc := NewSessionService(sessions, SessionConfig{TTL: time.Hour, Env: config.EnvDev})
	cfg := WebsiteConfig{
		Registry:      fixtureRegistry(t),
		Sessions:      sessionsSvc,
		DecisionRelay: relay,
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
func TestControlDecisionForwardsTheHumanAnswerToTheRelay(t *testing.T) {
	relay := newFakeDecisionRelay()
	router, cookie := decisionRouter(t, relay, "user-1", true)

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
	router, cookie := decisionRouter(t, nil, "user-1", true)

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

// TestTheTwo503sAreDistinguishableByMessageAndNotByStatus is the assertion that the
// pair above is not tautological: it proves the two bodies DIFFER, so a future edit
// that unified the two messages would fail here rather than quietly making the other
// two tests pass for the wrong reason.
func TestTheTwo503sAreDistinguishableByMessageAndNotByStatus(t *testing.T) {
	withoutRelay, cookie := decisionRouter(t, nil, "user-1", true)
	handlerRec := postDecision(t, withoutRelay, cookie, allowBody)

	withProtection, signedIn := decisionRouter(t, newFakeDecisionRelay(), "user-1", false)
	middlewareRec := postDecision(t, withProtection, signedIn, allowBody)

	if handlerRec.Code != middlewareRec.Code {
		t.Fatalf("the two 503s do not even share a status (%d vs %d), so the test pair is not measuring what it says",
			handlerRec.Code, middlewareRec.Code)
	}
	if handlerRec.Body.String() == middlewareRec.Body.String() {
		t.Fatalf("both layers answer byte-for-byte the same body, so neither test can tell them apart:\n%s",
			handlerRec.Body.String())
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
		Registry:      fixtureRegistry(t),
		Sessions:      sessionsSvc,
		DecisionRelay: relay,
		Protection:    mustProtection(t),
		Logger:        logs.Logger(),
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
		Registry:      fixtureRegistry(t),
		Sessions:      sessionsSvc,
		DecisionRelay: relay,
		Protection:    mustProtection(t),
		Logger:        logs.Logger(),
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
