package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/archimedes-codes/lever/internal/auth"
	"github.com/archimedes-codes/lever/internal/config"
	"github.com/archimedes-codes/lever/internal/store"
)

// TestPairingClaimWithoutAPairingServiceIsUnavailable pins the deployment with no
// database: Deps.Pairing is nil, so no code can be stored or consumed and the
// route answers 503. It must never answer 401 — a missing database is not a
// credential failure — and never 404, because the route exists.
func TestPairingClaimWithoutAPairingServiceIsUnavailable(t *testing.T) {
	// testDeps() leaves Deps.Pairing unset, which is a real nil: the field is a
	// concrete *auth.PairingService, not an interface.
	srv, _ := newTestServer(t)

	rec := serve(srv, http.MethodPost, "/v1/pairing/claim")

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("POST /v1/pairing/claim with a nil Pairing = %d, want 503 (body %q)",
			rec.Code, rec.Body.String())
	}
	if rec.Code == http.StatusUnauthorized {
		t.Error("a nil Pairing answered 401; a missing database is not a credential failure")
	}
	if rec.Code == http.StatusNotFound {
		t.Error("the claim route answered 404; the route must stay registered")
	}
	if !strings.Contains(rec.Body.String(), claimUnavailableMessage) {
		t.Errorf("body %q does not carry the fixed unavailable message %q",
			rec.Body.String(), claimUnavailableMessage)
	}
}

// newPairingServer builds a server whose claim route has a real pairing service
// over a fake store. The fake's claimErr is what a test injects; its token is
// what a successful claim answers with.
//
// It delegates to newPairingServerWithDeps so there is ONE construction path:
// its signature is shared by nineteen call sites and must not change.
func newPairingServer(t *testing.T, claimErr error) (*Server, *bytes.Buffer, *fakePairingStore) {
	t.Helper()

	return newPairingServerWithDeps(t, claimErr, testDeps(), testConfig())
}

// newPairingServerWithDeps is newPairingServer with the two seams
// newPairingServer cannot offer: a Deps carrying a Limiter, and a Config
// carrying a ClaimTimeout.
//
// newPairingServer's signature is shared by nineteen call sites and must not
// change, and its testDeps() must stay limiter-free — that nil is what keeps
// TestRouterServesAllRegisteredGroups' claim -> 503 row and cmd/lever's
// real-socket 503 pin true.
//
// deps is taken BY VALUE and only Pairing is overwritten, so a caller's Limiter
// survives. cfg is taken rather than defaulted for the same reason: a deadline
// test has to be able to ask for one.
func newPairingServerWithDeps(t *testing.T, claimErr error, deps Deps, cfg *config.Config) (*Server, *bytes.Buffer, *fakePairingStore) {
	t.Helper()

	logger, buf := newTestLogger()
	fake := &fakePairingStore{claimErr: claimErr, token: "lever_dev_token-under-test"}
	deps.Pairing = auth.NewPairingService(fake, logger)

	srv, err := New(cfg, logger, deps)
	if err != nil {
		t.Fatalf("New() returned an error: %v", err)
	}
	return srv, buf, fake
}

// postJSON posts body as the claim route's request and returns the recorder.
//
// It is deliberately local to this file: it differs from the shared serve() in
// helpers_test.go only by carrying a body, and reshaping serve() to take one
// would change the signature of a helper around twenty existing call sites
// share.
func postJSON(t *testing.T, srv *Server, body string) *httptest.ResponseRecorder {
	t.Helper()

	rec := httptest.NewRecorder()
	srv.Router().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/pairing/claim", strings.NewReader(body)))
	return rec
}

// claimBody is a well-formed claim body for a code that is obviously not a real
// credential: it is not the 44-character base64url shape a minted code has, so
// no assertion can pass by accident.
const claimBody = `{"code":"lever_pair_test-code-not-a-real-credential"}`

// claimCode is the plaintext behind claimBody.
const claimCode = "lever_pair_test-code-not-a-real-credential"

// TestPairingClaimReturnsTheTokenOnce pins the success response: 201, and a
// body carrying the token and nothing else. A device_id key is a FAILURE, not a
// bonus — the service forwards the token alone, and the design's error table
// says "201 + token". A future card must not re-add device_id by accident.
func TestPairingClaimReturnsTheTokenOnce(t *testing.T) {
	srv, _, fake := newPairingServer(t, nil)

	rec := postJSON(t, srv, claimBody)

	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /v1/pairing/claim with a good code = %d, want 201 (body %q)",
			rec.Code, rec.Body.String())
	}

	var keys map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &keys); err != nil {
		t.Fatalf("body %q is not a JSON object: %v", rec.Body.String(), err)
	}
	if len(keys) != 1 {
		t.Errorf("body %q carries %d keys %v, want exactly 1 (token only)",
			rec.Body.String(), len(keys), keys)
	}
	if _, ok := keys["device_id"]; ok {
		t.Errorf("body %q carries a device_id key; the service returns (token, error) "+
			"and the design's table says \"201 + token\"", rec.Body.String())
	}

	var body claimResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("body %q does not match claimResponse: %v", rec.Body.String(), err)
	}
	if body.Token != fake.token {
		t.Errorf("token = %q, want the store's token %q passed through unchanged",
			body.Token, fake.token)
	}
}

// TestPairingClaimRejectsAnUnknownCodeAsExpired pins the collapse's second half:
// a row that matched but which nothing could label answers 410 with the shared
// unusable message.
//
// The injected value is internal/store's OWN exported sentinel, wrapped the way
// the store wraps it. errors.Is matches by identity, so a look-alike value would
// satisfy none of the handler's arms and the row would answer 500.
func TestPairingClaimRejectsAnUnknownCodeAsExpired(t *testing.T) {
	srv, _, _ := newPairingServer(t, storeClaimErr(store.ErrCodeUnknown))

	rec := postJSON(t, srv, claimBody)

	if rec.Code != http.StatusGone {
		t.Fatalf("an unknown code = %d, want 410 (body %q)", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), claimCodeUnusableMessage) {
		t.Errorf("body %q does not carry the unusable message %q",
			rec.Body.String(), claimCodeUnusableMessage)
	}
}

// TestPairingClaimRejectsAnExpiredCode pins the client's most actionable answer:
// a code past its TTL must say so in a way that tells it to re-mint, and 410 Gone
// is what RFC 8628 §3.5 requires precisely because the next move depends on it.
func TestPairingClaimRejectsAnExpiredCode(t *testing.T) {
	srv, _, _ := newPairingServer(t, storeClaimErr(store.ErrCodeExpired))

	rec := postJSON(t, srv, claimBody)

	if rec.Code != http.StatusGone {
		t.Fatalf("an expired code = %d, want 410 (body %q)", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), claimCodeUnusableMessage) {
		t.Errorf("body %q does not carry the unusable message %q",
			rec.Body.String(), claimCodeUnusableMessage)
	}
}

// TestPairingClaimReturnsTheUnknownCodeResponseByteForByte makes "the same
// response as expired" checkable rather than aspirational. It is what the single
// 410 arm and its single message constant buy: the two bodies are ==-equal, not
// merely two near-identical strings.
func TestPairingClaimReturnsTheUnknownCodeResponseByteForByte(t *testing.T) {
	tests := []struct {
		name     string
		sentinel error
	}{
		{"expired", store.ErrCodeExpired},
		{"unknown", store.ErrCodeUnknown},
	}

	bodies := make(map[string]string, len(tests))
	statuses := make(map[string]int, len(tests))

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv, _, _ := newPairingServer(t, storeClaimErr(tc.sentinel))
			rec := postJSON(t, srv, claimBody)

			bodies[tc.name] = rec.Body.String()
			statuses[tc.name] = rec.Code
		})
	}

	if statuses["expired"] != http.StatusGone {
		t.Errorf("expired = %d, want 410", statuses["expired"])
	}
	if statuses["unknown"] != statuses["expired"] {
		t.Errorf("unknown answered %d and expired answered %d; the two must be equal",
			statuses["unknown"], statuses["expired"])
	}
	if bodies["unknown"] != bodies["expired"] {
		t.Errorf("unknown body %q and expired body %q differ; the collapse is only real "+
			"if they are byte-identical", bodies["unknown"], bodies["expired"])
	}
}

// TestPairingClaimCollapsesANeverInsertedHashOntoTheUnknownResponse pins the
// fourth sentinel's place in the 410 arm. A hash that was never inserted at all
// must be indistinguishable from a code that exists and cannot be claimed, and
// it must never be a 500 — "does this code exist" is the one answer worth
// hiding, and an outage-shaped status for a dead code is the opposite lie.
//
// If store.ErrCodeNotFound is missing from the 410 arm, this row answers 500 and
// fails here. That is the bug it exists to catch.
func TestPairingClaimCollapsesANeverInsertedHashOntoTheUnknownResponse(t *testing.T) {
	tests := []struct {
		name     string
		sentinel error
	}{
		{"never inserted", store.ErrCodeNotFound},
		{"not claimable", store.ErrCodeUnknown},
	}

	bodies := make(map[string]string, len(tests))
	statuses := make(map[string]int, len(tests))

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv, _, _ := newPairingServer(t, storeClaimErr(tc.sentinel))
			rec := postJSON(t, srv, claimBody)

			if rec.Code != http.StatusGone {
				t.Fatalf("%s hash = %d, want 410 (body %q)", tc.name, rec.Code, rec.Body.String())
			}
			bodies[tc.name] = rec.Body.String()
			statuses[tc.name] = rec.Code
		})
	}

	if bodies["never inserted"] != bodies["not claimable"] {
		t.Errorf("never-inserted body %q and unclaimable body %q differ; the two states "+
			"must be byte-identical", bodies["never inserted"], bodies["not claimable"])
	}
	if statuses["never inserted"] != http.StatusGone {
		t.Errorf("never-inserted hash = %d, want 410", statuses["never inserted"])
	}
}

// TestPairingClaimRejectsAConsumedCode pins the replay answer: 409, distinguishable
// from a dead code because stamp-and-keep preserves the evidence.
func TestPairingClaimRejectsAConsumedCode(t *testing.T) {
	srv, _, _ := newPairingServer(t, storeClaimErr(store.ErrCodeConsumed))

	rec := postJSON(t, srv, claimBody)

	if rec.Code != http.StatusConflict {
		t.Fatalf("a consumed code = %d, want 409 (body %q)", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), claimCodeConsumedMessage) {
		t.Errorf("body %q does not carry the consumed message %q",
			rec.Body.String(), claimCodeConsumedMessage)
	}
}

// TestPairingClaimAnswersAConsumedAndExpiredReplayAsConflict is the arm-order pin.
//
// The error chain carries BOTH sentinels, which is the shape a row that is past
// its TTL and already stamped produces. A consumed-and-expired row is a REPLAY,
// not a dead code, and the design keeps that distinguishable for forensics — so
// the replay answer must win. This row, and not TestPairingClaimRejectsAnExpiredCode,
// is what fails if the two arms are swapped: a lone expired error matches only the
// 410 arm whichever order the arms are in.
func TestPairingClaimAnswersAConsumedAndExpiredReplayAsConflict(t *testing.T) {
	// Two %w verbs in one fmt.Errorf: Go 1.20+ supports it, and the chain shape
	// is what matters — both sentinels must be reachable by errors.Is.
	replay := fmt.Errorf("auth: claim pairing code: %w",
		fmt.Errorf("store: claim pairing code: %w: %w", store.ErrCodeConsumed, store.ErrCodeExpired))

	srv, _, _ := newPairingServer(t, replay)
	rec := postJSON(t, srv, claimBody)

	if rec.Code != http.StatusConflict {
		t.Fatalf("a consumed-and-expired replay = %d, want 409; 410 means the consumed "+
			"case is not checked first (body %q)", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), claimCodeConsumedMessage) {
		t.Errorf("body %q does not carry the consumed message %q",
			rec.Body.String(), claimCodeConsumedMessage)
	}
}

// TestPairingClaimDoesNotTreatAPlainDBErrorAsUnusable pins the guarantee that an
// outage is not laundered. An error carrying no store sentinel at all must answer
// 500 — and explicitly must NOT answer 410, which would tell a client to go mint
// a new code while the database is down, nor 401, which would blame the client
// for our outage.
//
// Distinct from TestPairingClaimReportsAnInternalFailureWithoutLeaking: that one
// asserts the body does not leak, this one asserts the status is right.
func TestPairingClaimDoesNotTreatAPlainDBErrorAsUnusable(t *testing.T) {
	srv, _, _ := newPairingServer(t, errors.New("connection reset by peer"))

	rec := postJSON(t, srv, claimBody)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("a plain DB error = %d, want 500 (body %q)", rec.Code, rec.Body.String())
	}
	if rec.Code == http.StatusGone {
		t.Errorf("a plain DB error answered 410; that turns an outage into "+
			"\"go mint a new code\", the worst lie this route can tell (body %q)",
			rec.Body.String())
	}
	if rec.Code == http.StatusUnauthorized {
		t.Errorf("a plain DB error answered 401; a database failure is not a "+
			"credential failure (body %q)", rec.Body.String())
	}
}

// TestPairingClaimReportsAnInternalFailureWithoutLeaking pins the two halves of
// the catch-all: a driver failure answers 500, and the response carries a fixed
// string rather than the driver's own text. A connection string can name a host,
// a user, a password and a database; respond.go forbids sending a wrapped error
// for exactly that reason.
//
// The log record is the opposite of the response, and that is deliberate: the
// handler logs the error so an operator can diagnose the outage, which means the
// driver's text DOES reach the log. What must never reach it is a SECRET — a
// pairing code, a device token, or the presented credential — and that is what
// the second loop asserts. The plan's done-when is scoped to the code and the
// token, not to the driver's message; a log line carrying a DSN is ordinary and
// is what makes a 500 diagnosable at all.
func TestPairingClaimReportsAnInternalFailureWithoutLeaking(t *testing.T) {
	const secret = "dial postgres://lever:hunter2@db:5432/lever: password authentication failed"

	srv, buf, _ := newPairingServer(t, errors.New(secret))
	rec := postJSON(t, srv, claimBody)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("a driver failure = %d, want 500 (body %q)", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), claimInternalMessage) {
		t.Errorf("body %q does not carry the fixed internal message %q",
			rec.Body.String(), claimInternalMessage)
	}
	// The response must carry the fixed string and nothing the driver said.
	for _, leak := range []string{"hunter2", "postgres://", "db:5432", secret} {
		if strings.Contains(rec.Body.String(), leak) {
			t.Errorf("response leaks %q: %s", leak, rec.Body.String())
		}
	}
	// The log carries the error, so it must carry no secret. The pairing service
	// keeps the presented code out of every error it builds, which is what makes
	// this hold; a driver that echoed a request value would show up here.
	for _, leak := range []string{claimCode, "lever_dev_token-under-test"} {
		if strings.Contains(buf.String(), leak) {
			t.Errorf("log record leaks the secret %q: %s", leak, buf.String())
		}
	}
	// And the error really was logged, so the 500 is diagnosable rather than
	// silent. Asserting it keeps the two halves of this test honest: if the
	// handler ever stops logging, the "no secret in the log" assertion above
	// would pass vacuously.
	if !strings.Contains(buf.String(), "claim: pairing service failed") {
		t.Errorf("the driver failure was not logged, so the 500 is undiagnosable: %s",
			buf.String())
	}
}

// TestPairingClaimIgnoresTheBodyWhenUnavailable pins the nil check's position: it
// is the handler's first statement, so a deployment with no database answers 503
// without spending a request's worth of parsing on a body it will not read.
func TestPairingClaimIgnoresTheBodyWhenUnavailable(t *testing.T) {
	srv, _ := newTestServer(t)

	rec := postJSON(t, srv, strings.Repeat("x", 4096))

	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("nil Pairing with an oversized body = %d, want 503 (body %q)",
			rec.Code, rec.Body.String())
	}
}

// TestPairingClaimRejectsAMalformedBody pins lever's first request-body error
// path: a shape error is a client error, answered 400, never a 500.
func TestPairingClaimRejectsAMalformedBody(t *testing.T) {
	srv, _, _ := newPairingServer(t, nil)

	rec := postJSON(t, srv, `{"code":`)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("a malformed body = %d, want 400 (body %q)", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), claimCodeRequiredMessage) {
		t.Errorf("body %q does not carry the required-code message %q",
			rec.Body.String(), claimCodeRequiredMessage)
	}
}

// TestPairingClaimRejectsAnEmptyBody pins the absent-body case: 400, and
// specifically not 500, which is what an unguarded decode of an empty stream
// would produce.
func TestPairingClaimRejectsAnEmptyBody(t *testing.T) {
	srv, _, _ := newPairingServer(t, nil)

	rec := postJSON(t, srv, "")

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("an empty body = %d, want 400 (body %q)", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), claimCodeRequiredMessage) {
		t.Errorf("body %q does not carry the required-code message %q",
			rec.Body.String(), claimCodeRequiredMessage)
	}
}

// TestPairingClaimRejectsAnUnknownField pins DisallowUnknownFields as a
// wire-contract decision: a claim cannot override the device name fixed at mint
// time, so a client sending one is either a version skew or probing for a field
// this handler never reads, and a 400 says so once, loudly.
func TestPairingClaimRejectsAnUnknownField(t *testing.T) {
	srv, _, _ := newPairingServer(t, nil)

	rec := postJSON(t, srv, `{"code":"x","device_name":"sneaky"}`)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("a body with an unknown field = %d, want 400 (body %q)",
			rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), claimCodeRequiredMessage) {
		t.Errorf("body %q does not carry the required-code message %q",
			rec.Body.String(), claimCodeRequiredMessage)
	}
}

// TestPairingClaimRejectsAnOversizedBody pins maxClaimBodyBytes. The body is
// delivered as a raw string rather than a JSON payload, because a client
// flooding the route does not send anything well-formed.
//
// It asserts the request returns and is not a success. Whether the transport
// surfaces the ceiling as an io.ErrUnexpectedEOF (400) or the connection is
// simply dropped is a stdlib detail; what must hold is that the handler neither
// buffers the flood nor hangs, and go test's own timeout is the hang detector.
func TestPairingClaimRejectsAnOversizedBody(t *testing.T) {
	srv, _, _ := newPairingServer(t, nil)

	rec := postJSON(t, srv, strings.Repeat("a", 8192))

	if rec.Code == http.StatusOK || rec.Code == http.StatusCreated {
		t.Errorf("an 8 KiB body was accepted with %d; maxClaimBodyBytes is %d",
			rec.Code, maxClaimBodyBytes)
	}
}

// TestPairingCodeRouteIsStillNotImplemented is the mint route's companion pin,
// re-expressed after the website card MOVED the route out of /v1.
//
// WHAT CHANGED, AND WHY THE OLD REASON IS NOW FALSE. The old comment said the
// route stays registered as a 501 seam "because no route in lever is
// authenticated and the only credential that exists is a device token, which is
// circular for the first one". That reason is no longer true: the website card
// built the authenticated front door, so the mint route now lives in
// internal/web behind RequireHumanSession, mounted by the composition root at
// "/". The route MOVED — it was not deleted — and a client POSTing to
// /v1/pairing/code now sees the router's 404, which is the honest answer for a
// route that does not live in /v1 any more.
//
// WHAT THIS TEST NOW PINS. Two properties, both of which the move must not
// break:
//
//   - The 404-is-not-the-answer convention holds for routes that DO exist in
//     /v1: the claim route beside it still answers its real status (503 with no
//     Pairing service), not a 404. A router that 404s everything would pass the
//     old 501 pin and fail this one.
//   - The moved route is not silently still there: POST /v1/pairing/code is a
//     404 in JSON, the same shape every other unmatched /v1 path answers, so a
//     client that has not read the changelog gets the API's standard "no such
//     route" rather than a stale 501 that points at a backlog item that is
//     already done.
func TestPairingCodeRouteIsStillNotImplemented(t *testing.T) {
	srv, _, _ := newPairingServer(t, nil)

	// The moved route: 404, in JSON, like every other unmatched /v1 path.
	rec := serve(srv, http.MethodPost, "/v1/pairing/code")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("POST /v1/pairing/code = %d, want 404 (body %q)", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("404 Content-Type = %q, want application/json", ct)
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("body %q is not JSON: %v", rec.Body.String(), err)
	}
	if body["error"] == nil || body["error"] == "" {
		t.Errorf("body %v has no error message", body)
	}

	// The route that still exists beside it: the claim route answers its real
	// status, not a 404. This is the 404-is-not-the-answer convention, and it
	// is the half of the pin that survives any future route move.
	claim := serve(srv, http.MethodPost, "/v1/pairing/claim")
	if claim.Code == http.StatusNotFound {
		t.Errorf("POST /v1/pairing/claim = 404; a route that exists must not answer 404")
	}
}

// TestServiceSentinelChainSurvivesIntoTheHandler is the cross-package tripwire:
// internal/store's sentinel -> auth.PairingService's %w -> handlePairingClaim's
// errors.Is, in ONE test over the REAL service.
//
// Every other test in this package injects a chain whose outer "auth: claim
// pairing code" wrap is written by hand (storeClaimErr, in
// pairing_fake_store_test.go), and internal/auth's own fake injects
// message-copies of store's sentinels because auth cannot import store. Neither
// half can therefore see the service's own wrap, and the failure mode this
// covers is either half of that gap:
//
//   - the service re-wraps with %v instead of %w, or re-labels the error with an
//     auth.ErrCode* of its own, and
//   - store renames or re-identifies one of its sentinels.
//
// Either one leaves the tests that hand the service an already-wrapped chain
// green while every claim failure on the wire answers 500, because the handler's
// 410 and 409 arms match by IDENTITY and a broken chain satisfies none of them.
// The fake here injects store's ACTUAL exported values, so the chain is the real
// one end to end and this is the test that goes red.
//
// Not a duplicate of TestPairingClaimRejectsAConsumedCode or
// TestPairingClaimCollapsesANeverInsertedHashOntoTheUnknownResponse: those hand
// the service an already-wrapped chain and pin the HANDLER's arms. This one hands
// the service a bare sentinel and pins the SERVICE's half of the chain, which no
// other test in the module does.
func TestServiceSentinelChainSurvivesIntoTheHandler(t *testing.T) {
	tests := []struct {
		name string
		// sentinel is internal/store's own exported value, handed to the fake
		// BARE: no pre-wrapping, so the only %w between it and the handler's
		// errors.Is is the one auth.PairingService puts there.
		sentinel error
		want     int
	}{
		{"a hash that was never inserted", store.ErrCodeNotFound, http.StatusGone},
		{"a code already claimed", store.ErrCodeConsumed, http.StatusConflict},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv, _, _ := newPairingServer(t, tc.sentinel)

			// The handler directly rather than through Router(): what is under
			// test is the chain from the service into the classification, and
			// calling it here keeps the route wiring out of the picture.
			req := httptest.NewRequest(http.MethodPost, "/v1/pairing/claim",
				strings.NewReader(claimBody))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			srv.handlePairingClaim(rec, req)

			if rec.Code != tc.want {
				t.Fatalf("%v claim failure = %d, want %d (body %q): store's sentinel did "+
					"not survive auth.PairingService's %%w, so the handler fell through "+
					"to its 500 arm and the wire answers 500 for every claim failure",
					tc.sentinel, rec.Code, tc.want, rec.Body.String())
			}
		})
	}
}
