// Tests for the two self-management routes: GET and DELETE /v1/devices/current.
//
// The doubles and the harness live in devices_fake_store_test.go, split off when
// this file passed 680 lines and crossed AGENTS.md's 600-line tripwire. This file
// is the tests; that one is the injection surface.
//
// Every case here needs a wired auth.TokenVerifier, except the 401 arm, which is
// unreachable through Router() and is driven directly.
//
// testDeps() supplies no Verifier and no Devices, and that is what keeps the
// nil-collaborator cases expressible: a request to /v1/devices/current answers
// 503 from the middleware and the handler never runs, until a case wires the
// fake verifier the way TestDeviceHandlersLogNeitherTheToken does. newDevicesServer
// is that wiring, and do() on the harness it returns is what makes the wired cases
// reachable at all. The 401 arm is the exception in both directions — the
// middleware guarantees a device on every route in the group, so the arm cannot
// be reached through the router and is driven by calling the handler directly.
//
// This paragraph used to carry a count ("seven of the eight"), and it was wrong
// while three tests went uncounted. A number about the file rots on every added
// case and catches nothing when it rots, so none goes back here.

package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/auth"
)

// TestCurrentDeviceAnswersTheRow pins the success response: 200, and a body
// carrying the device's own name and creation time.
func TestCurrentDeviceAnswersTheRow(t *testing.T) {
	_, _, d := newDevicesServer(t, testDeviceUserID)

	rec := d.do(t, http.MethodGet, devicesPath)

	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s = %d, want 200 (body %q)", devicesPath, rec.Code, rec.Body.String())
	}
	var body currentDeviceResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("body %q does not match currentDeviceResponse: %v", rec.Body.String(), err)
	}
	if body.Name != testDeviceName {
		t.Errorf("name = %q, want %q", body.Name, testDeviceName)
	}
	if !body.CreatedAt.Equal(d.reader.createdAt) {
		t.Errorf("created_at = %v, want the reader's %v", body.CreatedAt, d.reader.createdAt)
	}
}

// TestCurrentDeviceCarriesExactlyFiveKeys is the wire contract's other half:
// the body carries id, name, created_at, last_used_at and owner_id, and NOTHING else.
//
// revoked_at is asserted absent by name. It is not an oversight and must not be
// re-added: a device reaching this route is authenticated, therefore not revoked,
// because the store read filters revoked_at IS NULL — so the field would be a
// constant null on every successful response, and a field that cannot carry
// information is worse than no field.
//
// owner_id is the total-sync AAD's user half: it is IDENTITY, never a credential
// (auth.Device.UserID's own doc says it is safe to log beside ID and Name), and
// it comes from the AUTHENTICATING device's context value — the same place Name
// is read from — so there is no new store query behind it. A device with no
// owner answers the empty string; TestCurrentDeviceAnswersAnUnownedDeviceWithAnEmptyOwnerID
// pins that arm through a settable fake, so this assertion is about the key SET
// and that one is about the VALUE.
//
// The key-set assertion follows handlers_pairing_test.go's convention of decoding
// into map[string]json.RawMessage rather than a struct, because a struct cannot
// notice a key it has no field for.
func TestCurrentDeviceCarriesExactlyFiveKeys(t *testing.T) {
	_, _, d := newDevicesServer(t, testDeviceUserID)

	rec := d.do(t, http.MethodGet, devicesPath)

	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s = %d, want 200 (body %q)", devicesPath, rec.Code, rec.Body.String())
	}

	var keys map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &keys); err != nil {
		t.Fatalf("body %q is not a JSON object: %v", rec.Body.String(), err)
	}
	if len(keys) != 5 {
		t.Errorf("body %q carries %d keys %v, want exactly 5", rec.Body.String(), len(keys), keys)
	}
	for _, want := range []string{"id", "name", "created_at", "last_used_at", "owner_id"} {
		if _, ok := keys[want]; !ok {
			t.Errorf("body %q is missing the %q key", rec.Body.String(), want)
		}
	}
	if raw, ok := keys["owner_id"]; ok && string(raw) != fmt.Sprintf("%q", testDeviceUserID) {
		t.Errorf("owner_id = %s, want the owning user's id %q: the value comes from "+
			"auth.DeviceFrom(r.Context())'s UserID, which the fake verifier stamped "+
			"with testDeviceUserID — anything else means the handler invented or "+
			"hardcoded it", raw, testDeviceUserID)
	}
	if _, ok := keys["revoked_at"]; ok {
		t.Errorf("body %q carries a revoked_at key; a device that reached this route is "+
			"authenticated and therefore not revoked, so the field could only ever be null",
			rec.Body.String())
	}
	if raw, ok := keys["id"]; ok {
		if string(raw) == "" || string(raw) == `""` {
			t.Errorf("id = %s, want the device's own id: the response carries the "+
				"authenticating device's identity, not an empty string", raw)
		}
	}
}

// TestCurrentDeviceAnswersAnUnownedDeviceWithAnEmptyOwnerID pins the unowned arm
// of owner_id: a device whose row carries no owner answers the key PRESENT and
// EMPTY, never absent and never the device id or name wearing an owner's clothes.
//
// The unowned variant is built by passing "" as newDevicesServer's userID, so the
// fake verifier injects an unowned Device — the same value auth.Device.UserID's
// doc says an unowned row carries. This test is what makes the arm non-vacuous:
// fakeDeviceVerifier's userID is a settable field precisely so a handler that
// hardcoded "" (or, worse, the device id or name) would fail here instead of the
// whole suite staying green.
func TestCurrentDeviceAnswersAnUnownedDeviceWithAnEmptyOwnerID(t *testing.T) {
	_, _, d := newDevicesServer(t, "")

	rec := d.do(t, http.MethodGet, devicesPath)

	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s = %d, want 200 (body %q)", devicesPath, rec.Code, rec.Body.String())
	}

	var keys map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &keys); err != nil {
		t.Fatalf("body %q is not a JSON object: %v", rec.Body.String(), err)
	}
	raw, ok := keys["owner_id"]
	if !ok {
		t.Fatalf("body %q is missing the owner_id key; an unowned device must still "+
			"answer the key, with an empty string as its value", rec.Body.String())
	}
	if string(raw) != `""` {
		t.Errorf("owner_id = %s for an unowned device, want the empty string: a client "+
			"sealing records under a non-empty owner here would authenticate them under "+
			"a user that owns nothing", raw)
	}
}

// TestCurrentDeviceRendersLastUsedAtAsNullOrAnRFC3339String pins both arms of the
// nullable field, because they are the two things a client actually branches on
// and they look nothing alike on the wire: JSON null versus a timestamp string.
//
// The null arm is the one worth its own test. A *time.Time that was assembled as
// a zero time.Time rather than left nil renders as "0001-01-01T00:00:00Z", which
// a client could read as a real timestamp meaning "the device has never been seen
// since the beginning of time" instead of "never seen". The distinction is the
// field's entire purpose.
func TestCurrentDeviceRendersLastUsedAtAsNullOrAnRFC3339String(t *testing.T) {
	seen := time.Date(2026, 3, 9, 18, 4, 5, 0, time.UTC)

	tests := []struct {
		name     string
		lastUsed *time.Time
		wantNull bool
	}{
		{"never seen since the column existed", nil, true},
		{"seen recently", &seen, false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, _, d := newDevicesServer(t, testDeviceUserID)
			d.reader.lastUsedAt = tc.lastUsed

			rec := d.do(t, http.MethodGet, devicesPath)
			if rec.Code != http.StatusOK {
				t.Fatalf("GET %s = %d, want 200 (body %q)", devicesPath, rec.Code, rec.Body.String())
			}

			var keys map[string]json.RawMessage
			if err := json.Unmarshal(rec.Body.Bytes(), &keys); err != nil {
				t.Fatalf("body %q is not a JSON object: %v", rec.Body.String(), err)
			}
			raw, ok := keys["last_used_at"]
			if !ok {
				t.Fatalf("body %q is missing the last_used_at key", rec.Body.String())
			}

			switch {
			case tc.wantNull:
				if string(raw) != "null" {
					t.Errorf("last_used_at = %s, want JSON null for a device never seen", raw)
				}
			case strings.HasPrefix(string(raw), `"0001-01-01`):
				t.Errorf("last_used_at = %s: a nil *time.Time assembled as a zero time "+
					"leaks a timestamp where the contract says null", raw)
			default:
				var rendered string
				if err := json.Unmarshal(raw, &rendered); err != nil {
					t.Fatalf("last_used_at = %s is neither null nor a string: %v", raw, err)
				}
				got, err := time.Parse(time.RFC3339, rendered)
				if err != nil {
					t.Fatalf("last_used_at = %s is not an RFC 3339 timestamp: %v", raw, err)
				}
				if !got.Equal(*tc.lastUsed) {
					t.Errorf("last_used_at = %v, want %v", got, *tc.lastUsed)
				}
			}
		})
	}
}

// TestCurrentDeviceReadsTheDevicesOwnID pins where the device id comes from: the
// request context, put there by RequireDeviceToken, and NOT the URL.
//
// There is no path parameter on this route and none may ever be added, so the
// assertion is on the value the reader received — it must be the id the verifier
// injected. A handler that took an id from a path parameter, or that passed the
// zero Device{}, would ask for something else and fail here.
func TestCurrentDeviceReadsTheDevicesOwnID(t *testing.T) {
	_, _, d := newDevicesServer(t, testDeviceUserID)

	rec := d.do(t, http.MethodGet, devicesPath)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s = %d, want 200 (body %q)", devicesPath, rec.Code, rec.Body.String())
	}

	if len(d.reader.reads) != 1 {
		t.Fatalf("reader received %d reads %v, want exactly 1", len(d.reader.reads), d.reader.reads)
	}
	if d.reader.reads[0] != testDeviceID {
		t.Errorf("reader was asked for %q, want the context's device id %q: the id comes "+
			"from auth.DeviceFrom(r.Context()), never from the URL", d.reader.reads[0], testDeviceID)
	}
}

// TestCurrentDeviceWithoutADeviceServiceIsUnavailable pins the deployment with no
// database on the read side: Deps.Devices is nil, so there is no row to read and
// the route answers 503 with its own named message.
//
// The fake Verifier is wired on purpose. WITHOUT it the group's middleware
// answers 503 first with the middleware's own body ("token lookup failed") and
// this handler never runs, so devicesUnavailableMessage would be unreachable and
// the assertion below would fail. Two 503s from two different layers are not the
// same fact, and this test is about the handler's.
func TestCurrentDeviceWithoutADeviceServiceIsUnavailable(t *testing.T) {
	_, _, d := newDevicesServer(t, testDeviceUserID)
	d.srv.deps.Devices = nil

	rec := d.do(t, http.MethodGet, devicesPath)

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("GET %s with a nil Devices = %d, want 503 (body %q)",
			devicesPath, rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), devicesUnavailableMessage) {
		t.Errorf("body %q does not carry the fixed unavailable message %q; a body saying "+
			"%q means the middleware answered and the handler never ran",
			rec.Body.String(), devicesUnavailableMessage, "token lookup failed")
	}
	if len(d.reader.reads) != 0 {
		t.Errorf("reader received %d reads with no service wired, want 0", len(d.reader.reads))
	}
}

// TestCurrentDeviceReportsAnInternalFailureWithoutLeaking is the
// respond.go contract, checked on the one route that has never had to honour it:
// a reader failure answers 500, the body carries the file's named constant, and
// NONE of the error's own text reaches the client.
//
// The assertion most likely to be skipped is the absence check, and it is the one
// that matters. A driver error can carry a host, a database name, a constraint or
// a DSN fragment; respond.go:42-44 forbids passing a wrapped error to respondError
// for exactly that reason. The error IS logged, which is the other half and what
// makes a 500 diagnosable — a log line carrying a driver message is ordinary.
//
// It also pins that no store sentinel is branched on: the injected error looks
// sentinel-shaped and answers 500, because this card exports none and errors.Is
// matches by identity, so a locally-declared sentinel with store-shaped text
// would never match a real store's value anyway.
func TestCurrentDeviceReportsAnInternalFailureWithoutLeaking(t *testing.T) {
	const driverText = "dial tcp 10.0.0.7:5432: password authentication failed for user lever"

	_, buf, d := newDevicesServer(t, testDeviceUserID)
	d.reader.err = fmt.Errorf("store: read current device: %w", errors.New(driverText))

	rec := d.do(t, http.MethodGet, devicesPath)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("a reader failure = %d, want 500 (body %q)", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), devicesInternalMessage) {
		t.Errorf("body %q does not carry the fixed internal message %q",
			rec.Body.String(), devicesInternalMessage)
	}
	for _, leak := range []string{"hunter2", "10.0.0.7", "5432", "password authentication", driverText} {
		if strings.Contains(rec.Body.String(), leak) {
			t.Errorf("response leaks %q: %s", leak, rec.Body.String())
		}
	}
	// The error really was logged, so the 500 is diagnosable rather than silent.
	// Without this, the "no leak" assertion above would pass vacuously the day
	// the handler stopped logging.
	out := buf.String()
	if !strings.Contains(out, "devices: current device failed") {
		t.Errorf("the reader failure was not logged, so the 500 is undiagnosable: %s", out)
	}
}

// TestRevokeCurrentDeviceAnswersNoContentWithNoMessage pins the revoke's shape:
// 204, a JSON Content-Type like every other response in this package, and NO
// message of any kind in the body.
//
// The body is asserted EMPTY, because it is: respondJSON special-cases the two
// statuses RFC 9110 declares bodyless and writes no payload at all on them
// (respond.go), so the recorder and a real client agree. This assertion used to
// accept "null or empty", and its comment used to explain why — respondJSON
// marshalled nil to "null" and chi did not strip a 204's body, so the recorder
// saw four bytes no client would ever read. That explanation is now false and was
// removed with it; the reason it existed was measurement, and the measurement is
// what found the defect.
//
// What survives from the old version is the property it was protecting: no
// message can ride along. An empty body is asserted by LENGTH rather than by
// string, and the three message constants are then asserted absent, so a body
// that reappeared carrying a message would fail here rather than pass as
// "not-null".
func TestRevokeCurrentDeviceAnswersNoContentWithNoMessage(t *testing.T) {
	_, _, d := newDevicesServer(t, testDeviceUserID)

	rec := d.do(t, http.MethodDelete, devicesPath)

	if rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE %s = %d, want 204 (body %q)", devicesPath, rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("Content-Type = %q, want application/json: every response in this "+
			"package carries it, the 404 and the 405 included", ct)
	}

	if body := rec.Body.String(); body != "" {
		t.Errorf("DELETE %s answered a %d-byte body %q; RFC 9110 says a 204 carries no "+
			"body, and respondJSON writes none on it", devicesPath, len(body), body)
	}
	// The three message constants must not appear anywhere on this route: there
	// is no message, and a body carrying one would mean a failure was reported
	// as a success.
	for _, message := range []string{devicesUnavailableMessage, devicesUnauthenticatedMessage, devicesInternalMessage} {
		if strings.Contains(rec.Body.String(), message) {
			t.Errorf("body %q carries the message %q on a 204", rec.Body.String(), message)
		}
	}
}

// TestRevokeCurrentDeviceRevokesTheContextsDevice pins the two halves of the
// revoke's self-scoping in one test: the store was called with the CONTEXT's
// device id, and called exactly once.
//
// The existing PairingService.RevokeDevice is reached, untouched — this asserts on
// the id that reached the store, which is the only observable that distinguishes
// "the handler revoked me" from "the handler revoked something else".
func TestRevokeCurrentDeviceRevokesTheContextsDevice(t *testing.T) {
	_, _, d := newDevicesServer(t, testDeviceUserID)

	rec := d.do(t, http.MethodDelete, devicesPath)

	if rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE %s = %d, want 204 (body %q)", devicesPath, rec.Code, rec.Body.String())
	}
	if len(d.pairingStore.revoked) != 1 {
		t.Fatalf("store revoked %v, want exactly one revoke", d.pairingStore.revoked)
	}
	if d.pairingStore.revoked[0] != testDeviceID {
		t.Errorf("store revoked %q, want the context's device id %q",
			d.pairingStore.revoked[0], testDeviceID)
	}
	// The read service is not involved in a revoke, and reaching it would mean
	// the handler spent a second query on a route that needs none.
	if len(d.reader.reads) != 0 {
		t.Errorf("reader received %d reads on the revoke route, want 0", len(d.reader.reads))
	}
}

// TestRevokeCurrentDeviceWithoutAPairingServiceIsUnavailable pins the nil
// collaborator on the revoke side: with Deps.Pairing nil there is no
// revocation to stamp, and the route answers 503 with the SAME message the read
// handler uses.
//
// One constant for both routes is deliberate. It is the same fact — no database
// is configured — reported by two handlers, and ErrStoreUnavailable's own doc
// names the 503-versus-501 distinction that puts it here rather than anywhere
// else.
func TestRevokeCurrentDeviceWithoutAPairingServiceIsUnavailable(t *testing.T) {
	_, _, d := newDevicesServer(t, testDeviceUserID)
	d.srv.deps.Pairing = nil

	rec := d.do(t, http.MethodDelete, devicesPath)

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("DELETE %s with a nil Pairing = %d, want 503 (body %q)",
			devicesPath, rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), devicesUnavailableMessage) {
		t.Errorf("body %q does not carry the fixed unavailable message %q",
			rec.Body.String(), devicesUnavailableMessage)
	}
	if len(d.pairingStore.revoked) != 0 {
		t.Errorf("store revoked %v with no service wired, want nothing", d.pairingStore.revoked)
	}
}

// TestRevokeCurrentDeviceReportsAnInternalFailureWithoutLeaking pins the revoke's
// catch-all: anything the service returns that is not ErrStoreUnavailable answers
// 500 with the fixed message and none of the error's text.
//
// The zero-row case (errDeviceNotRevocable) is NOT what this injects and cannot
// be: it is unexported, it stays unexported, and it is unreachable here because
// the row was authenticated and active one statement ago. What the injected error
// stands in for is a driver failure, which is the realistic non-503 case.
func TestRevokeCurrentDeviceReportsAnInternalFailureWithoutLeaking(t *testing.T) {
	const driverText = "pq: cannot execute UPDATE in a read-only transaction on db-7"

	_, buf, d := newDevicesServer(t, testDeviceUserID)
	d.pairingStore.revokeErr = fmt.Errorf("store: revoke device: %w", errors.New(driverText))

	rec := d.do(t, http.MethodDelete, devicesPath)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("a revoke failure = %d, want 500 (body %q)", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), devicesInternalMessage) {
		t.Errorf("body %q does not carry the fixed internal message %q",
			rec.Body.String(), devicesInternalMessage)
	}
	for _, leak := range []string{"read-only transaction", "db-7", driverText} {
		if strings.Contains(rec.Body.String(), leak) {
			t.Errorf("response leaks %q: %s", leak, rec.Body.String())
		}
	}
	// The error was logged, so the 500 is diagnosable rather than silent.
	if !strings.Contains(buf.String(), "devices: revoke current device failed") {
		t.Errorf("the revoke failure was not logged, so the 500 is undiagnosable: %s",
			buf.String())
	}
}

// TestDeviceHandlersLogNeitherTheTokenNorThePairingStoreSecret is the hygiene
// property, checked over the WHOLE log buffer rather than the last record: a
// device token is shown once and only its hash is stored, so a log line carrying
// one is a leak at any level, debug included.
//
// The secret is the bearer token the fake verifier accepted, which is the value
// the middleware passed straight through to it and the value nothing downstream
// may write. The route pattern, the method, the status and the device id are all
// legitimately present, and this test says so by asserting the id IS logged.
func TestDeviceHandlersLogNeitherTheToken(t *testing.T) {
	for _, tc := range []struct {
		name   string
		method string
	}{
		{"read", http.MethodGet},
		{"revoke", http.MethodDelete},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logger, buf := newTestLogger()
			reader := &fakeDeviceReader{name: testDeviceName, createdAt: time.Now()}
			pairingStore := &fakeDevicePairingStore{}
			verifier := &fakeDeviceVerifier{}

			deps := testDeps()
			deps.Verifier = verifier
			deps.Devices = auth.NewDeviceService(reader, logger)
			deps.Pairing = auth.NewPairingService(pairingStore, logger)

			srv, err := New(testConfig(), logger, deps)
			if err != nil {
				t.Fatalf("New() returned an error: %v", err)
			}
			rec := func() *httptest.ResponseRecorder {
				req := httptest.NewRequest(tc.method, devicesPath, nil)
				req.Header.Set("Authorization", "Bearer "+testDeviceToken)
				out := httptest.NewRecorder()
				srv.Router().ServeHTTP(out, req)
				return out
			}()

			if rec.Code != http.StatusOK && rec.Code != http.StatusNoContent {
				t.Fatalf("%s %s = %d, want a success; this test needs one to assert about "+
					"(body %q)", tc.method, devicesPath, rec.Code, rec.Body.String())
			}

			out := buf.String()
			if strings.Contains(out, testDeviceToken) {
				t.Errorf("log stream leaks the bearer token %q: %s", testDeviceToken, out)
			}
			if len(verifier.tokens) != 1 || verifier.tokens[0] != testDeviceToken {
				t.Errorf("verifier received %v, want exactly [%s]: the test is not driving "+
					"the credential it claims to", verifier.tokens, testDeviceToken)
			}
			// The device id IS logged, and saying so keeps the "no token"
			// assertion above from passing vacuously on a stream that logged
			// nothing at all.
			if !strings.Contains(out, testDeviceID) {
				t.Errorf("log stream %q does not name the device id, so it logged neither "+
					"the credential nor the identity the request was about", out)
			}
		})
	}
}

// TestCurrentDeviceWithoutADeviceInContextIsUnauthenticated covers the handler's
// defensive arm, and it can ONLY be reached by driving the handler directly.
//
// Through Router() the arm is unreachable by construction: RequireDeviceToken
// guarantees a device is in the context on every route in the group, and
// auth.DeviceFrom's own doc says so. The branch still earns its two lines, because
// a handler that silently proceeded with a zero Device{} would query for the empty
// id and return a confusing answer about a device that does not exist.
//
// Driving the handler directly is the pattern handlers_pairing_test.go's
// TestServiceSentinelChainSurvivesIntoTheHandler uses, and it carries the
// documented caveat that a directly-driven request has no request id:
// RequestIDFrom returns "" because the middleware that would have attached one
// never ran. Nothing here asserts a request id, for that reason.
func TestCurrentDeviceWithoutADeviceInContextIsUnauthenticated(t *testing.T) {
	_, _, d := newDevicesServer(t, testDeviceUserID)

	rec := httptest.NewRecorder()
	d.srv.handleCurrentDevice(rec, httptest.NewRequest(http.MethodGet, devicesPath, nil))

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("GET %s with no device in the context = %d, want 401 (body %q)",
			devicesPath, rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), devicesUnauthenticatedMessage) {
		t.Errorf("body %q does not carry the fixed unauthenticated message %q",
			rec.Body.String(), devicesUnauthenticatedMessage)
	}
	if len(d.reader.reads) != 0 {
		t.Errorf("reader received %d reads for a request with no device in its context, "+
			"want 0: the handler must not query for an empty id", len(d.reader.reads))
	}
}

// TestRevokeCurrentDeviceIsUnavailableWhenTheServiceHasNoStore pins the one arm
// of the revoke's error switch that no other test can reach: a REAL
// *auth.PairingService whose STORE is nil, which is the state
// auth.ErrStoreUnavailable's own doc argues about and the handler's 503 arm
// exists to report.
//
// WHY IT NEEDS ITS OWN CONSTRUCTION. Both existing 503 tests are already
// meaningful and neither can be stretched to cover this one:
//
//   - TestRevokeCurrentDeviceWithoutAPairingServiceIsUnavailable sets
//     Deps.Pairing itself to nil, so it exercises the handler's FIRST guard —
//     the service is absent, and no error ever comes back from anything.
//   - TestRevokeCurrentDeviceReportsAnInternalFailureWithoutLeaking DOES
//     discriminate the sentinel arm from the catch-all, and was verified to:
//     injecting ErrStoreUnavailable into revokeErr fails it with "a revoke
//     failure = 503, want 500". But it cannot be FEED a sentinel, because
//     fakeDevicePairingStore is a non-nil pointer, so RevokeDevice's
//     `s.store == nil` guard (internal/auth/pairing.go:520) never fires and
//     revokeErr can only ever carry whatever the test wrote into it.
//
// So "non-nil service, nil store" — the one shape that reaches
// errors.Is(err, auth.ErrStoreUnavailable) through real code — was unreachable
// through the whole suite. Two mutants proved it: swapping that arm's sentinel
// for auth.ErrNotImplemented, and for auth.ErrInvalidToken, each left every
// package green. Both are caught here now.
//
// The fix is to build the server the way TestDeviceHandlersLogNeitherTheToken
// does rather than through newDevicesServer, and hand the constructor a service
// over a NIL store. That is also the shape a real no-database deployment has.
//
// WHY THE SERVICE IS NOT TESTED HERE. internal/auth already pins the service
// half of this (TestPairingServiceWithNoStoreFailsLoudlyWithoutPanicking asserts
// the error IS ErrStoreUnavailable and is not ErrNotImplemented). This test is
// about the HANDLER's response to it: the status code and the fixed message.
// Do not add the auth-side test a second time.
func TestRevokeCurrentDeviceIsUnavailableWhenTheServiceHasNoStore(t *testing.T) {
	logger, _ := newTestLogger()

	deps := testDeps()
	// The fake verifier, so the group's middleware authenticates the request and
	// puts a device in the context. Without it the middleware answers 503 with
	// the middleware's own body and this handler never runs.
	deps.Verifier = &fakeDeviceVerifier{}
	// A real PairingService over a NIL store: the state the handler's sentinel
	// arm exists for, which fakeDevicePairingStore can never produce because it
	// is itself a non-nil pointer.
	deps.Pairing = auth.NewPairingService(nil, logger)
	// No Devices. The revoke handler never reads it, and leaving it nil keeps
	// this case about one collaborator rather than two.

	srv, err := New(testConfig(), logger, deps)
	if err != nil {
		t.Fatalf("New() returned an error: %v", err)
	}

	// Driving the request by hand rather than through devicesServer.do, which
	// belongs to a harness whose store doubles this test deliberately does not
	// have. Same router, same chain, same group middleware.
	req := httptest.NewRequest(http.MethodDelete, devicesPath, nil)
	req.Header.Set("Authorization", "Bearer "+testDeviceToken)
	rec := httptest.NewRecorder()
	srv.Router().ServeHTTP(rec, req)

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("DELETE %s with a service over a nil store = %d, want 503 (body %q): "+
			"the handler's ErrStoreUnavailable arm answered something else, which is the "+
			"arm two surviving mutants proved was unpinned", devicesPath, rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), devicesUnavailableMessage) {
		t.Errorf("body %q does not carry the fixed unavailable message %q, so the 503 came "+
			"from a layer that is not this arm: %q is the middleware's",
			rec.Body.String(), devicesUnavailableMessage, "token lookup failed")
	}
}
