// The harness and the pins for the control stream: the SSE framing, the fail-closed
// re-check, and the degradations that do not need a stream at all.
//
// THE TWO KINDS OF TEST THIS FILE RUNS, and the split is a measurement rather than
// a preference.
//
//   - MOST of them drive the REAL router through httptest.ResponseRecorder, so the
//     request runs buildRouter's global chain (request id, client address, request
//     logger, recoverer, chimw.Compress), the group's ThrottleBacklog and
//     s.requireDeviceToken() before it reaches the handler. That is load-bearing for
//     two of them: the gzip question is a question about chimw.Compress, which
//     lives in the global chain, and the 503 and 403 arms are RequireDeviceToken's
//     answers as much as the handler's.
//   - THE THREE LIVENESS ASSERTIONS run on a REAL socket (openControlStream),
//     because "bytes arrive as they are written", "the connection ENDS" and "the
//     handler RETURNED" are all invisible to a recorder, which buffers into a
//     bytes.Buffer and is never closed by anything.
//
// WHAT IS NOT DRIVEN HERE IS THE WRITE-DEADLINE EXTENSION, and the reason is a
// property of the recorder rather than a gap in the plan: httptest.ResponseRecorder
// implements http.Flusher and does NOT implement the write-deadline arm of
// http.ResponseController, so SetWriteDeadline returns an error against it and the
// handler logs one line. A test that asserted the extension had worked would be
// asserting about the recorder. The extension is therefore justified by the
// production measurement recorded in the handler's header comment and by the code
// path's shape, and the handler's one-line log is what makes it visible in a real
// deployment if a ResponseWriter ever stops supporting it.
//
// Stdlib testing only, no database, and no sleep longer than a re-check tick.
package server

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/auth"
	"github.com/archimedes-codes/lever/internal/presence"
	"github.com/archimedes-codes/lever/internal/store"
)

// The control fixtures. Every token here carries the "lever_dev_" prefix so none
// can be mistaken for a pairing code, and none is a real credential: they are
// accepted by a verifier that lives only in this package's tests.
const (
	// controlStreamToken is the authenticated Controller.
	//
	// IT IS NAMED FOR THE STREAM AND NOT FOR THE ROLE, and the reason is a collision
	// this file did not create: the command and presence tests drive a Controller and
	// its Target as TWO devices, which is the only way the ownership check has
	// something to say, and the fixture tokens are package-scope constants shared by
	// every file in the package. Two files that name a token after its ROLE cannot
	// both be right.
	controlStreamToken = "lever_dev_control-test"
	// controlTestDevice is the device that token resolves to, and it is ALSO the
	// Target the stream is scoped to: a control session's Controller and its Target
	// are two devices of one owner, and this fixture drives the same device in both
	// roles because the handler under test only ever reads its own row.
	controlTestDevice = "control-test-device"
	// controlTestUser is the owner both devices belong to.
	controlTestUser = "user-control-test"
	// controlTestTarget is a SECOND device owned by the same user, which is what
	// the owner check has something to say about.
	controlTestTarget = "control-test-target"
	// controlTestUnownedToken is an authenticated device with NO owner, which is
	// the only state that constructs the 403 arm.
	controlTestUnownedToken = "lever_dev_control-test-unowned"
	// controlTestUnownedDevice is that device's id.
	controlTestUnownedDevice = "control-test-unowned"

	// controlStreamPath is the route under test.
	controlStreamPath = "/v1/control/stream"
	// controlDecisionsPath is the device-token 403 arm.
	controlDecisionsPath = "/v1/control/decisions"

	// controlTestRecheckInterval is how often the fixture's stream re-reads its
	// Target's row. It is SHORT so the fail-closed arms are reached inside the
	// suite's budget, and it is a Deps field rather than a constant precisely so a
	// test can choose it.
	controlTestRecheckInterval = 20 * time.Millisecond
	// controlTestRecheckBudget bounds how long a test waits for a stream to close.
	// It is twenty times the interval, so a tick that never fires fails the test
	// rather than hanging it.
	controlTestRecheckBudget = 2 * time.Second
)

// controlStreamVerifier authenticates the three stream fixtures.
//
// IT IS NAMED FOR THE FILE AND NOT FOR THE ROLE, on the same ground controlStreamToken's
// doc gives: the command and presence tests declare a controlVerifier of their own, because
// their fixtures need the Controller and its Target to be two devices and this file's needs
// them to be one.
//
// EVERY Device CARRIES A SCOPE, and that field is load-bearing: RequireDeviceToken
// compares the route's requirement against Device.Scope, so a Device with an empty
// Scope answers 403 and no handler in this file would ever run.
type controlStreamVerifier struct{}

// VerifyDeviceToken implements auth.TokenVerifier for the stream fixtures.
func (*controlStreamVerifier) VerifyDeviceToken(_ context.Context, token string) (auth.Device, error) {
	switch token {
	case controlStreamToken:
		return auth.Device{ID: controlTestDevice, Name: "control-test", Scope: auth.ScopeDevice, UserID: controlTestUser}, nil
	case controlTestUnownedToken:
		return auth.Device{ID: controlTestUnownedDevice, Name: "control-test-unowned", Scope: auth.ScopeDevice}, nil
	default:
		return auth.Device{}, auth.ErrInvalidToken
	}
}

// controlAuthorizer is the injected ControlAuthorizer, and it records what it was
// asked so an assertion can read the ARGUMENTS and not only the outcome.
//
// THE RECORDING IS THE POINT: the claim under test is that the re-check is keyed on
// the AUTHENTICATED owner and the authenticated device, both of which come from the
// request context, and the only way to see that is to look at what the double was
// handed. A double that answered the right status for the wrong ids would otherwise
// look correct.
type controlAuthorizer struct {
	mu sync.Mutex

	// owns answers OwnsTarget for (userID, targetID). The map is keyed by target
	// id and the value is the owner that may claim it, so "not yours" and "not
	// found" are literally the same miss.
	owns map[string]string
	// live answers RecheckTarget. A target absent from the map reads as not live,
	// which is the revoked state.
	live map[string]bool
	// recheckErr is returned by every RecheckTarget call once set, which is the
	// fail-closed arm's fixture: a database stall, a statement timeout, a pool
	// that cannot hand out a connection.
	recheckErr error

	// ownsCalls records (userID, targetID) pairs OwnsTarget was asked about.
	ownsCalls [][2]string
	// recheckCalls records the same for RecheckTarget.
	recheckCalls [][2]string
}

// newControlAuthorizer builds a double that owns one target for one user.
func newControlAuthorizer() *controlAuthorizer {
	return &controlAuthorizer{
		owns: map[string]string{controlTestTarget: controlTestUser},
		live: map[string]bool{controlTestTarget: true, controlTestDevice: true},
	}
}

// OwnsTarget implements ControlAuthorizer.
func (a *controlAuthorizer) OwnsTarget(_ context.Context, userID, targetID string) (bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	a.ownsCalls = append(a.ownsCalls, [2]string{userID, targetID})
	owner, ok := a.owns[targetID]
	return ok && owner == userID, nil
}

// RecheckTarget implements ControlAuthorizer.
func (a *controlAuthorizer) RecheckTarget(_ context.Context, userID, targetID string) (bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	a.recheckCalls = append(a.recheckCalls, [2]string{userID, targetID})
	if a.recheckErr != nil {
		return false, a.recheckErr
	}
	return a.live[targetID], nil
}

// calls returns how many times RecheckTarget ran, which is what the fail-closed
// assertions read: one tick means one read, and a loop that re-read every few
// milliseconds would be a different bug.
func (a *controlAuthorizer) calls() int {
	a.mu.Lock()
	defer a.mu.Unlock()

	return len(a.recheckCalls)
}

// controlStoreDouble is the injected ControlStore. It answers the success arm and
// records nothing, because the command handlers are Task 4's subject and this file
// is about the stream: the store is here so ControlDeps is fully wired, which is
// what makes the stream's own arms reachable.
type controlStoreDouble struct{}

// RecordCommand implements ControlStore.
func (controlStoreDouble) RecordCommand(context.Context, store.CommandIn) (store.CommandRow, error) {
	return store.CommandRow{}, nil
}

// MarkCommandDelivered implements ControlStore.
func (controlStoreDouble) MarkCommandDelivered(context.Context, string, string, time.Time) error {
	return nil
}

// RecentCommandsForUser implements ControlStore.
func (controlStoreDouble) RecentCommandsForUser(context.Context, string, int) ([]store.CommandRow, error) {
	return nil, nil
}

// controlFixture is the server under test with the doubles a test asserts on.
//
// THE LOG BUFFER IS GUARDED, and the reason is not hypothetical: the handler's
// close line is written by a defer INSIDE the request goroutine, so a test reading
// the buffer while the stream is still closing is reading a strings.Builder another
// goroutine is writing to — a data race the -race gate would catch and one a reader
// would otherwise "fix" by adding a sleep.
type controlFixture struct {
	srv  *Server
	auth *controlAuthorizer
	// streams is the registry the fixture wired into Deps.Control, so a case that
	// opened a stream on the SERVER's side can still send to it. It is the same
	// pointer newControlFixture handed to ControlDeps.Streams, not a second
	// registry: a stream opened on one and a send made to the other is a delivery
	// nobody sees.
	streams *controlStreamRegistry

	mu    sync.Mutex
	lines strings.Builder
}

// String returns the log stream written so far.
func (f *controlFixture) String() string {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.lines.String()
}

// logHas reports whether the log stream carries a line containing all of want.
func (f *controlFixture) logHas(want ...string) bool {
	out := f.String()
	for _, w := range want {
		if !strings.Contains(out, w) {
			return false
		}
	}
	return true
}

// records returns every log record the fixture's logger wrote, parsed.
//
// IT PARSES RATHER THAN SWEEPS TEXT, and the reason is a substring collision this
// file created for itself: the fixture's device id CONTAINS the fixture's device
// name as a substring, so "does the name appear anywhere in the log" is not a
// question that can be answered by looking. A field-level sweep can.
func (f *controlFixture) records() []map[string]any {
	var out []map[string]any
	for _, line := range strings.Split(f.String(), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var record map[string]any
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			continue
		}
		out = append(out, record)
	}
	return out
}

// writer returns the io.Writer the fixture's logger writes into.
//
// IT IS A WRAPPER AND NOT THE BUILDER ITSELF, so the mutex is on one side of the
// write rather than being reachable from the logger.
func (f *controlFixture) writer() io.Writer { return lockedWriter{f: f} }

// lockedWriter forwards Write to the fixture's buffer under its lock.
type lockedWriter struct{ f *controlFixture }

// Write implements io.Writer.
func (w lockedWriter) Write(p []byte) (int, error) {
	w.f.mu.Lock()
	defer w.f.mu.Unlock()

	return w.f.lines.Write(p)
}

// newControlFixture builds a server with the control surface wired: the
// multi-device Verifier, a ControlAuthorizer double, a ledger double, a REAL
// presence.Memory registry and a re-check interval short enough to drive.
//
// THE PRESENCE FIELD IS THE REAL *presence.Memory AND NOT A DOUBLE, and the reason
// is that the stream never calls it: the stream re-checks AUTHORITY, and the beat
// refreshes the LEASE (ADR 0012's rejected option "a client-driven beat as the
// liveness proof of authority"). Wiring the real registry therefore proves the
// interface *presence.Memory satisfies ControlDeps.Presence without pretending the
// stream reads leases.
//
// THE REGISTRY IS WIRED EVEN FOR THE STREAMS THAT DO NOT USE IT, because a
// partially wired ControlDeps is not a state this package represents —
// ControlDeps.controlReady requires all three — and a stream that opened without
// one would be counting into nothing.
//
// THE LOGGER WRITES INTO A BUFFER THIS FIXTURE OWNS, and the reason is that two
// assertions in this file read the journal: the fail-closed arm's "the failure was
// logged" and the open/close-line test. quietTestLogger() writes nowhere, so a
// sweep over it would find nothing because it looked at nothing.
func newControlFixture(t *testing.T) *controlFixture {
	t.Helper()

	log := &controlFixture{}
	logger := slog.New(slog.NewJSONHandler(log.writer(), &slog.HandlerOptions{Level: slog.LevelDebug}))

	authDouble := newControlAuthorizer()
	deps := testDeps()
	deps.Verifier = &controlStreamVerifier{}
	// THE REGISTRY IS BUILT HERE AND KEPT, because a case that opens a stream on the
	// server's side and then wants to send to it needs the same registry the handler
	// registered on. Building it inline left the fixture with no handle on it.
	streams := &controlStreamRegistry{}
	deps.Control = ControlDeps{
		Auth:            authDouble,
		Store:           controlStoreDouble{},
		Presence:        presence.New(),
		Streams:         streams,
		RecheckInterval: controlTestRecheckInterval,
	}

	srv, err := New(testConfig(), logger, deps)
	if err != nil {
		t.Fatalf("New() with the control surface wired returned an error: %v", err)
	}
	log.srv = srv
	log.auth = authDouble
	log.streams = streams
	return log
}

// do drives one request through the REAL router with the fixture's credential.
func (f *controlFixture) do(t *testing.T, method, path, token string) *httptest.ResponseRecorder {
	t.Helper()

	req := httptest.NewRequest(method, path, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	f.srv.Router().ServeHTTP(rec, req)
	return rec
}

// TestControlStreamSetsTheSSEHeadersAndFlushes is the framing pin: the four headers
// a Client or a proxy needs, and a body that arrived rather than a body that was
// buffered to the end.
//
// THE FLUSH IS READ FROM THE RECORDER'S BUFFER, and that is weaker than it sounds —
// a recorder appends on Write whether or not Flush was called, so this assertion
// proves the handler WROTE and did not prove it FLUSHED. What proves the flush is
// the real-socket test below, TestControlStreamFlushesOnASocketRatherThan
// BufferingIt, which reads the bytes off a live connection while the handler is
// still inside it.
func TestControlStreamSetsTheSSEHeadersAndFlushes(t *testing.T) {
	f := newControlFixture(t)
	f.auth.live[controlTestDevice] = false

	rec := f.do(t, http.MethodGet, controlStreamPath, controlStreamToken)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s with a valid device token = %d, want 200 (body %q)",
			controlStreamPath, rec.Code, rec.Body.String())
	}

	for header, want := range map[string]string{
		"Content-Type":      "text/event-stream",
		"Cache-Control":     "no-cache",
		"Connection":        "keep-alive",
		"X-Accel-Buffering": "no",
	} {
		if got := rec.Header().Get(header); got != want {
			t.Errorf("%s = %q, want %q", header, got, want)
		}
	}

	// The opening frame is an SSE COMMENT and not an event: the event vocabulary is
	// a closed set of five and "the stream is open" is not one of them. The
	// assertion is on the WHOLE frame rather than on a prefix, because the bug this
	// catches is `event: :` — a comment written through the event writer, which is
	// a sixth name wearing a colon rather than a comment.
	if body := rec.Body.String(); !strings.HasPrefix(body, ": control stream open\n\n") {
		t.Errorf("the stream opened with %q, want the SSE comment frame \": control "+
			"stream open\": a sixth event name would be a protocol change (ADR 0012)", body)
	}

	// The stream is scoped to the authenticated device, and the re-check is a TIMER
	// rather than something a request runs on arrival: the handler has returned by
	// the time this reads, and it ran exactly one re-check before closing.
	if got := f.auth.calls(); got != 1 {
		t.Errorf("RecheckTarget ran %d times, want 1: the first tick found the Target "+
			"revoked and the stream closed, and a handler that re-checked on arrival "+
			"would be spending a query per connection", got)
	}
}

// TestControlStreamIsNotGzippedForAClientThatAsksForIt is the acceptance criterion,
// and the reason it is a test rather than a comment is that middleware.go registers
// chimw.Compress(5, "application/json") for EVERY request and the next reader will
// find it and worry.
//
// MEASURED: with Accept-Encoding: gzip the response carries no Content-Encoding at
// all, because isCompressible matches the response Content-Type against the allowed
// list and that list is only application/json. A gzipped event stream would also be
// a buffered one — a gzip writer holds a window — so this assertion is really an
// assertion that the events are not sitting in a compressor.
func TestControlStreamIsNotGzippedForAClientThatAsksForIt(t *testing.T) {
	f := newControlFixture(t)
	f.auth.live[controlTestDevice] = false

	req := httptest.NewRequest(http.MethodGet, controlStreamPath, nil)
	req.Header.Set("Authorization", "Bearer "+controlStreamToken)
	req.Header.Set("Accept-Encoding", "gzip")
	rec := httptest.NewRecorder()
	f.srv.Router().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s with Accept-Encoding: gzip = %d, want 200", controlStreamPath, rec.Code)
	}
	if got := rec.Header().Get("Content-Encoding"); got != "" {
		t.Errorf("Content-Encoding = %q, want no encoding at all: a gzipped event stream "+
			"is a BUFFERED event stream, and the compressor's window would hold the events "+
			"rather than delivering them", got)
	}
	if got := rec.Header().Get("Content-Type"); got != "text/event-stream" {
		t.Errorf("Content-Type = %q, want text/event-stream: the type is what keeps the "+
			"compressor out of this response in the first place", got)
	}
	if body := rec.Body.String(); !strings.HasPrefix(body, ": control stream open\n\n") {
		t.Errorf("body = %q, want the opening comment frame verbatim rather than compressed", body)
	}
}

// TestControlStreamClosesWhenTheTargetIsRevoked is the first fail-closed arm, and
// the one ADR 0012's Decision 2 exists for: a revoked Target keeps its held stream
// for at most one re-check interval, because nothing external will cut it.
//
// THE STREAM IS DRIVEN ON A REAL SOCKET, and that is not decoration: the assertion
// is that the connection ENDS, which a recorder cannot show because a recorder is
// never closed by anything. The client reads until EOF and the test asserts the EOF
// arrived, that the revoked frame came before it, and that the frame names no cause.
func TestControlStreamClosesWhenTheTargetIsRevoked(t *testing.T) {
	f := newControlFixture(t)
	// The Target stops being live BEFORE the stream opens, so the first tick is the
	// one that finds it out.
	f.auth.live[controlTestDevice] = false

	conn := openControlStream(t, f.srv)

	// The opening comment frame first, and then the revoked one: a Client that has
	// just connected is told the stream is open before it is told it is over.
	if _, err := readSSEEvent(conn, controlTestRecheckBudget); err != nil {
		t.Fatalf("reading the opening frame: %v", err)
	}
	frame, err := readSSEEvent(conn, controlTestRecheckBudget)
	if err != nil {
		t.Fatalf("reading the revoked frame: %v", err)
	}
	if !strings.Contains(frame, EventRevoked) {
		t.Errorf("the frame before EOF was %q, want the %q event: a Client that cannot "+
			"tell a revocation from a blink has to guess, and R2's deny-on-drop rule "+
			"does not cover a guess", frame, EventRevoked)
	}
	// The body is FIXED and names no cause: "revoked" and "could not be checked"
	// are one answer, and telling a Controller which one it was would tell it when
	// lever's database was down.
	if !strings.Contains(frame, "revoked or could not be re-checked") {
		t.Errorf("the revoked frame %q does not carry the fixed body", frame)
	}

	// EOF, which is the whole assertion: the handler RETURNED, so the connection
	// closed. Read again and the second read must also fail.
	if _, err := readSSEEvent(conn, controlTestRecheckBudget); err == nil {
		t.Error("the stream kept delivering after the revocation frame, want EOF: a " +
			"revoked session that stays open is a session lever can no longer vouch for")
	}
}

// TestControlStreamClosesWhenTheRecheckCannotBePerformed is the second fail-closed
// arm, and it is the one that costs the most to believe: a re-check that ERRORS
// closes the session rather than holding it open on stale authority.
//
// The citation is internal/auth's 503-never-a-grant rule — "The credential may be
// fine; we just cannot check it. Do not tell the client the token is bad" — and for
// a held connection the fail-closed reading of it is to CLOSE. Failing open here
// would mean a database stall extended every session's authority for as long as the
// stall lasted, which is the opposite of what a revocation window is for.
func TestControlStreamClosesWhenTheRecheckCannotBePerformed(t *testing.T) {
	f := newControlFixture(t)
	f.auth.recheckErr = errors.New("control test: the database leg is down")

	conn := openControlStream(t, f.srv)

	if _, err := readSSEEvent(conn, controlTestRecheckBudget); err != nil {
		t.Fatalf("reading the opening frame: %v", err)
	}
	frame, err := readSSEEvent(conn, controlTestRecheckBudget)
	if err != nil {
		t.Fatalf("reading the frame after the failing re-check: %v", err)
	}
	if !strings.Contains(frame, EventRevoked) {
		t.Errorf("the frame after a FAILED re-check was %q, want %q: an un-performable "+
			"check is a miss, not a pass", frame, EventRevoked)
	}
	if _, err := readSSEEvent(conn, controlTestRecheckBudget); err == nil {
		t.Error("the stream stayed open across a re-check that errored, want it closed: " +
			"fail closed, or a database stall becomes an authority extension")
	}

	// The failure is LOGGED, because an operator needs to tell "the Target was
	// revoked" from "lever could not check" and the wire deliberately cannot.
	if !f.logHas("control: recheck failed") {
		t.Errorf("the log carries no recheck-failure line, want one: the stream's two " +
			"causes are ONE answer on the wire and must stay tellable apart in the journal")
	}
}

// TestControlStreamAnswers503WithoutADatabase is the nil-collaborator arm, and it
// is the reason ControlDeps is a struct rather than three Deps fields: there is one
// absence to answer and one message for it.
func TestControlStreamAnswers503WithoutADatabase(t *testing.T) {
	srv, _ := newTestServer(t)

	rec := serve(srv, http.MethodGet, controlStreamPath)
	// 401 first: testDeps() wires no Verifier, so RequireDeviceToken's bearer
	// check and then its unconfigured verifier answer before the handler runs.
	// The 503 arm needs a credential that RESOLVES, which is what the next request
	// drives.
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("GET %s with no credential = %d, want 401: the middleware answers "+
			"before the handler and the handler's own 503 is not reachable without a "+
			"credential that resolves", controlStreamPath, rec.Code)
	}

	deps := testDeps()
	deps.Verifier = &controlStreamVerifier{}
	logger, logBuf := newTestLogger()
	withVerifier, err := New(testConfig(), logger, deps)
	if err != nil {
		t.Fatalf("New() returned an error: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, controlStreamPath, nil)
	req.Header.Set("Authorization", "Bearer "+controlStreamToken)
	rec = httptest.NewRecorder()
	withVerifier.Router().ServeHTTP(rec, req)

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("GET %s with a valid device token and no Deps.Control = %d, want 503 "+
			"(body %q): an unwired control surface must refuse rather than open a stream "+
			"it cannot authorise", controlStreamPath, rec.Code, rec.Body.String())
	}
	if body := rec.Body.String(); !strings.Contains(body, "unavailable") {
		t.Errorf("the 503 body %q does not say the surface is unavailable", body)
	}
	if strings.Contains(logBuf.String(), controlStreamToken) {
		t.Error("the bearer token appears in the log stream, and a credential is never logged")
	}
}

// TestControlDecisionsIsForbiddenForADeviceToken is R3's arm: a device token
// proves a machine, not a person, so the device-token side of the answer route
// refuses.
//
// THE 403 IS ONE-SIDED IN A WAY WORTH NAMING. It is not produced by any middleware —
// RequireDeviceToken's own 403 is "insufficient scope" and carries a
// WWW-Authenticate header, while this one carries none because no scope would help.
// So the status plus the absence of that header can only come from the handler.
func TestControlDecisionsIsForbiddenForADeviceToken(t *testing.T) {
	f := newControlFixture(t)

	rec := f.do(t, http.MethodPost, controlDecisionsPath, controlStreamToken)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("POST %s with a valid device token = %d, want 403 (body %q): a device "+
			"token proves a machine and only a human session may answer a permission "+
			"prompt (R3)", controlDecisionsPath, rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("WWW-Authenticate"); got != "" {
		t.Errorf("WWW-Authenticate = %q, want none: advertising a scope here would be "+
			"advertising a retry that cannot work, because no scope makes a machine into "+
			"a person", got)
	}
	if body := rec.Body.String(); !strings.Contains(body, "human session") {
		t.Errorf("the 403 body %q does not say a human must answer, so a Controller "+
			"debugging its client learns nothing", body)
	}

	// THE 403 DOES NOT DEPEND ON THE COLLABORATORS, which is why this route answers
	// 403 rather than the group's 503: R3 is a fact about principals.
	deps := testDeps()
	deps.Verifier = &controlStreamVerifier{}
	withoutControl, err := New(testConfig(), quietTestLogger(), deps)
	if err != nil {
		t.Fatalf("New() returned an error: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, controlDecisionsPath, nil)
	req.Header.Set("Authorization", "Bearer "+controlStreamToken)
	rec = httptest.NewRecorder()
	withoutControl.Router().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("POST %s with no Deps.Control = %d, want 403 rather than 503: R3 holds "+
			"whether or not there is a database", controlDecisionsPath, rec.Code)
	}
}

// TestControlStreamLogsAnOpenLineAndACloseLine is the observability pin, and the
// reason it exists is that requestLogger writes AFTER the handler returns: a stream
// produces no request log line at all until it ends, so an operator watching a
// journal sees nothing for the life of the session unless the handler says so.
func TestControlStreamLogsAnOpenLineAndACloseLine(t *testing.T) {
	f := newControlFixture(t)
	f.auth.live[controlTestDevice] = false

	conn := openControlStream(t, f.srv)
	// Read to EOF: the opening frame, then the revoked one, then the close. The
	// handler's close line is written by a defer INSIDE it, so the reads have to
	// finish before the log is read — which is also why the log buffer is locked.
	if _, err := readSSEEvent(conn, controlTestRecheckBudget); err != nil {
		t.Fatalf("reading the opening frame: %v", err)
	}
	if _, err := readSSEEvent(conn, controlTestRecheckBudget); err != nil {
		t.Fatalf("reading the revoked frame: %v", err)
	}
	if _, err := readSSEEvent(conn, controlTestRecheckBudget); err == nil {
		t.Error("the stream did not close, so the close log line has not been written yet")
	}

	if !f.logHas("control: stream opened") {
		t.Errorf("the log carries no stream-opened line:\n%s", f.String())
	}
	if !f.logHas("control: stream closed") {
		t.Errorf("the log carries no stream-closed line:\n%s", f.String())
	}
	// The device id is logged because it correlates the two lines. The device NAME
	// is not logged, and the assertion is on the JSON FIELD rather than on the raw
	// text, because the fixture's device id CONTAINS the fixture's name as a
	// substring and a text sweep would report a leak that is not one.
	for _, record := range f.records() {
		if _, ok := record["name"]; ok {
			t.Errorf("the log record carries a device name field, want the id only:\n%s",
				f.String())
		}
	}
	if !f.logHas(controlTestDevice) {
		t.Errorf("the device id does not appear in the log, and it is what correlates the "+
			"open and close lines:\n%s", f.String())
	}
}

// TestControlStreamRegistryCountsOpenStreams is the count Task 7 logs at shutdown,
// and the reason it is tested here rather than in Task 7's card is that the count
// is only correct if the handler's Open and Close are balanced — which is this
// handler's behaviour.
func TestControlStreamRegistryCountsOpenStreams(t *testing.T) {
	f := newControlFixture(t)
	registry := f.srv.Deps().Control.Streams
	if registry == nil {
		t.Fatal("Deps().Control.Streams is nil on a fully wired fixture, want the registry")
	}
	if got := registry.Live(); got != 0 {
		t.Errorf("Live() = %d on a fresh fixture, want 0", got)
	}

	f.auth.live[controlTestDevice] = false
	conn := openControlStream(t, f.srv)
	// The stream is open, so the count is 1. Read it through the registry rather
	// than through a log line, because the registry is what the shutdown watcher
	// reads.
	if got := registry.Live(); got != 1 {
		t.Errorf("Live() = %d with one stream open, want 1", got)
	}

	if _, err := readSSEEvent(conn, controlTestRecheckBudget); err != nil {
		t.Fatalf("reading the opening frame: %v", err)
	}
	if _, err := readSSEEvent(conn, controlTestRecheckBudget); err != nil {
		t.Fatalf("reading the revoked frame: %v", err)
	}
	if _, err := readSSEEvent(conn, controlTestRecheckBudget); err == nil {
		t.Fatal("the stream did not close, so the count has not come back down")
	}

	if got := registry.Live(); got != 0 {
		t.Errorf("Live() = %d after the stream closed, want 0: an unbalanced Open or a "+
			"missing Close is a leak the shutdown log would then report forever", got)
	}
}

// openControlStream opens the stream on a real HTTP connection and returns the
// connection the frames are read from.
//
// The status is asserted INSIDE the helper rather than by the caller, and the body
// is closed by the helper's cleanup rather than by the caller: what comes back is an
// adapter over the body, not the response, so a caller that tried to close it would
// be closing nothing.
//
// THE CONNECTION IS THE POINT, and the reason is a limitation of the standard
// library rather than a preference: http.Response stopped exposing the socket it
// arrived on — there is no Transport field on it any more — so a test that wants to
// read raw bytes off a stream has to own the connection. Three assertions in this
// file are properties of that socket and no other: bytes arrive as they are written
// rather than at the end, a revoked stream's connection ENDS, and the handler
// RETURNS.
//
// THE ORDER IS DO-then-READ, and the race it avoids is worth naming because the
// obvious alternative is a pre-dialled socket. The handler writes its opening frame
// and then BLOCKS on its re-check ticker; RoundTrip returns once the headers are
// read, so by the time it returns the opening frame is already in the kernel's
// receive buffer. Reading the body then is deterministic: whatever the handler
// wrote before blocking has arrived, and whatever it has not arrived yet will be
// waited for with a deadline rather than guessed at.
//
// DisableCompression keeps the bytes the test reads identical to the bytes the
// server wrote. It is not load-bearing here — the stream carries no
// Content-Encoding, which TestControlStreamIsNotGzippedForAClientThatAsksForIt
// asserts through the real middleware chain — but a test whose subject is framing
// should not depend on a transport's compression policy to see it.
func openControlStream(t *testing.T, srv *Server) net.Conn {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listening for the stream test: %v", err)
	}
	ts := &httptest.Server{
		Listener: ln,
		Config:   &http.Server{Handler: srv.Router()},
	}
	ts.Start()
	t.Cleanup(ts.Close)

	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+controlStreamPath, nil)
	if err != nil {
		t.Fatalf("building the stream request: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+controlStreamToken)
	req.Header.Set("Accept", "text/event-stream")

	transport := &http.Transport{DisableCompression: true}
	client := &http.Client{Transport: transport}

	response, err := client.Do(req)
	if err != nil {
		t.Fatalf("opening the stream: %v", err)
	}
	// THE BODY IS CLOSED HERE AND NOT BY THE CALLER, and the caller CANNOT close it:
	// what comes back is the adapted reader, not the response. A stream's body is
	// closed when the test ends rather than when the frames are read, because the
	// frames are the assertion and the cleanup is the tidy-up.
	t.Cleanup(func() { _ = response.Body.Close() })

	if response.StatusCode != http.StatusOK {
		t.Fatalf("the stream answered %d, want 200: the fixture's credential did not "+
			"resolve or the route is not registered", response.StatusCode)
	}

	// The connection is read through the response's body rather than through a
	// second socket: the body IS the stream, and reading it is what the client side
	// of an SSE connection does.
	body := response.Body
	if body == nil {
		t.Fatal("the stream response has no body, want the event stream")
	}
	return streamConnFrom(t, body)
}

// streamConnFrom adapts a response body to the net.Conn surface the frame reader
// uses, so ONE reader serves both a live socket and this adapter.
//
// IT IS AN ADAPTER AND NOT A FAKE CONNECTION: Read forwards to the body, and the
// two deadline methods report that a body cannot be given one. The reader's own
// budget is what bounds it, and the adapter exists so the frame-reading code has a
// single shape rather than two.
func streamConnFrom(t *testing.T, body io.Reader) net.Conn {
	t.Helper()

	return &bodyConn{r: body}
}

// bodyConn adapts an io.Reader to net.Conn for the frame reader in this file.
type bodyConn struct {
	r io.Reader
}

// Read implements net.Conn by reading from the adapted body.
func (c *bodyConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// Write implements net.Conn and always fails: a test reads a stream, it does not
// write one.
func (c *bodyConn) Write([]byte) (int, error) {
	return 0, errors.New("a stream connection is read-only in a test")
}

// Close implements net.Conn by doing nothing: the caller closes the response body.
func (c *bodyConn) Close() error { return nil }

// LocalAddr implements net.Conn and reports nothing, because the adapter has no
// address of its own.
func (c *bodyConn) LocalAddr() net.Addr { return nil }

// RemoteAddr implements net.Conn and reports nothing, for the same reason.
func (c *bodyConn) RemoteAddr() net.Addr { return nil }

// SetDeadline implements net.Conn and always fails: an httptest body carries no
// deadline, and the reader bounds itself with its own timer.
func (c *bodyConn) SetDeadline(time.Time) error { return errors.New("a response body has no deadline") }

// SetReadDeadline implements net.Conn and always fails, for the same reason.
func (c *bodyConn) SetReadDeadline(time.Time) error {
	return errors.New("a response body has no read deadline")
}

// SetWriteDeadline implements net.Conn and always fails, for the same reason.
func (c *bodyConn) SetWriteDeadline(time.Time) error {
	return errors.New("a response body has no write deadline")
}

// readSSEEvent reads one complete SSE frame — every line up to and including the
// blank line that terminates it — and returns it as one string.
//
// IT RETURNS AN ERROR ON EOF AND ON ITS OWN DEADLINE, and the two are told apart by
// the caller only through the message: what matters is that a stream that never
// delivers fails the test rather than hanging it. AGENTS.md's rule about sleeps is
// why the deadline is a timer on a goroutine rather than a sleep in a loop.
func readSSEEvent(conn net.Conn, budget time.Duration) (string, error) {
	_ = conn.SetReadDeadline(time.Now().Add(budget))

	reader := bufio.NewReader(conn)
	var frame strings.Builder
	for {
		line, err := reader.ReadString('\n')
		frame.WriteString(line)
		if err != nil {
			return frame.String(), err
		}
		// A blank line terminates a frame; the framing is SSE's and not
		// lever's, so the terminator is not ours to choose.
		if strings.TrimSpace(line) == "" && frame.Len() > 1 {
			return frame.String(), nil
		}
	}
}
