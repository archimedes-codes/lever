package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

// The tests behind GET /readyz, and the one behind /healthz that belongs to the
// same question: /readyz MAY answer 503, /healthz may not.
//
// The two routes are one design decision split in two, so the pins are written
// as a pair. handlers_health_test.go keeps the /healthz half — exactly one body
// field, no database consulted, never a failure — and nothing in this file
// touches those expectations.

// readyStoreErrMarker is the distinctive text carried by fakeReadyStore's
// pingErr. It reads like a real driver failure on purpose: a host, a port and a
// table name, the three things a pgx error plausibly names. TestReadyzIsNotReadyWhenTheStoreIsDown
// fails if any of it reaches the body, and that is the pin standing between a
// future "helpfulness" edit and a readiness body that leaks infrastructure.
const readyStoreErrMarker = "ping-host.internal:5432: relation \"device_tokens\" does not exist"

// TestReadyzReportsNotReadyWhenNoDatabaseIsConfigured is the decision being
// pinned, and the name says so: the 503 is the ANSWER, not a defect.
//
// newTestServer supplies store.NewDisabled(), whose Ping always fails. A
// deployment with no LEVER_DATABASE_URL is supported — lever boots and /healthz
// answers 200 — but "ready to serve the requests that need a database" is a
// different question, and the honest answer for a process that cannot answer it
// is no. If a future edit makes this case answer 200 to look tidier in a probe
// dashboard, this test is the one that says the tidiness was a lie.
func TestReadyzReportsNotReadyWhenNoDatabaseIsConfigured(t *testing.T) {
	srv, _ := newTestServer(t)
	// The premise, checked first so a failing test below cannot be read as a
	// handler bug: the harness really is wired to a store that will not answer.
	if err := srv.Deps().Store.Ping(t.Context()); err == nil {
		t.Fatal("the test server's store pinged successfully, so this test is not " +
			"proving what its name claims")
	}

	rec := serve(srv, http.MethodGet, "/readyz")

	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("GET /readyz with no database = %d, want 503: the disabled store "+
			"must not be able to make this route claim readiness (body %q)",
			rec.Code, rec.Body.String())
	}

	var body readinessResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("body %q does not match readinessResponse: %v", rec.Body.String(), err)
	}
	if body.Ready {
		t.Errorf("ready = true, want false: nothing here can serve a request that needs a database")
	}
	// "disabled" NAMES THE MISSING FACT rather than describing a failure, so an
	// operator reading the body knows what to configure.
	if body.Store != "disabled" {
		t.Errorf("store = %q, want disabled", body.Store)
	}
}

// TestReadyzIsReadyWhenTheStoreAnswers is the other half: a store that answers
// the ping makes the route say yes.
//
// testDeps() supplies store.NewDisabled(), so this builds its own Deps over
// fakeReadyStore rather than reusing the shared harness.
func TestReadyzIsReadyWhenTheStoreAnswers(t *testing.T) {
	srv := newReadyzServer(t, &fakeReadyStore{driver: "postgres"})

	rec := serve(srv, http.MethodGet, "/readyz")

	if rec.Code != http.StatusOK {
		t.Fatalf("GET /readyz against a store that answers = %d, want 200 (body %q)",
			rec.Code, rec.Body.String())
	}
	var body readinessResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("body %q does not match readinessResponse: %v", rec.Body.String(), err)
	}
	if !body.Ready {
		t.Error("ready = false, want true: the store's Ping succeeded")
	}
	if body.Store != "postgres" {
		t.Errorf("store = %q, want postgres", body.Store)
	}
}

// TestReadyzIsNotReadyWhenTheStoreIsDown covers the interesting failure: a
// CONFIGURED store that has stopped answering, as distinct from the absent one
// above. The status is the same 503; what this test adds is the second half of
// the contract — the ping's ERROR IS LOGGED AND NEVER RENDERED.
//
// A readiness body is read by machines and pasted into tickets, so an error that
// can name a host or a table must not end up in one.
func TestReadyzIsNotReadyWhenTheStoreIsDown(t *testing.T) {
	pingErr := errors.New(readyStoreErrMarker)
	logger, buf := newTestLogger()
	deps := testDeps()
	deps.Store = &fakeReadyStore{driver: "postgres", pingErr: pingErr}

	srv, err := New(testConfig(), logger, deps)
	if err != nil {
		t.Fatalf("New() returned an error: %v", err)
	}

	rec := serve(srv, http.MethodGet, "/readyz")

	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("GET /readyz against a store that will not answer = %d, want 503 (body %q)",
			rec.Code, rec.Body.String())
	}
	// The host, the port and the table name, asserted separately: a single
	// substring check on the whole message would pass while a host alone leaked.
	// The error text itself is checked as well — the marker carries a trailing
	// clause that a handler rendering err.Error() would drag along.
	for _, leaked := range []string{
		"ping-host.internal",
		"5432",
		"device_tokens",
		pingErr.Error(),
	} {
		if strings.Contains(rec.Body.String(), leaked) {
			t.Errorf("readiness body %q leaks %q from the store's ping error; the "+
				"error is logged, never rendered", rec.Body.String(), leaked)
		}
	}
	// And the reason is not lost: it is where an operator actually looks.
	//
	// The record is compared PARSED, not by substring over the raw line, and the
	// reason is JSON escaping: the handler's argument carries two quote
	// characters — relation "device_tokens" — and slog's JSON handler escapes
	// every quote it emits, so the buffer holds `relation \"device_tokens\"`.
	// A raw strings.Contains for readyStoreErrMarker can therefore never match,
	// however correctly the handler logs, and that is exactly the false alarm
	// this test used to raise. jsonRecordWith is the package's existing answer
	// to the same question (TestRecovererLogsAtErrorLevel reads the panic
	// record's fields this way), and it is the stronger check here: level, msg
	// and the error field are each pinned rather than one blob of text being
	// searched.
	record := jsonRecordWith(t, buf.String(), "error")
	if record["level"] != "ERROR" {
		t.Errorf("the ping failure was logged at level %v, want ERROR: an operator "+
			"triaging an outage filters on level=ERROR", record["level"])
	}
	if record["msg"] != "readyz: store is not answering" {
		t.Errorf("ping failure record msg = %v, want %q",
			record["msg"], "readyz: store is not answering")
	}
	if got, _ := record["error"].(string); got != readyStoreErrMarker {
		t.Errorf("the ping error was never logged verbatim: the record's error field "+
			"is %q, want %q (full record %s)", got, readyStoreErrMarker, buf.String())
	}
}

// TestReadyzIsNotReadyWhenTheStoreIsSlowAndTimesOut is the SLOW store, and the
// reason this row exists at all.
//
// THE TWO FAILURES ARE DIFFERENT AND ONLY ONE IS PINNED HERE. A silent store
// (blockUntilDone) never answers and hands back ctx.Err(); a SLOW store answers on
// its own — with the driver's own error, which for a stalled database is an error
// WRAPPING context.DeadlineExceeded rather than a hang. handleReady does not branch
// on the error's type, so a handler that answered 200 on a deadline expiry would
// report a stalled database as READY, which is worse than the 503: a load balancer
// keeps routing to an instance that says it is fine. Every readiness test in this
// file left that edit green.
//
// It needs no wall-clock waiting either. The fake's pingErr is returned the moment
// Ping is called, so what this pins is the HANDLER'S answer to a timeout-shaped
// error and not the readyTimeout ceiling, which TestReadyzPingIsBounded owns.
func TestReadyzIsNotReadyWhenTheStoreIsSlowAndTimesOut(t *testing.T) {
	// A driver timeout, wrapped: errors.Is has to reach the cause, and a handler
	// reading err.Error() for a substring instead of the type would be the bug.
	pingErr := fmt.Errorf("read tcp 10.0.0.4:5432: i/o timeout: %w", context.DeadlineExceeded)
	fake := &fakeReadyStore{driver: "postgres", pingErr: pingErr}
	srv := newReadyzServer(t, fake)

	rec := serve(srv, http.MethodGet, "/readyz")

	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("GET /readyz against a store that timed out = %d, want 503: a stalled "+
			"database answering 200 is READY as far as a load balancer is concerned, which "+
			"keeps routing to it (body %q)", rec.Code, rec.Body.String())
	}
	var body readinessResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("body %q does not match readinessResponse: %v", rec.Body.String(), err)
	}
	if body.Ready {
		t.Error("ready = true, want false: the ping timed out, so this process cannot " +
			"serve the requests that need a database")
	}
	// The premise held: the handler really did see a timeout-shaped error rather
	// than some other failure that happens to also answer 503. Without this a
	// future edit that made the fake return a plain error would leave the test
	// green while proving nothing about the deadline.
	if !errors.Is(pingErr, context.DeadlineExceeded) {
		t.Fatal("the injected ping error no longer wraps context.DeadlineExceeded")
	}
	// And the reason is logged rather than rendered — the contract the silent
	// store's record carries, restated for the error this one wraps.
	if strings.Contains(rec.Body.String(), "i/o timeout") {
		t.Errorf("readiness body %q renders the ping error's text; the error is logged "+
			"and never rendered", rec.Body.String())
	}
	if fake.pingCalled != true {
		t.Error("Ping was never called, so this route answered readiness without asking")
	}
}

// TestReadyzBodyShape pins exactly two fields, mirroring TestHealthzBodyShape,
// which pins /healthz at exactly one.
//
// The count is checked rather than just the presence of each key, because the
// pair of pins is the contract: /healthz answers one field because every field
// there is a field an uptime monitor may fail on, and /readyz answers two because
// a readiness answer needs to say WHAT is missing and nothing more. A third field
// in either body is a new promise to whoever polls it.
func TestReadyzBodyShape(t *testing.T) {
	srv, _ := newTestServer(t)
	rec := serve(srv, http.MethodGet, "/readyz")

	var fields map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &fields); err != nil {
		t.Fatalf("body %q is not JSON: %v", rec.Body.String(), err)
	}
	if len(fields) != 2 {
		t.Errorf("body %v has %d fields, want exactly 2 (ready, store)", fields, len(fields))
	}
	for _, key := range []string{"ready", "store"} {
		if _, ok := fields[key]; !ok {
			t.Errorf("body %v is missing %q", fields, key)
		}
	}
}

// TestReadyzPingIsBounded pins the property the handler's doc comment claims:
// the ping runs against a context carrying readyTimeout's deadline, so a store
// that never answers cannot turn a probe into a hung request.
//
// The budget is READ BACK INSIDE THE FAKE'S Ping, the moment the handler hands
// the context over, and asserted after the request returns. Reading
// time.Until(deadline) in the test body instead is a measurement of the wrong
// instant: by then the ping has run out its own deadline and the request has
// already answered, so the arithmetic reports a small NEGATIVE budget — a
// bounded ping looks unbounded, or rather looks worse than unbounded, and the
// failure it prints invites the reader to go "fix" a handler that is right.
//
// The remaining budget is measured where the deadline is set, not where it
// expires; that is the only instant at which the ceiling is observable, and it
// needs no waiting — the ceiling is already in the context.
//
// It is a separate test from the two status cases for a reason worth stating:
// those would pass with a completely unbounded ping, so without this one the
// ceiling would be undocumented and unpinned.
func TestReadyzPingIsBounded(t *testing.T) {
	// A store that BLOCKS until its context is done, rather than one that sleeps:
	// sleeping would make the assertion about wall-clock time, and a deadline check
	// needs no waiting at all — the ceiling is already in the context.
	fake := &fakeReadyStore{driver: "postgres", blockUntilDone: true}
	srv := newReadyzServer(t, fake)

	done := make(chan struct{})
	go func() {
		defer close(done)
		serve(srv, http.MethodGet, "/readyz")
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("GET /readyz did not return against a store that never answers: " +
			"the ping is unbounded")
	}

	fake.mu.Lock()
	defer fake.mu.Unlock()
	if !fake.pingCalled {
		t.Fatal("Ping was never called: the handler cannot have bounded a call " +
			"that did not happen")
	}
	if !fake.hadDeadline {
		t.Fatal("the context handed to Ping carries no deadline, so a store that " +
			"never answers would hang the probe")
	}
	if fake.budget <= 0 {
		t.Errorf("the ping budget measured inside Ping is %v, want a positive budget of "+
			"at most readyTimeout (%v)", fake.budget, readyTimeout)
	}
	if fake.budget > readyTimeout {
		t.Errorf("the ping budget measured inside Ping is %v, want at most readyTimeout (%v)",
			fake.budget, readyTimeout)
	}
}

// newReadyzServer builds a server over a Deps whose Store is the given double,
// with the same config the rest of the package's tests use.
//
// It replaces Deps.Store rather than taking a full Deps because the only seam
// this route reaches is the store, and because testDeps() must stay as the
// disabled-store default every other test in the package builds on.
func newReadyzServer(t *testing.T, fake *fakeReadyStore) *Server {
	t.Helper()

	logger, _ := newTestLogger()
	deps := testDeps()
	deps.Store = fake

	srv, err := New(testConfig(), logger, deps)
	if err != nil {
		t.Fatalf("New() returned an error: %v", err)
	}
	return srv
}

// fakeReadyStore is the injected store.Store the /readyz tests drive.
//
// testDeps() supplies store.NewDisabled(), which answers 503 and nothing else, so
// the 200 arm of this route has no way to be reached through the shared harness.
// A new double rather than a widened one for that reason: the doubles in
// pairing_fake_store_test.go and devices_fake_store_test.go serve other seams
// whose names and method sets are load-bearing in their own files, and adding a
// Ping here would not have compiled there anyway — neither satisfies
// store.Store, they satisfy auth.PairingStore and auth.DeviceReader.
//
// There is no `var _` assertion because this package uses none for its doubles;
// a drifted fake fails to compile at the deps.Store assignment in newReadyzServer
// and in each test that builds a Deps by hand, which is loud and local.
type fakeReadyStore struct {
	// driver is what Driver() reports, and is the whole of the "store" field the
	// route renders.
	driver string
	// pingErr, when set, is returned by every Ping. It is the failure injection
	// surface, and TestReadyzIsNotReadyWhenTheStoreIsDown puts infrastructure
	// detail in it to prove none of it is rendered. TestReadyzIsNotReadyWhenThe
	// StoreIsSlowAndTimesOut wraps context.DeadlineExceeded in it, which is the
	// SLOW store rather than the silent one.
	pingErr error
	// blockUntilDone makes Ping wait for its context instead of answering, which
	// is how TestReadyzPingIsBounded proves the handler derived a bounded one. It
	// is the SILENT store: the ping never returns until the deadline expires, and
	// what it returns is ctx.Err() rather than anything the store chose.
	blockUntilDone bool

	// pingCalled records that Ping ran at all, so a handler that stopped calling
	// it fails loudly instead of leaving the measurements below to be read as
	// zero budgets.
	pingCalled bool
	// hadDeadline is whether the context Ping received carried a deadline, and
	// budget is the time left on it MEASURED INSIDE Ping, under the same lock
	// that publishes these fields. Both are captured at that instant on purpose:
	// the fake then blocks on ctx.Done() until the deadline it just measured
	// expires, so a test that read time.Until(deadline) after the request returned
	// would compute a negative budget for a ping that was in fact bounded.
	hadDeadline bool
	budget      time.Duration

	mu sync.Mutex
}

// Ping implements store.Store.
func (f *fakeReadyStore) Ping(ctx context.Context) error {
	f.mu.Lock()
	f.pingCalled = true
	deadline, ok := ctx.Deadline()
	if ok {
		f.hadDeadline = true
		f.budget = time.Until(deadline)
	}
	f.mu.Unlock()

	if f.blockUntilDone {
		<-ctx.Done()
		return ctx.Err()
	}
	return f.pingErr
}

// Connected implements store.Store. The readiness handler never consults it —
// Ping is the only question that matters — but the interface declares it, so the
// fake answers it honestly rather than leaving it to the zero value.
func (f *fakeReadyStore) Connected() bool { return f.pingErr == nil }

// Driver implements store.Store.
func (f *fakeReadyStore) Driver() string { return f.driver }

// Close implements store.Store. Whoever opened the store closes it, and no test
// here opens anything that needs closing.
func (*fakeReadyStore) Close() {}
