// The claim route's deadline: what LEVER_CLAIM_TIMEOUT bounds, and the two halves
// of "zero means unbounded" — a configured value arms a deadline the store can
// observe expire, and a zero arms nothing at all.
//
// It is split from claim_budget_test.go, which holds that file's other subject —
// rendering a ratelimit.Decision as a 429, mounting the middleware on the claim
// leaf, and the sequential flood. Both are the budget, but one is the response to
// one request and this file is about the clock on the claim's database work;
// together they took the file well past 600 lines, and AGENTS.md says a file that
// crosses it is split in the same commit that grows it.
//
// The shared helpers (fakeLimiter, postClaim, newPairingServerWithDeps) stay in
// claim_budget_test.go; both files are in package server, so every one of them is
// visible from here.
package server

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"
)

// TestClaimPathCarriesTheConfiguredDeadline is the only proof the handler's
// WithTimeout is on the path the STORE actually sees: the deadline is observed
// from inside the store double, not inferred from the response alone.
//
// It deliberately does NOT inject context.DeadlineExceeded as the claim error.
// That would pin the error MAPPING and never exercise claimTimeout() at all,
// which is the half under test. Here the fake blocks on the context, so the test
// ends when the deadline does — no sleep, and it finishes in well under a second.
func TestClaimPathCarriesTheConfiguredDeadline(t *testing.T) {
	cfg := testConfig()
	cfg.ClaimTimeout = 50 * time.Millisecond

	deps := testDeps()
	srv, buf, fake := newPairingServerWithDeps(t, nil, deps, cfg)
	// Never closed: the deadline is what ends the wait.
	fake.block = make(chan struct{})

	rec := postClaim(srv, claimBody, nil)

	if fake.claimCtx == nil {
		t.Fatal("the store received no context, so nothing on the claim path can be bounded")
	}
	if fake.claimCtx.Err() == nil {
		t.Error("the claim path armed no deadline: ClaimTimeout was set, but the store's " +
			"context has no deadline and never expired")
	}
	if !errors.Is(fake.claimCtx.Err(), context.DeadlineExceeded) {
		t.Errorf("the claim context ended with %v, want context.DeadlineExceeded", fake.claimCtx.Err())
	}
	// The service hashed and reached the store, so the test is not passing
	// because the claim never happened.
	if len(fake.codes) != 1 {
		t.Errorf("the store saw %d claim hashes, want 1", len(fake.codes))
	}
	// A deadline expiry answers 500 through the EXISTING default arm, not a new
	// status: the design's rejection table has no home for a timeout, and
	// inventing 504 would add a status the API has never carried.
	if rec.Code != http.StatusInternalServerError {
		t.Errorf("an expired claim-path deadline = %d, want 500 (body %q)", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), claimInternalMessage) {
		t.Errorf("body %q does not carry the fixed internal message %q",
			rec.Body.String(), claimInternalMessage)
	}
	// The 500 is diagnosable, which is the same honesty the rest of the 500 arm
	// rests on.
	if !strings.Contains(buf.String(), "claim: pairing service failed") {
		t.Errorf("the deadline expiry was not logged, so the 500 is undiagnosable: %s", buf.String())
	}
	// ...and it is AUDITED, which is the half that was missing. claimRejected's
	// reason vocabulary has carried claimRejectedInternal from the day it was
	// declared, README.md lists `internal` among the five reasons a rejection
	// emits, and the 500 arm never called claimRejected -- so a deadline expiry,
	// the one failure mode this card introduces, was invisible to the level=warn
	// search an operator would actually run. The record is what makes the reason
	// a promise rather than a comment.
	//
	// The status stays 500 and no field is added: a 504 would introduce a status
	// the v1 surface has never carried (run decision D6, owned by card
	// tsk_e2171857), so only the record is new.
	record := jsonRecordWith(t, buf.String(), "reason")
	if got := record["msg"]; got != claimRejectedMsg {
		t.Errorf("msg = %v, want %q: a deadline expiry must produce the same audit record as "+
			"every other rejection", got, claimRejectedMsg)
	}
	if got := record["level"]; got != "WARN" {
		t.Errorf("level = %v, want WARN: the record has to be findable by a level=warn search", got)
	}
	if got := record["reason"]; got != claimRejectedInternal {
		t.Errorf("reason = %v, want %q", got, claimRejectedInternal)
	}
	if got := int(record["status"].(float64)); got != http.StatusInternalServerError {
		t.Errorf("status field = %d, want %d: the audit record must agree with the response",
			got, http.StatusInternalServerError)
	}
	if got := record["route"]; got != claimRoute {
		t.Errorf("route = %v, want the constant %q", got, claimRoute)
	}
}

// TestClaimPathIsUnboundedWhenTheTimeoutIsZero is the other half of "zero means
// unbounded", and it is what keeps every existing test in this package legal:
// testConfig() sets no ClaimTimeout, so nineteen newPairingServer callers must
// see no deadline at all.
//
// A zero deadline handed to context.WithTimeout would expire immediately and
// refuse every claim, which is why the call is skipped rather than given a zero.
func TestClaimPathIsUnboundedWhenTheTimeoutIsZero(t *testing.T) {
	srv, _, fake := newPairingServerWithDeps(t, nil, testDeps(), testConfig())

	rec := postClaim(srv, claimBody, nil)

	if fake.claimCtx == nil {
		t.Fatal("the store received no context at all")
	}
	select {
	case <-fake.claimCtx.Done():
		t.Error("a zero LEVER_CLAIM_TIMEOUT armed a deadline; zero means unbounded")
	default:
	}
	if rec.Code != http.StatusCreated {
		t.Errorf("an unbounded claim = %d, want 201 (body %q)", rec.Code, rec.Body.String())
	}
}

// TestClaimTimeoutPrefersTheConfiguredValue is the counterpart of
// TestShutdownTimeoutPrefersTheConfiguredValue, and the difference between them is
// the whole point: shutdownTimeout() falls back to defaultShutdownTimeout because
// a shutdown with no ceiling is a hang, while a zero claim timeout is a deliberate
// "do not bound this" and must STAY zero.
//
// It lives here rather than beside that test in server_lifecycle_test.go because
// that file is not in this task's owned set.
func TestClaimTimeoutPrefersTheConfiguredValue(t *testing.T) {
	srv, _, _ := newPairingServerWithDeps(t, nil, testDeps(), testConfig())

	if got := srv.claimTimeout(); got != 0 {
		t.Errorf("claimTimeout() = %v for a config with no ClaimTimeout, want 0: zero means "+
			"unbounded, not \"fall back to a default\"", got)
	}

	cfg := testConfig()
	cfg.ClaimTimeout = 250 * time.Millisecond
	bounded, _, _ := newPairingServerWithDeps(t, nil, testDeps(), cfg)

	if got := bounded.claimTimeout(); got != 250*time.Millisecond {
		t.Errorf("claimTimeout() = %v, want the configured %v unchanged", got, 250*time.Millisecond)
	}
}
