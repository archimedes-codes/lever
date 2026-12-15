// The open-stream registry's own pins, and the zero-value guards around it.
//
// WHY A FILE OF ITS OWN WHEN THE REGISTRY IS ONE COUNTER. Two subjects live here
// and neither belongs in the stream's test file: the registry's arithmetic (which
// is what Task 7 logs at shutdown, so a wrong number is a wrong log line rather
// than a wrong response), and the two zero-value guards that make a missing
// collaborator set answer 503 rather than panic. The stream's own behaviour —
// headers, framing, the fail-closed re-check — is in handlers_control_stream_test.go,
// and splitting them is AGENTS.md's rule about a test file covering more than one
// subject rather than a line count.
//
// THE RACE IS THE REASON THE ARITHMETIC IS TESTED CONCURRENTLY. The registry is
// read by a shutdown watcher while request goroutines open and close streams, and
// `make ci` runs the suite under -race, so the concurrent test below is the one
// that would catch a future field added to this type without a lock.
//
// Stdlib testing only.
package server

import (
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/presence"
)

// TestControlStreamRegistryCountsUpDown is the arithmetic, in the order a session
// happens in: open, open again, close, close.
func TestControlStreamRegistryCountsUpDown(t *testing.T) {
	var registry controlStreamRegistry
	if got := registry.Live(); got != 0 {
		t.Fatalf("Live() on the zero value = %d, want 0: a registry nobody opened is a "+
			"registry with no streams, and the zero value is what makes that true without "+
			"an init", got)
	}

	if got := registry.Open(); got != 1 {
		t.Errorf("the first Open() returned %d, want 1", got)
	}
	if got := registry.Open(); got != 2 {
		t.Errorf("the second Open() returned %d, want 2: the return value is the count "+
			"INCLUDING this stream, so a caller can log it without a second read that "+
			"would race", got)
	}

	registry.Close()
	if got := registry.Live(); got != 1 {
		t.Errorf("Live() = %d after one of two streams closed, want 1", got)
	}
	registry.Close()
	if got := registry.Live(); got != 0 {
		t.Errorf("Live() = %d after both closed, want 0", got)
	}
}

// TestControlStreamRegistryIsSafeUnderConcurrentOpenAndClose is the -race pin, and
// its subject is the TYPE rather than a behaviour: a future field added to the
// registry without a lock is what this catches.
//
// The counts are checked at the end rather than sampled during the run, because a
// concurrent sampler cannot tell a correct count from a racy one — only the
// final balance and the race detector can.
func TestControlStreamRegistryIsSafeUnderConcurrentOpenAndClose(t *testing.T) {
	var registry controlStreamRegistry

	const goroutines = 8
	const perGoroutine = 16

	var wg sync.WaitGroup
	wg.Add(goroutines)
	for range goroutines {
		go func() {
			defer wg.Done()
			for range perGoroutine {
				registry.Open()
				registry.Close()
			}
		}()
	}
	wg.Wait()

	if got := registry.Live(); got != 0 {
		t.Errorf("Live() = %d after %d balanced open/close pairs, want 0", got,
			goroutines*perGoroutine)
	}
}

// TestControlStreamRegistryNilIsZeroAndNotAPanic is the nil-registry guard, and it
// is worth a test rather than a comment because the nil is a REAL state: a
// deployment with no database has no control surface, and the shutdown watcher
// reads this count while the process is already exiting. A panic there would turn a
// bounded shutdown into a crash.
func TestControlStreamRegistryNilIsZeroAndNotAPanic(t *testing.T) {
	var registry *controlStreamRegistry

	if got := registry.Live(); got != 0 {
		t.Errorf("a nil registry's Live() = %d, want 0", got)
	}
	if got := registry.Open(); got != 0 {
		t.Errorf("a nil registry's Open() = %d, want 0: nothing is being counted", got)
	}
	// Close on a nil registry must not panic either, and the only way to assert
	// that is to call it.
	registry.Close()
}

// TestControlDepsZeroMeansThirtySeconds pins the interval default, and the reason
// it is a test is that the number is ADR 0012's: it is the worst-case window in
// which a revoked Target keeps a held stream open, and a default that drifted to
// zero would make every re-check fire as fast as the ticker allows.
func TestControlDepsZeroMeansThirtySeconds(t *testing.T) {
	if got := (ControlDeps{}).controlRecheckInterval(); got != 30*time.Second {
		t.Errorf("a zero RecheckInterval resolved to %v, want 30s: ADR 0012 Decision 2 "+
			"names the number and it is the revocation window an operator is told about", got)
	}

	// A configured interval is used as given, and a NEGATIVE one is defaulted too
	// rather than passed through: time.NewTicker panics on a non-positive
	// interval, and a panic in a request goroutine is the one failure mode this
	// package has no answer for.
	if got := (ControlDeps{RecheckInterval: 5 * time.Second}).controlRecheckInterval(); got != 5*time.Second {
		t.Errorf("a configured RecheckInterval resolved to %v, want 5s", got)
	}
	if got := (ControlDeps{RecheckInterval: -time.Second}).controlRecheckInterval(); got != 30*time.Second {
		t.Errorf("a negative RecheckInterval resolved to %v, want the 30s default: "+
			"time.NewTicker panics on a non-positive interval", got)
	}
}

// TestControlDepsReadyRequiresAllThree is the all-or-nothing rule ControlDeps' doc
// states: a partially wired control surface is not a state this package
// represents, so Deps.Control carries all three collaborators or none of them.
//
// THE STREAM'S 503 ARM IS WHAT THIS GUARD BUYES. Without it a ControlDeps with a
// nil Auth would open a stream that could never re-authorise itself, which is a
// session lever cannot vouch for and a nil dereference on the first tick.
func TestControlDepsReadyRequiresAllThree(t *testing.T) {
	complete := ControlDeps{
		Auth:     newControlAuthorizer(),
		Store:    controlStoreDouble{},
		Presence: presence.New(),
	}
	if !complete.controlReady() {
		t.Fatal("a fully wired ControlDeps reports not ready, and every control route " +
			"would answer 503 on a deployment that has a database")
	}

	for name, partial := range map[string]ControlDeps{
		"no Auth":     {Store: controlStoreDouble{}, Presence: presence.New()},
		"no Store":    {Auth: newControlAuthorizer(), Presence: presence.New()},
		"no Presence": {Auth: newControlAuthorizer(), Store: controlStoreDouble{}},
		"nothing":     {},
	} {
		if partial.controlReady() {
			t.Errorf("a ControlDeps with %s reports ready, want not ready: the three "+
				"collaborators are one subject", name)
		}
	}

	// A nil *ControlDeps is not a state Deps can hold — the field is a value — but
	// the method is on a pointer receiver, so the guard is what keeps a caller that
	// passes one from reading through a nil.
	var nilDeps *ControlDeps
	if nilDeps.controlReady() {
		t.Error("a nil *ControlDeps reports ready, want not ready")
	}
}

// TestControlStreamRoutePatternSurvivesTheHandlerIsTheOnechiRecycles is the pin on
// the chi lifecycle fact the handler's log line depends on.
//
// chi's Mux.ServeHTTP takes a *chi.Context from a sync pool, serves the request and
// PUTS IT BACK when ServeHTTP returns (mux.go), so anything read from it after the
// handler returns may belong to a DIFFERENT request. The handler therefore reads
// the pattern at open time; this test proves the read returns the real pattern
// through the real router rather than an empty string, which is the half a reader
// would otherwise have to take on trust.
func TestControlStreamRoutePatternSurvivesTheHandlerIsTheOnechiRecycles(t *testing.T) {
	f := newControlFixture(t)
	f.auth.live[controlTestDevice] = false

	rec := f.do(t, http.MethodGet, controlStreamPath, controlTestToken)
	if rec.Code != 200 {
		t.Fatalf("GET %s = %d, want 200", controlStreamPath, rec.Code)
	}
	if !f.logHas(controlStreamPath) {
		t.Errorf("the log carries no route pattern, want %q: chi recycles its routing "+
			"context into a pool when ServeHTTP returns, so the pattern has to be read at "+
			"open time or not at all\n%s", controlStreamPath, f.String())
	}
}
