// The router-driven harness the control-command and control-presence cases are driven through,
// and the reason it exists is the bug this card's fan-in fixed.
//
// THE HARNESS DRIVES THE REAL ROUTER. The two sibling cards ran in separate worktrees and this
// harness was written against a worktree where routes.go had no /v1/control entries yet, so it
// called the handler funcs DIRECTLY and staged the device in a process-wide map. auth.DeviceFrom
// reads AUTH'S OWN unexported context key and not that map, so every case took the handler's
// defensive 401 arm and proved nothing — a whole file of tests green on the wrong reason. Task 3
// registered the seven routes, so the requests now go through srv.Router(): buildRouter's global
// chain, the group's throttle, s.requireDeviceToken() and scope_resolver.go's table all run
// before a handler does. Every status these tests assert is a status the real chain can produce.
//
// THE PRESENCE REGISTRY IS THE REAL presence.Memory AND NOT A FAKE, because the lease is a leaf
// package with no database and no clock of its own: a fake would re-implement the expiry rule
// under test instead of exercising it, and the real one takes `now` as an argument so these
// tests drive a value rather than sleeping.
//
// THE STREAMS FIELD IS A REAL REGISTRY WITH NO STREAMS IN IT, and that default is the 202 case:
// a Target with a live lease and no open stream is the state the at-most-once design is about,
// and it is the state a harness that silently opened one would hide. The cases that need a
// DELIVERED command open one through the registry — see streamForTarget — and the case that
// needs a wedged one fills it — see wedgeStream.
//
// THE PROCESS-WIDE COUNTER IS RESET IN THE CONSTRUCTOR, and the reason is that the bound is a
// package-level value by design: a case that fills it would otherwise fill it for every case
// that runs after it. See resetOutstandingBound.
package server

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/config"
	"github.com/archimedes-codes/lever/internal/presence"
)

// controlHarness is the wired control surface these tests drive.
type controlHarness struct {
	// srv is the server under test, carrying a wired control surface and a REAL
	// router, so every request runs the middleware chain before it reaches a
	// handler.
	srv *Server
	// authz is the injected authorizer.
	authz *controlFakeAuth
	// ledger is the injected command ledger.
	ledger *controlFakeStore
	// presence is the REAL lease registry the beats and the liveness check go
	// through.
	presence *presence.Memory
	// streams is the REAL open-stream registry, empty unless a case opened one.
	streams *controlStreamRegistry
	// limiter is the injected rate seam, and it is NIL unless a case installed
	// one: a nil field is the "no bound is applied" deployment state. The type is
	// the controlCommandRateLimiter interface so a case can install a real
	// ratelimit.Memory as well as the fake.
	limiter controlCommandRateLimiter
	// log is the harness's log stream. The mutex inside it is what makes reading it
	// safe while a stream a case opened may still be draining.
	log *lockedBuffer
}

// controlOverrides is the injection surface one case needs. It is a struct rather than a column
// of arguments because a case wants one of them and not the others.
type controlOverrides struct {
	// limiter, when non-nil, is installed as Deps.Control.Rate. It is OPT-IN and the
	// default is nil, which is the state a deployment with no budget is in. The type is
	// the controlCommandRateLimiter INTERFACE, not *controlFakeLimiter, so a case can
	// install a REAL ratelimit.Memory (the production limiter) as well as the fake.
	limiter controlCommandRateLimiter
	// recordErr, when set, makes every RecordCommand fail with it.
	recordErr error
	// markErr, when set, makes every MarkCommandDelivered fail with it.
	markErr error
	// recentErr, when set, makes every RecentCommandsForUser fail with it.
	recentErr error
	// noControl, when set, leaves Deps.Control unwired — the no-database deployment
	// the 503 arm stands in for.
	noControl bool
	// production enables LEVER_ENV=prod and an HTTPS LEVER_BASE_URL for the
	// pin-distribution guard. The request channel is still set independently by
	// the test, so a plaintext request cannot pass merely by changing config.
	production bool
	// trustedProxies is the allowlist used by the real router middleware.
	trustedProxies []netip.Prefix
	// presenceTTL, when non-zero, is installed as Deps.Control.PresenceTTL — the
	// field LEVER_PRESENCE_TTL lands in. ZERO IS THE DEFAULT and it is the default
	// on purpose: a harness that filled a TTL of its own would hide the resolver's
	// zero case, which is a deployment state (nobody set the key) and not a fixture.
	// The one case that needs a configured value asks for one through this field, so
	// the assertion is that the value a caller set is the value the beat used.
	presenceTTL time.Duration
}

// newControlHarness builds the server the control routes are served by, with controlUserA's
// live Target seeded so the happy path has one.
func newControlHarness(t *testing.T) *controlHarness {
	t.Helper()

	h, _ := newControlHarnessLogged(t, controlOverrides{})
	return h
}

// resetOutstandingBound empties the process-wide outstanding-command counter for the fixture's
// Controller, and it is called by every harness construction.
//
// THE COUNTER IS A PACKAGE-LEVEL VALUE AND THE BOUND IS THE ONE THING A TEST CAN LEAK
// BETWEEN CASES. controlOutstandingCommands is deliberate — "it is NOT configuration", and a
// per-Deps field would imply a caller can vary it — so a case that drives thirty commands past
// a wedged Target fills it for good unless something empties it. Doing it in the constructor
// rather than in each case is the direction that cannot be forgotten: every case starts from
// "this Controller holds nothing", which is the state a fresh process is in.
//
// THE DRAIN IS THE PRODUCTION RELEASE'S OWN FLOOR, so a double reset cannot drive the count
// negative and hand a later case backlog room it never earned.
func resetOutstandingBound(controllerID string) {
	controlOutstandingCommands.controlDrain(controllerID)
}

// newControlHarnessLogged builds the same harness under an override set and returns it beside
// the buffer its logger writes into.
func newControlHarnessLogged(t *testing.T, overrides controlOverrides) (*controlHarness, *lockedBuffer) {
	t.Helper()

	resetOutstandingBound(controlDeviceA)

	h := &controlHarness{
		authz:    &controlFakeAuth{owns: map[string]bool{controlUserA + "/" + controlDeviceB: true}},
		ledger:   newControlFakeStore(),
		presence: presence.New(),
		streams:  &controlStreamRegistry{},
		limiter:  overrides.limiter,
		log:      &lockedBuffer{},
	}
	h.ledger.recordErr = overrides.recordErr
	h.ledger.markErr = overrides.markErr
	h.ledger.recentErr = overrides.recentErr

	// controlDeviceB is controlUserA's live Target, and its lease is what step (2)
	// reads. The beat is against THE WALL CLOCK and not against a named instant, because this
	// is the one lease a case must find live at the instant the handlers read it, and the
	// handlers all read time.Now() — a lease seeded against a fixed instant had expired before
	// any request ran and every control-command case answered 409. The TTL is
	// controlTestSeedTTL, an hour, so it is live at either clock: "live by construction"
	// holds for whichever of the two is read. The will is controlWillOffline, one of the
	// three the beat handler's vocabulary accepts.
	if _, err := h.presence.Beat(t.Context(), controlDeviceB, controlUserA, "studio-desktop",
		controlWillOffline, nil, nil, time.Now(), controlTestSeedTTL); err != nil {
		t.Fatalf("seeding the live lease: %v", err)
	}

	deps := testDeps()
	deps.Verifier = &controlVerifier{}
	if !overrides.noControl {
		// THE STREAMS FIELD IS THE REGISTRY, and it is the SAME value the shutdown log
		// line would read: one field, both duties, which is the decision this card
		// settled. A Rate is installed only when a case asked for one, because a nil
		// field is the "no bound applied" state and a typed-nil fake would answer
		// `!= nil` and then panic on the call.
		deps.Control = ControlDeps{
			Auth:            h.authz,
			Store:           h.ledger,
			Presence:        h.presence,
			Streams:         h.streams,
			RecheckInterval: controlTestRecheckInterval,
			// THE LEASE TTL IS THE CONFIGURED ONE OR THE RESOLVER'S, and the field is
			// filled from the override rather than from a fixture constant so the
			// default case is the resolver's zero case: an operator who never set
			// LEVER_PRESENCE_TTL lands here with a zero PresenceTTL and gets 45 s.
			PresenceTTL: overrides.presenceTTL,
		}
		if h.limiter != nil {
			deps.Control.Rate = h.limiter
		}
	}

	logger := slog.New(slog.NewJSONHandler(h.log, &slog.HandlerOptions{Level: slog.LevelDebug}))
	cfg := testConfig()
	cfg.TrustedProxies = overrides.trustedProxies
	if overrides.production {
		cfg.Env = config.EnvProd
		cfg.BaseURL = "https://lever.example.com"
	}
	srv, err := New(cfg, logger, deps)
	if err != nil {
		t.Fatalf("New() with the control surface wired returned an error: %v", err)
	}
	h.srv = srv
	return h, h.log
}

// lockedBuffer is the io.Writer and the read surface the harness's log assertions go through.
//
// IT IS LOCKED AND NOT A BARE bytes.Buffer, and the reason is that the harness's requests are
// synchronous but the CONTROL SURFACE IS NOT: a stream a case opened is still draining on its
// own goroutine, and `make ci` runs -race. One mutex on one buffer is the cheap way to be
// certain rather than the expensive way to be wrong.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

// Write implements io.Writer.
func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.buf.Write(p)
}

// String returns the log stream written so far.
func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.buf.String()
}

// postCommand drives POST /v1/control/commands under the fixture's Controller.
func (h *controlHarness) postCommand(t *testing.T, body string) *httptest.ResponseRecorder {
	t.Helper()
	return h.postTo(t, h.srv, controlCommandsPath, controlTestToken, body)
}

// getRecent drives GET /v1/control/commands/recent under the fixture's Controller.
func (h *controlHarness) getRecent(t *testing.T, query string) *httptest.ResponseRecorder {
	t.Helper()
	return h.requestTo(t, h.srv, http.MethodGet, controlRecentCommandsPath+query, controlTestToken, "")
}

// beat drives POST /v1/control/beat under the fixture's Controller.
func (h *controlHarness) beat(t *testing.T, body string) *httptest.ResponseRecorder {
	t.Helper()
	return h.postTo(t, h.srv, controlBeatPath, controlTestToken, body)
}

// release drives POST /v1/control/release under the fixture's Controller.
func (h *controlHarness) release(t *testing.T) *httptest.ResponseRecorder {
	t.Helper()
	return h.postTo(t, h.srv, controlReleasePath, controlTestToken, "")
}

// targets drives GET /v1/control/targets under the fixture's Controller.
func (h *controlHarness) targets(t *testing.T, query string) *httptest.ResponseRecorder {
	t.Helper()
	return h.requestTo(t, h.srv, http.MethodGet, controlTargetsPath+query, controlTestToken, "")
}

// beatWithRequest drives one beat with an already-built request, allowing a
// test to set TLS state or proxy headers explicitly.
func (h *controlHarness) beatWithRequest(t *testing.T, req *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	h.srv.Router().ServeHTTP(rec, req)
	return rec
}

// targetsWithRequest drives one relist with an already-built request, allowing
// a test to set TLS state or proxy headers explicitly.
func (h *controlHarness) targetsWithRequest(t *testing.T, req *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	h.srv.Router().ServeHTTP(rec, req)
	return rec
}

// postTo drives one POST through a named server's REAL router.
func (h *controlHarness) postTo(t *testing.T, srv *Server, path, token, body string) *httptest.ResponseRecorder {
	t.Helper()
	return h.requestTo(t, srv, http.MethodPost, path, token, body)
}

// requestTo drives one request through a named server's REAL router and returns the recorder.
//
// An empty body is an empty body rather than no body at all, and every control route answers
// the same 400 for both, so there is nothing for the distinction to hide.
func (h *controlHarness) requestTo(t *testing.T, srv *Server, method, path, token, body string) *httptest.ResponseRecorder {
	t.Helper()

	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	srv.Router().ServeHTTP(rec, req)
	return rec
}

// streamForTarget opens a stream for targetID on the harness's registry and returns its handle,
// so a case can drive step (5)'s DELIVERED arm without standing up a real SSE session.
//
// IT OPENS A REGISTRY ENTRY AND NOT A CONNECTION, and that is the honest shape of the double:
// the handler's step (5) writes to the registry, and what the registry does with the frame is
// handlers_control_stream_test.go's subject. A case that needs the frame to reach a live client
// opens a real stream there instead — control_wire_frame_test.go does, and it sends through the
// fixture's registry rather than this harness's, because the stream it opens registers on the
// SERVER's registry and a handle from a different registry would never be written to.
func (h *controlHarness) streamForTarget(t *testing.T, targetID string) *controlStream {
	t.Helper()

	stream, _ := h.streams.Open(targetID)
	if stream == nil {
		t.Fatalf("opening a stream for %q returned no handle", targetID)
	}
	return stream
}

// drain returns every frame queued for a stream, which is how a case reads what step (5)
// actually wrote rather than only that it wrote. Each frame is a ControlFrame — the
// event name and the data payload together.
func (h *controlHarness) drain(t *testing.T, stream *controlStream) []ControlFrame {
	t.Helper()

	var frames []ControlFrame
	for {
		select {
		case frame := <-stream.out:
			frames = append(frames, frame)
		default:
			return frames
		}
	}
}

// wedgeStream fills the stream registered for targetID to capacity, so the next send to it is
// refused with errControlStreamQueueFull.
//
// IT IS A FIXTURE AND NOT A FAKE, and that is the point: the 502 arm is driven by a Target that
// stopped reading rather than by a double that was told to fail. The frames pushed in are the
// registry's own, so a change to the queue's shape shows up here as a wrong count rather than as
// a test that quietly stopped exercising the arm.
func wedgeStream(t *testing.T, h *controlHarness, targetID string) {
	t.Helper()

	// ONE stream, opened here rather than by the caller: the state under test is "a
	// Target has exactly one stream and it is not reading", and a caller that opened a
	// second one would leave the scan somewhere else to deliver to.
	stream, _ := h.streams.Open(targetID)
	if stream == nil {
		t.Fatalf("opening a stream for %q returned no handle", targetID)
	}
	for range controlStreamQueueDepth {
		select {
		case stream.out <- ControlFrame{Event: EventCommand, Data: "a frame that will never be read"}:
		default:
			// A queue that was already full is the state this fixture builds, so
			// stopping here is correct rather than an error.
			return
		}
	}
}

// controlResponseBodyField returns the string one JSON field of a response body carries, or
// "null" when the body parsed and carries no readable string there.
//
// IT EXISTS BECAUSE A SUBSTRING SWEEP OVER A BODY IS NOT AN ASSERTION ABOUT A FIELD. The
// verb-refusal case wants to prove no legal verb was ACCEPTED, and the body that proves it is
// the error body, whose message names all five verbs on purpose — a sweep for "stop" therefore
// matches a message that is correct. Reading the echoed field is the assertion that means what
// it says.
//
// THE TWO FAILURE ANSWERS ARE DIFFERENT ON PURPOSE, and the split is controlResponseBodyNumber's
// own rule applied here: "" is a body that is not JSON at all — an assertion the caller cannot
// make sense of — while "null" is a body that parsed and has no such string field in it. The
// earlier shape returned "" for BOTH, so an unparseable body read identically to a body that
// parsed and carried nothing: a caller comparing against "" passed on a missing field without
// having proved the body was JSON at all. WHAT THE SPLIT DOES NOT DO, and the distinction is
// worth stating because it is the one a reader would assume: a TYPO'D field name still answers
// "null", indistinguishable from an absent field, because both are "parsed, no readable string
// there". Measured on this tree, not reasoned. A caller comparing against a literal message
// matches neither spelling, so neither can pass by accident.
func controlResponseBodyField(t *testing.T, body, field string) string {
	t.Helper()

	var decoded map[string]any
	if err := json.Unmarshal([]byte(body), &decoded); err != nil {
		return ""
	}
	value, ok := decoded[field].(string)
	if !ok {
		return "null"
	}
	return value
}

// controlResponseBodyNumber returns one JSON NUMBER field of a response body, spelled the way
// the body spells it, or "null" when the body parsed and carries no such number.
//
// IT IS A SECOND HELPER AND NOT AN EXTENSION OF controlResponseBodyField, and the reason is a
// fact about encoding/json rather than about this field: a decoded JSON number is a float64, so
// the string type assertion the sibling makes fails on it and the sibling answers "null" for a
// numeric field — which reads as "no such field" rather than as the number's value, and is
// silently the wrong reading for a caller that wanted the number. The audit route's `limit`
// echo is exactly such a field, and the case that reads it is
// TestControlRecentCommandsRefusesAndClampsItsLimit.
//
// Re-spelling the number through json.Marshal is the one form that survives both an echo of 500
// and an echo of "500", and a caller compares it against strconv.Itoa of the cap so a cap that
// moves moves the assertion with it. THE TWO FAILURE ANSWERS ARE DIFFERENT ON PURPOSE: "" is a
// body that is not JSON at all, which is an assertion the caller cannot make sense of, while
// "null" is a body that parsed and has no such number in it. A caller comparing against
// strconv.Itoa of an integer matches neither, so neither spelling can pass by accident.
func controlResponseBodyNumber(t *testing.T, body, field string) string {
	t.Helper()

	var decoded map[string]any
	if err := json.Unmarshal([]byte(body), &decoded); err != nil {
		return ""
	}
	value, ok := decoded[field]
	if !ok {
		return "null"
	}
	spelled, err := json.Marshal(value)
	if err != nil {
		return ""
	}
	return string(spelled)
}

// commandBody builds a command body. The id, target and verb are the three fields the route
// declares, and there is no fourth for a caller to add by accident.
func commandBody(commandID, targetID, verb string) string {
	return `{"command_id":"` + commandID + `","target_id":"` + targetID + `","verb":"` + verb + `"}`
}
