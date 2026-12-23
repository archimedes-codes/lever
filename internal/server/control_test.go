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
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/presence"
	"github.com/archimedes-codes/lever/internal/store"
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

	first, got := registry.Open("device-a")
	if got != 1 {
		t.Errorf("the first Open() returned %d, want 1", got)
	}
	second, got := registry.Open("device-b")
	if got != 2 {
		t.Errorf("the second Open() returned %d, want 2: the return value is the count "+
			"INCLUDING this stream, so a caller can log it without a second read that "+
			"would race", got)
	}

	registry.controlRelease(first)
	if got := registry.Live(); got != 1 {
		t.Errorf("Live() = %d after one of two streams closed, want 1", got)
	}
	registry.controlRelease(second)
	if got := registry.Live(); got != 0 {
		t.Errorf("Live() = %d after both closed, want 0", got)
	}
}

// TestControlStreamRegistryCloseIsPerStreamAndNotPerTarget is the handle's whole
// reason for existing, and it is the case a device-id-keyed map cannot express.
//
// ONE DEVICE, TWO STREAMS — a Controller that reconnects before anything has noticed
// the old connection — and closing one must leave the other counted and reachable. A map
// keyed on the target id would have deregistered both.
func TestControlStreamRegistryCloseIsPerStreamAndNotPerTarget(t *testing.T) {
	registry := &controlStreamRegistry{}

	first, _ := registry.Open("device-a")
	second, _ := registry.Open("device-a")

	registry.controlRelease(first)
	if got := registry.Live(); got != 1 {
		t.Fatalf("Live() = %d after closing one of two streams for the same device, want 1", got)
	}

	// The surviving stream is still the delivery target, which is the half that
	// matters: a count that stayed right while the delivery went nowhere would be a
	// quieter bug than a count that went wrong.
	delivered, err := registry.SendCommand(t.Context(), "device-a",
		store.CommandRow{CommandID: "cmd-alive", TargetID: "device-a", Verb: "status"})
	if err != nil {
		t.Fatalf("SendCommand returned an error on the surviving stream: %v", err)
	}
	if !delivered {
		t.Error("SendCommand reported no stream for a device that still has one open")
	}

	registry.controlRelease(second)
	if got := registry.Live(); got != 0 {
		t.Errorf("Live() = %d after both closed, want 0", got)
	}
}

// TestControlStreamRegistrySendCommandReachesTheStreamsChannel is step (5)'s delivery
// arm, asserted on the registry rather than through a handler.
//
// THE FRAME IS THE CONTRACT, and the three claims in it are the ones a Controller depends
// on: the payload is CommandEnvelope and not a bare id, the event name is one of the five the
// vocabulary allows, and the client-issued key is in it so a retry is recognisable rather than a
// second execution (R4).
//
// THE PAYLOAD IS WHAT THE CHANNEL CARRIES AND NOT WHAT THE WIRE SAYS, and the split is the
// fix for a frame that was written twice. controlStream.out holds the CommandEnvelope's DATA —
// writeSSE puts `event:` and `data:` on the wire and it is the only place that spells them — so
// this case asserts the JSON and the test that proves the FRAMING is
// TestControlCommandArrivesOnTheWireAsOneFrame, which reads a real SSE socket. Asserting the
// event name HERE is what let the double framing pass: the frame in the queue used to already
// carry `event: command`, writeSSE added another, and both pins stayed green.
func TestControlStreamRegistrySendCommandReachesTheStreamsChannel(t *testing.T) {
	registry := &controlStreamRegistry{}
	stream, _ := registry.Open("device-b")

	row := store.CommandRow{
		CommandID:    "cmd-send",
		UserID:       "user-a",
		TargetID:     "device-b",
		ControllerID: "device-a",
		Verb:         "prompt",
	}
	delivered, err := registry.SendCommand(t.Context(), "device-b", row)
	if err != nil {
		t.Fatalf("SendCommand returned an error: %v", err)
	}
	if !delivered {
		t.Fatal("SendCommand reported no stream for a Target that has one open")
	}

	select {
	case frame := <-stream.out:
		if frame.Event != EventCommand {
			t.Errorf("the queued frame's event is %q, want %q: the queue carries a typed "+
				"ControlFrame, and the event name travels with the data", frame.Event, EventCommand)
		}
		if strings.Contains(frame.Data, "event:") || strings.Contains(frame.Data, "data:") {
			t.Errorf("the frame's data carries %q, which already looks like an SSE frame: the "+
				"channel holds the ControlFrame's DATA and writeSSE is the only place "+
				"that spells `event:` and `data:`, so a pre-framed value here is framed "+
				"twice on the wire", frame.Data)
		}
		for _, want := range []string{`"id":"cmd-send"`, `"verb":"prompt"`,
			`"target_id":"device-b"`, `"controller_id":"device-a"`} {
			if !strings.Contains(frame.Data, want) {
				t.Errorf("the frame's data %q does not carry %s", frame.Data, want)
			}
		}
	default:
		t.Fatal("the frame never reached the stream's channel")
	}
}

// TestControlStreamRegistrySendCommandAnswersThreeStates is the distinction the
// at-most-once design turns on, and all three are asserted from one registry.
//
//   - no stream for the Target → (false, nil): the 202. Recorded and undelivered,
//     which is the unknown state and NOT an error.
//   - a stream that is not reading → (false, err): the 502. The write could not be
//     made, which is a different fact from no stream at all.
//   - a cancelled context → (false, err), before the channel is touched.
//
// Collapsing the first into the second would tell a Controller its command was lost when it
// was merely queued; collapsing the second into the first would answer a success status for a
// command that will not arrive.
//
// THE FOURTH CASE IS THE ONE A REVIEW FOUND, and it is the two-lock read: SendCommand used to
// release the mutex after its scan and then re-take it in holdsStreamFor to tell "every matching
// stream is full" from "no matching stream", so a controlRelease landing in that window turned a
// 502 into a 202 and told a Controller its wedged Target was not connected. The two facts now
// come from ONE scan under ONE lock, so case (4) asserts the state that window used to corrupt:
// a Target holding a FULL stream and an EMPTY one, which is the reconnect shape, and whose answer
// has to be delivered rather than refused — and, symmetrically, a full-only registry whose answer
// has to stay an error.
func TestControlStreamRegistrySendCommandAnswersThreeStates(t *testing.T) {
	registry := &controlStreamRegistry{}

	// (1) No stream for this Target.
	delivered, err := registry.SendCommand(t.Context(), "device-nobody",
		store.CommandRow{CommandID: "cmd-none", TargetID: "device-nobody"})
	if err != nil {
		t.Errorf("a Target with no stream answered an error %v, want (false, nil): it is a "+
			"STATE the handler renders as 202, not a failure", err)
	}
	if delivered {
		t.Error("SendCommand delivered to a Target with no stream")
	}

	// (2) A stream that is not reading.
	stream, _ := registry.Open("device-b")
	for range controlStreamQueueDepth {
		select {
		case stream.out <- ControlFrame{Event: EventCommand, Data: "unread"}:
		default:
		}
	}
	delivered, err = registry.SendCommand(t.Context(), "device-b",
		store.CommandRow{CommandID: "cmd-wedged", TargetID: "device-b"})
	if err == nil {
		t.Error("a full queue answered (false, nil), want an error: the write could not be " +
			"made, and reporting it as \"no stream\" would tell a Controller the command " +
			"was never going to arrive anywhere")
	}
	if delivered {
		t.Error("SendCommand delivered to a queue that is full")
	}

	// (3) A cancelled context, refused before the channel is touched.
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	stream2, _ := registry.Open("device-c")
	if _, err := registry.SendCommand(cancelled, "device-c",
		store.CommandRow{CommandID: "cmd-cancelled", TargetID: "device-c"}); err == nil {
		t.Error("a cancelled context answered no error, want one: a command for a caller " +
			"who has gone away is not worth a slot in anyone's queue")
	}
	registry.controlRelease(stream2)

	// (4) ONE TARGET, TWO STREAMS, ONE OF THEM FULL — the reconnect shape, and the state
	// the two-lock read could not answer honestly. The scan is over a map, so which stream
	// it reaches first is Go's choice, and the answer this pins is the one that is true
	// either way: a Target that has a stream able to take the command is DELIVERED to, and
	// is never reported as "no stream" or as "not reading".
	//
	// Case (2) is the same claim from the other side and together they are the two halves
	// of the mislabelling: a registry holding ONLY a full stream must answer an error (the
	// 502), and adding one stream with room must turn that into a delivery rather than
	// into the 202 a lost `holdsStreamFor` read produced.
	filled, _ := registry.Open("device-d")
	for range controlStreamQueueDepth {
		select {
		case filled.out <- ControlFrame{Event: EventCommand, Data: "unread"}:
		default:
		}
	}
	roomy, _ := registry.Open("device-d")

	delivered, err = registry.SendCommand(t.Context(), "device-d",
		store.CommandRow{CommandID: "cmd-reconnect", TargetID: "device-d"})
	if err != nil {
		t.Errorf("a Target holding one full stream and one with room answered %v, want a "+
			"delivery: the scan reaches whichever stream can take the frame, and calling a "+
			"wedged-but-connected Target offline is the mislabelling this case refuses", err)
	}
	if !delivered {
		t.Error("a Target with a stream that can take the command was reported undelivered, " +
			"which is the 202-for-a-wedged-Target answer the second lock read produced")
	}
	if frames := registry.take(t, roomy); len(frames) != 1 {
		t.Errorf("the stream with room holds %d frame(s) after a delivery, want 1: a "+
			"delivered command that arrived on the FULL stream instead would mean the scan "+
			"never reached the one that could take it", len(frames))
	}
	registry.controlRelease(filled)
	registry.controlRelease(roomy)
}

// take returns every frame queued on a stream, which is how a case reads WHICH stream a
// delivery landed on rather than only that a delivery happened. Each frame is a
// ControlFrame — the event name and the data payload together.
func (r *controlStreamRegistry) take(t *testing.T, stream *controlStream) []ControlFrame {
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

// TestControlStreamRegistryNilIsZeroAndNotAPanic is the nil-registry guard, and it
// is worth a test rather than a comment because the nil is a REAL state: a
// deployment with no database has no control surface, and the shutdown watcher
// reads this count while the process is already exiting. A panic there would turn a
// bounded shutdown into a crash.
//
// SendCommand is on the list too, and its answer is the 202 rather than a panic: a nil
// registry means no streams, and "no streams" is exactly what a Target that is not
// connected looks like.
func TestControlStreamRegistryNilIsZeroAndNotAPanic(t *testing.T) {
	var registry *controlStreamRegistry

	if got := registry.Live(); got != 0 {
		t.Errorf("a nil registry's Live() = %d, want 0", got)
	}
	if stream, got := registry.Open("device-a"); got != 0 || stream != nil {
		t.Errorf("a nil registry's Open() = (%v, %d), want (nil, 0): nothing is being "+
			"counted", stream, got)
	}
	// Close on a nil registry must not panic either, and the only way to assert
	// that is to call it.
	registry.controlRelease(nil)

	delivered, err := registry.SendCommand(t.Context(), "device-a",
		store.CommandRow{CommandID: "cmd-nil", TargetID: "device-a"})
	if err != nil {
		t.Errorf("a nil registry's SendCommand answered %v, want no error", err)
	}
	if delivered {
		t.Error("a nil registry delivered a command")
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
	for i := range goroutines {
		go func(i int) {
			defer wg.Done()
			for range perGoroutine {
				// A distinct target per goroutine, so the map is not being written
				// to the same key from eight goroutines at once — the race detector
				// would be right to complain about that and the arithmetic under
				// test would not change.
				stream, _ := registry.Open(fmt.Sprintf("device-%d", i))
				registry.controlRelease(stream)
			}
		}(i)
	}
	wg.Wait()

	if got := registry.Live(); got != 0 {
		t.Errorf("Live() = %d after %d balanced open/close pairs, want 0", got,
			goroutines*perGoroutine)
	}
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

// TestControlDepsZeroMeansFortyFiveSecondsPresences is the PRESENCE twin of the pin
// above, and the reason it is a test is that the number is documented in three files:
// README's LEVER_PRESENCE_TTL row, .env.example and docs/api-v1.md all state 45 s as the
// default and all state the arithmetic behind it (MQTT's 1.5× the 30 s beat).
//
// A ZERO IS A DEPLOYMENT STATE AND NOT AN ERROR. internal/config's load() refuses a
// zero or negative LEVER_PRESENCE_TTL, so the only way to reach this resolver with one is
// a hand-built ControlDeps — and the two answers a zero could get are both wrong: a zero
// TTL is a lease that has already expired, which reads as an empty presence list with a
// Target connected, and a negative one is the same fact written more strangely.
func TestControlDepsZeroMeansFortyFiveSecondsPresences(t *testing.T) {
	if got := (ControlDeps{}).controlPresenceTTL(); got != 45*time.Second {
		t.Errorf("a zero PresenceTTL resolved to %v, want 45s: it is the default three docs state "+
			"and a zero would be a lease that has already expired", got)
	}
	if got := (ControlDeps{PresenceTTL: -time.Second}).controlPresenceTTL(); got != 45*time.Second {
		t.Errorf("a negative PresenceTTL resolved to %v, want the 45s default", got)
	}

	// A CONFIGURED TTL IS USED AS GIVEN, which is the half that makes LEVER_PRESENCE_TTL
	// a live key rather than a rendered decoration: nothing in the resolver may clamp,
	// round or second-guess a value an operator set.
	if got := (ControlDeps{PresenceTTL: 5 * time.Minute}).controlPresenceTTL(); got != 5*time.Minute {
		t.Errorf("a configured PresenceTTL resolved to %v, want 5m", got)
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

	rec := f.do(t, http.MethodGet, controlStreamPath, controlStreamToken)
	if rec.Code != 200 {
		t.Fatalf("GET %s = %d, want 200", controlStreamPath, rec.Code)
	}
	if !f.logHas(controlStreamPath) {
		t.Errorf("the log carries no route pattern, want %q: chi recycles its routing "+
			"context into a pool when ServeHTTP returns, so the pattern has to be read at "+
			"open time or not at all\n%s", controlStreamPath, f.String())
	}
}

// TestControlSendFrameRefusesA SixthEvent is the closed-set pin for SendFrame: a frame
// whose event name is outside the five ADR 0012 records is refused before the queue is
// touched, because a Client that does not know a name has to guess whether it is an
// instruction.
func TestControlSendFrameRefusesASixthEvent(t *testing.T) {
	registry := &controlStreamRegistry{}
	stream, _ := registry.Open("device-b")

	delivered, err := registry.SendFrame(t.Context(), "device-b", ControlFrame{
		Event: "audit",
		Data:  `{"id":"x"}`,
	})
	if err == nil {
		t.Error("SendFrame accepted a sixth event name, want a refusal: the event vocabulary " +
			"is closed at five and a sixth name is a protocol change, not an addition")
	}
	if delivered {
		t.Error("SendFrame reported a delivery for a refused frame")
	}

	// The queue is untouched.
	select {
	case <-stream.out:
		t.Error("the refused frame reached the stream's queue")
	default:
	}
}

// TestControlSendFrameAcceptsEachOfTheFiveEvents is the positive half: every one of the
// five event names is accepted and reaches the queue with its data intact.
func TestControlSendFrameAcceptsEachOfTheFiveEvents(t *testing.T) {
	registry := &controlStreamRegistry{}
	stream, _ := registry.Open("device-b")

	for _, event := range []string{EventLease, EventCommand, EventEvent, EventDecisionRequest, EventRevoked} {
		delivered, err := registry.SendFrame(t.Context(), "device-b", ControlFrame{
			Event: event,
			Data:  `{"test":"` + event + `"}`,
		})
		if err != nil {
			t.Errorf("SendFrame with event %q returned an error: %v", event, err)
			continue
		}
		if !delivered {
			t.Errorf("SendFrame with event %q reported no delivery", event)
		}
	}

	// All five frames are in the queue, in order.
	var got []ControlFrame
	for {
		select {
		case frame := <-stream.out:
			got = append(got, frame)
		default:
			goto done
		}
	}
done:
	if len(got) != 5 {
		t.Fatalf("the queue holds %d frame(s), want 5", len(got))
	}
	for i, event := range []string{EventLease, EventCommand, EventEvent, EventDecisionRequest, EventRevoked} {
		if got[i].Event != event {
			t.Errorf("frame %d has event %q, want %q", i, got[i].Event, event)
		}
	}
}

// TestControlCommandEnvelopeCarriesDecision is the wire fix: a CommandEnvelope built for
// an answer carries the validated decision, and one built for a plain command omits it.
func TestControlCommandEnvelopeCarriesDecision(t *testing.T) {
	// An answer carries the decision.
	frame, err := controlCommandFrame(store.CommandRow{
		CommandID:    "cmd-answer",
		UserID:       "user-a",
		TargetID:     "device-b",
		ControllerID: "human-1",
		Verb:         CommandVerbDecision,
		Decision:     string(DecisionAllow),
	})
	if err != nil {
		t.Fatalf("controlCommandFrame returned an error: %v", err)
	}
	if frame.Event != EventCommand {
		t.Errorf("the frame's event is %q, want %q", frame.Event, EventCommand)
	}
	if !strings.Contains(frame.Data, `"decision":"allow"`) {
		t.Errorf("the frame's data does not carry the decision: %q", frame.Data)
	}

	// A plain command omits it.
	frame, err = controlCommandFrame(store.CommandRow{
		CommandID:    "cmd-plain",
		UserID:       "user-a",
		TargetID:     "device-b",
		ControllerID: "device-a",
		Verb:         CommandVerbPrompt,
	})
	if err != nil {
		t.Fatalf("controlCommandFrame returned an error: %v", err)
	}
	if strings.Contains(frame.Data, "decision") {
		t.Errorf("a plain command's envelope carries a decision field: %q — it must be omitted "+
			"when empty, so a non-answer command carries exactly the fields it always did", frame.Data)
	}
}
