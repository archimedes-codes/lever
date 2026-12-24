// The control-command cases: the six-step order, the refusals around it, and the two statuses
// the at-most-once design turns on.
//
// EVERY REQUEST HERE GOES THROUGH srv.Router(), and that is the property this file's previous
// draft did not have. auth.DeviceFrom reads auth's OWN unexported context key, so a test that
// called the handler directly and staged a device in a process-wide map got the handler's
// defensive 401 for every case — 22 tests, all of them answering for the wrong reason and none
// of them proving anything. Task 3 registered the seven /v1/control routes, so the requests now
// run the real chain: request id, client address, request logger, recoverer, compress, the
// group's throttle, and s.requireDeviceToken() over scope_resolver.go's table. The device comes
// from controlVerifier, and every status below is one the real chain can produce.
//
// WHAT IS ASSERTED, and each of these is a claim the card made rather than a line of code
// echoed back:
//
//   - 409 for a Target with no live lease, with an EMPTY ledger — lever has no queue, so a 2xx
//     here would be a row promising something nothing will do.
//   - 404 for a Target the caller does not own AND for one that does not exist, with the SAME
//     body, which is the enumeration defence.
//   - the key recorded BEFORE the stream write, proved by FAILING the write and reading the row
//     back out. A test that only asserted "both happened" would pass with the two steps in
//     either order.
//   - 202 when no stream is open, with the key still recorded — the unknown state made visible.
//   - 429 carrying Retry-After, read off rec.Result().Header rather than off the recorder's
//     code, because a status-only check does not notice a missing header.
//   - 502 when the Target's stream is open and not reading, with the key still recorded — a
//     wedge is a different fact from no stream, and the two must not be confused.
//   - the closed verb set, and a body that cannot carry a payload at all.
//
// WHAT IS NOT HERE IS the outstanding-command bound, the fail-closed authorizer and the
// response shapes, which live in control_commands_refusals_test.go: that file is the split
// AGENTS.md's 600-line rule asked for, and the cases in it are the ones whose subject is a bound
// or a collaborator failure rather than the dispatch order.
//
// THE CLOCKS, because two of them are in play and the difference is deliberate. The handlers
// read time.Now(); presence.Registry takes `now` as an argument. A SEEDED lease is therefore
// beaten against the wall clock rather than against a named instant, and controlTestSeedTTL is
// what makes its liveness unambiguous at either clock — an hour — so no case turns on the
// difference. controlTestStaleTTL, a second, does the same job for the relist case's expired
// lease. Nothing in this package freezes time: a frozen clock would have to be the server's
// clock too, and the routes read it in three places.
//
// Stdlib testing only, no database, and no sleep in any of them.
package server

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/config"
	"github.com/archimedes-codes/lever/internal/ratelimit"
)

// TestControlCommandRecordsTheKeyBeforeTheStreamWrite is the acceptance criterion, and it is
// proved by FAILING THE STREAM WRITE and observing the row.
//
// THE FAILURE IS THE POINT. A test that only asserted "both happened" would pass with the two
// steps in either order; this one makes step (5) fail, and then reads the ledger to find the
// key already there with an accepted_at and NO delivered_at. That is the at-most-once guarantee
// in its only observable form: a crash between the two steps leaves a recorded-but-undelivered
// key rather than a silently re-runnable one, and a dispatch-first ordering would leave an
// EMPTY ledger with a command that ran.
//
// THE WRITE IS MADE TO FAIL HONESTLY rather than by a flag on a fake: the Target's stream is
// opened and NEVER READ, so controlStreamQueueDepth frames fill it and the next send is refused
// with errControlStreamQueueFull. A double that could be told to fail is a double that can be
// told to fail for the wrong reason; this one fails because the Target stopped reading, which is
// the state the 502 arm exists for.
func TestControlCommandRecordsTheKeyBeforeTheStreamWrite(t *testing.T) {
	h := newControlHarness(t)

	// One unread stream, filled to capacity: the registry's own queue, not a double's
	// flag. See wedgeStream.
	wedgeStream(t, h, controlDeviceB)

	rec := h.postCommand(t, commandBody("cmd-order", controlDeviceB, "status"))
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("a failed stream write = %d, want 502 (body %q)", rec.Code, rec.Body.String())
	}

	if len(h.ledger.rows) != 1 {
		t.Fatalf("the ledger holds %d row(s) after a FAILED stream write, want exactly 1: "+
			"the key must be recorded BEFORE the dispatch, so a failure in step (5) leaves "+
			"a row behind and an empty ledger means the write came first", len(h.ledger.rows))
	}

	row, ok := h.ledger.rows["cmd-order"]
	if !ok {
		t.Fatalf("the key %q is not in the ledger after a failed dispatch: the recorded "+
			"order is %v", "cmd-order", h.ledger.order)
	}
	if row.AcceptedAt.IsZero() {
		t.Error("the recorded row carries no accepted_at, so a reader cannot tell when " +
			"lever took the key")
	}
	if row.DeliveredAt != nil {
		t.Errorf("the recorded row carries a delivered_at (%s) for a command that was "+
			"never delivered", row.DeliveredAt)
	}
	if got := strings.Join(h.ledger.order, ","); got != "record" {
		t.Errorf("the ledger's order is %q, want exactly [record]: the write was attempted "+
			"and refused, so nothing after the record may have been written", got)
	}
	// The failure is LOGGED, and the log line is the operator's only signal that a
	// recorded command will not arrive on its own.
	if !strings.Contains(h.log.String(), "control: command delivery failed") {
		t.Errorf("the log carries no delivery-failure line for a 502:\n%s", h.log.String())
	}
}

// TestControlCommandToANonLiveTargetIsA409AndNotAQueueEntry is the card's refusal, and the
// assertion that makes it a REFUSAL rather than a row is the empty ledger.
//
// lever has no queue, so a 2xx here would be a promise nothing will keep: the row would sit
// with an accepted_at and no delivered_at forever, which is exactly the backlog
// control_commands_bound.go exists to stop.
func TestControlCommandToANonLiveTargetIsA409AndNotAQueueEntry(t *testing.T) {
	h := newControlHarness(t)

	// controlDeviceC is controlUserA's on the ownership map but has never beaten,
	// so LiveFor answers no recent evidence.
	h.authz.ownTarget(controlUserA, controlDeviceC)

	rec := h.postCommand(t, commandBody("cmd-dead", controlDeviceC, "prompt"))
	if rec.Code != http.StatusConflict {
		t.Fatalf("a command to a Target with no live lease = %d, want 409 (body %q)",
			rec.Code, rec.Body.String())
	}
	if len(h.ledger.rows) != 0 {
		t.Errorf("the ledger holds %d row(s) for a refused command: a command to a device "+
			"that is not live is a 409, not a queue entry", len(h.ledger.rows))
	}
}

// TestControlCommandToAnotherUsersTargetIsTheSameAnswerAsAMissingOne is the enumeration
// defence, and it is two cases rather than one because the whole claim is that the two are
// indistinguishable.
//
// A 404 for "not yours" and a different answer for "does not exist" would let a Controller walk
// device ids and learn which are paired — a leak about other households, and the reason
// revokeOwnedDeviceSQL and store's errCommandNotFound both collapse the two.
func TestControlCommandToAnotherUsersTargetIsTheSameAnswerAsAMissingOne(t *testing.T) {
	h := newControlHarness(t)

	// controlDeviceC is controlUserB's: absent from the ownership map, and it has
	// never beaten either, so the two causes are genuinely different states of the
	// world and the answers must still match.
	foreign := h.postCommand(t, commandBody("cmd-foreign", controlDeviceC, "status"))
	missing := h.postCommand(t, commandBody("cmd-missing", "device-nowhere", "status"))

	if foreign.Code != http.StatusNotFound {
		t.Errorf("a command to another user's Target = %d, want 404 (body %q)",
			foreign.Code, foreign.Body.String())
	}
	if missing.Code != foreign.Code {
		t.Errorf("a missing Target answered %d and another user's answered %d: the two "+
			"must be ONE answer, or a Controller can enumerate which device ids are paired",
			missing.Code, foreign.Code)
	}
	if foreign.Body.String() != missing.Body.String() {
		t.Errorf("the two bodies differ (%q and %q), so the distinction survives in the "+
			"payload even though the status matches", foreign.Body.String(), missing.Body.String())
	}
	if len(h.ledger.rows) != 0 {
		t.Errorf("the ledger holds %d row(s) for two refused commands", len(h.ledger.rows))
	}
}

// TestControlCommandRepeatsTheSameKeyOnceAndRecordsItOnce is the idempotency guarantee read
// from the ledger: the second POST with the same key AND THE SAME VERB is a retry, it answers
// 200, and the ledger still holds exactly one row.
//
// THE ONE THING THIS CANNOT ASSERT is that the command ran once. A retry re-runs step (5) by
// design — lever has no delivery record to suppress a second write with, and inventing one
// would be building the queue this card refuses — and what the ledger proves is that the KEY
// was not rewritten: accepted_at is the first handover's and there is no second row.
func TestControlCommandRepeatsTheSameKeyOnceAndRecordsItOnce(t *testing.T) {
	h := newControlHarness(t)
	h.streamForTarget(t, controlDeviceB)

	first := h.postCommand(t, commandBody("cmd-idem", controlDeviceB, "status"))
	if first.Code != http.StatusOK {
		t.Fatalf("the first dispatch = %d, want 200 (body %q)", first.Code, first.Body.String())
	}
	acceptedAt := h.ledger.rows["cmd-idem"].AcceptedAt

	second := h.postCommand(t, commandBody("cmd-idem", controlDeviceB, "status"))
	if second.Code != http.StatusOK {
		t.Fatalf("a retry of the same key and verb = %d, want 200 (body %q)",
			second.Code, second.Body.String())
	}

	if len(h.ledger.rows) != 1 {
		t.Fatalf("the ledger holds %d row(s) after a same-key same-verb retry, want 1",
			len(h.ledger.rows))
	}
	if got := h.ledger.rows["cmd-idem"].AcceptedAt; !got.Equal(acceptedAt) {
		t.Errorf("the retry rewrote accepted_at from %s to %s: a DO-UPDATE arm would do "+
			"exactly that, and it turns a retry into a fresh command", acceptedAt, got)
	}
	if len(h.ledger.recorded) != 2 {
		t.Errorf("RecordCommand was called %d time(s), want 2: the handler must ATTEMPT the "+
			"record every time and let the ledger answer the retry", len(h.ledger.recorded))
	}
}

// TestControlCommandRepeatsTheSameKeyWithADifferentVerbIsRefused is the card's central rule,
// and it is the one that stops a retry becoming a second execution.
//
// Collapsing a conflict into "accepted" would let a Controller replay someone else's verb under
// a key it already holds: the request that was supposed to be safe becomes a second command
// nobody approved. 409, and the ledger keeps the ORIGINAL row.
func TestControlCommandRepeatsTheSameKeyWithADifferentVerbIsRefused(t *testing.T) {
	h := newControlHarness(t)
	stream := h.streamForTarget(t, controlDeviceB)

	first := h.postCommand(t, commandBody("cmd-replay", controlDeviceB, "status"))
	if first.Code != http.StatusOK {
		t.Fatalf("the first dispatch = %d, want 200 (body %q)", first.Code, first.Body.String())
	}

	replay := h.postCommand(t, commandBody("cmd-replay", controlDeviceB, "stop"))
	if replay.Code != http.StatusConflict {
		t.Fatalf("a reused key carrying a different verb = %d, want 409 (body %q)",
			replay.Code, replay.Body.String())
	}

	row, ok := h.ledger.rows["cmd-replay"]
	if !ok {
		t.Fatal("the original row vanished from the ledger")
	}
	if row.Verb != "status" {
		t.Errorf("the stored verb is %q, want the ORIGINAL %q: a conflict must not "+
			"overwrite what was already approved", row.Verb, "status")
	}
	if got := len(h.drain(t, stream)); got != 1 {
		t.Errorf("the Target's stream took %d frame(s), want 1: a refused replay must "+
			"never reach a Target", got)
	}
}

// TestControlCommandOverRateIsA429CarryingRetryAfter is the header assertion, and it reads
// rec.Result().Header rather than rec.Code because a status-only check does not notice a
// missing header.
//
// THE ORDER IT PINS IS respondRetryAfter BEFORE respondError: respondJSON writes Content-Type
// and then calls WriteHeader, so a header set after that is DROPPED and Go logs "superfluous
// WriteHeader call". The plan calls the order not negotiable, and this is the only test in the
// tree that would catch it moving.
func TestControlCommandOverRateIsA429CarryingRetryAfter(t *testing.T) {
	h, _ := newControlHarnessLogged(t, controlOverrides{
		limiter: &controlFakeLimiter{decision: ratelimit.Decision{RetryAfter: 45 * time.Second}},
	})

	rec := h.postCommand(t, commandBody("cmd-ratelimit", controlDeviceB, "status"))

	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("an over-budget command = %d, want 429 (body %q)", rec.Code, rec.Body.String())
	}
	// THE HEADER, read off the response rather than the recorder's code — the lesson
	// respondRetryAfter's doc records and claim_budget_test.go pins for the claim
	// route.
	got := rec.Result().Header.Get("Retry-After")
	if got != "45" {
		t.Errorf("Retry-After = %q, want %q: a 429 with no wait tells a Controller to "+
			"retry immediately, which is the opposite of the refusal", got, "45")
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("Content-Type = %q, want the package's JSON type", ct)
	}
	if len(h.ledger.rows) != 0 {
		t.Errorf("the ledger holds %d row(s) for a rate-refused command: step (3) refuses "+
			"BEFORE step (4) records, so nothing is written", len(h.ledger.rows))
	}
	if keys := h.limiter.(*controlFakeLimiter).askedAbout(); len(keys) != 1 || keys[0] != controlDeviceA {
		t.Errorf("the limiter was asked about %v, want exactly [%s]: the budget is "+
			"per-CONTROLLER, and the target's id is not the key", keys, controlDeviceA)
	}
}

// TestControlCommandAnswers503WithNoControlSurface is the unwired-surface degrade on both
// routes, and it is asserted with a body so a route that answered 503 with an empty body would
// fail.
//
// THE REQUEST CARRIES A CREDENTIAL THAT RESOLVES, and that is the difference between this case
// and a router test that only proves the middleware works: testDeps() wires no Verifier, so
// without the fixture's verifier the chain answers 401 before any handler runs and the 503 is
// unreachable.
func TestControlCommandAnswers503WithNoControlSurface(t *testing.T) {
	h, _ := newControlHarnessLogged(t, controlOverrides{noControl: true})

	cases := []struct {
		name   string
		method string
		path   string
	}{
		{"POST /v1/control/commands", http.MethodPost, controlCommandsPath},
		{"GET /v1/control/commands/recent", http.MethodGet, controlRecentCommandsPath},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := h.requestTo(t, h.srv, tc.method, tc.path, controlTestToken, "")

			if rec.Code != http.StatusServiceUnavailable {
				t.Fatalf("%s with no control surface = %d, want 503 (body %q)",
					tc.name, rec.Code, rec.Body.String())
			}
			if !strings.Contains(rec.Body.String(), "control is unavailable") {
				t.Errorf("%s answered 503 with body %q, which does not say the control "+
					"surface is what is missing", tc.name, rec.Body.String())
			}
		})
	}
}

// TestControlCommandRefusesAVerbOutsideTheClosedSet is R1's boundary asserted on the wire:
// `run`, `exec`, `shell`, a differently-cased legal verb and an empty verb are all 400, and
// NONE of them reaches the ledger or a stream.
//
// It is five cases rather than one because the claim is about the SHAPE of the gate: an
// open-ended verb string is the thing this route must not accept, and a single case would not
// distinguish a closed set from a blacklist. The empty case is the one that catches a
// default-allow, because a body with no `verb` field decodes into a zero-value verb.
func TestControlCommandRefusesAVerbOutsideTheClosedSet(t *testing.T) {
	h := newControlHarness(t)
	stream := h.streamForTarget(t, controlDeviceB)

	for _, verb := range []string{"run", "exec", "shell", "PROMPT", ""} {
		rec := h.postCommand(t, commandBody("cmd-bad-"+verb, controlDeviceB, verb))
		if rec.Code != http.StatusBadRequest {
			t.Errorf("verb %q = %d, want 400 (body %q)", verb, rec.Code, rec.Body.String())
			continue
		}
		// THE CHECK IS ON THE VERB FIELD, and not on the body: the 400's message is
		// controlCommandBadVerbMessage, which NAMES THE FIVE by design — a client
		// sending `run` has to be told it is outside a closed set rather than sent to
		// re-read its JSON. So a substring sweep over the body would match a message
		// that is correct, and what this asserts instead is that no verb came back in
		// the FIELD the body echoes: a non-empty one would mean the request had been
		// accepted under a verb the handler never validated.
		//
		// The field's ABSENCE is the proof, and it is absence rather than a mismatch
		// against the verb sent because an error body has no reason to carry one at
		// all — asserting `field != verb` would pass on a body that echoed the illegal
		// verb back, which is the shape a leak would take. The helper's "null" IS the
		// absence, and what the split buys is narrower than "a typo is caught": a body
		// that is not JSON at all now answers "" rather than "null", so a body that
		// failed to parse reads differently from one that parsed and has no such field.
		// A typo'd field name still reads "null" either way — measured, not assumed —
		// and the reviewer judged a third sentinel for it not worth the shape.
		if field := controlResponseBodyField(t, rec.Body.String(), "verb"); field != "null" {
			t.Errorf("verb %q's response echoes a verb field %q back, and an error body "+
				"must not carry one: a verb in the response means the request was "+
				"accepted under a verb the handler never validated", verb, field)
		}
	}

	if len(h.ledger.rows) != 0 || len(h.drain(t, stream)) != 0 {
		t.Errorf("a refused verb reached the ledger (%d row(s)) or the stream (%d frame(s))",
			len(h.ledger.rows), len(h.drain(t, stream)))
	}
}

// TestControlCommandWithNoStreamIsA202AndTheKeyStaysRecorded is the unknown state made visible
// rather than papered over.
//
// 202 rather than 204 because lever accepted the work and has not done it, which is the case
// RFC 9110 §15.3.3 reserves 202 for — and the ledger row is the proof that the acceptance is
// durable rather than a status code.
//
// THE HARNESS'S DEFAULT IS THIS STATE, and that is why the case needs no setup: a Target with a
// live lease and no open stream is the ordinary state of a Target that has not connected, and a
// harness that silently opened one would hide it.
func TestControlCommandWithNoStreamIsA202AndTheKeyStaysRecorded(t *testing.T) {
	h := newControlHarness(t)

	rec := h.postCommand(t, commandBody("cmd-nostream", controlDeviceB, "prompt"))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("a command to a Target with no open stream = %d, want 202 (body %q)",
			rec.Code, rec.Body.String())
	}
	row, ok := h.ledger.rows["cmd-nostream"]
	if !ok {
		t.Fatal("the key is not in the ledger, so a Controller that reconnects its stream " +
			"has nothing to reconcile against")
	}
	if row.DeliveredAt != nil {
		t.Errorf("a command that was never delivered carries a delivered_at of %s", row.DeliveredAt)
	}
}

// TestControlCommandFromAnUnownedDeviceIsRefused pins the 403, and the reason it is not a
// defensive-only branch is the row it would otherwise write.
//
// A device row with a null user_id authenticates fine — devices.user_id is nullable and minting
// works before a users row exists — so a command from one would be recorded with an EMPTY
// user_id: a row no ledger read can ever return, and one whose foreign key to users would have
// to be nullable to be written at all.
func TestControlCommandFromAnUnownedDeviceIsRefused(t *testing.T) {
	h := newControlHarness(t)

	rec := h.postTo(t, h.srv, controlCommandsPath, controlUnownedToken,
		commandBody("cmd-unowned", controlDeviceB, "status"))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("a command from a device with no owner = %d, want 403 (body %q)",
			rec.Code, rec.Body.String())
	}
	if len(h.ledger.recorded) != 0 {
		t.Errorf("the ledger was asked to record %d row(s) for an unowned device", len(h.ledger.recorded))
	}
}

func TestControlCommandWithNoRateLimiterIsNotRefused(t *testing.T) {
	h := newControlHarness(t)
	if h.srv.Deps().Control.Rate != nil {
		t.Fatal("the harness installed a rate limiter it was not asked for, so this case " +
			"is not testing the nil reading")
	}

	rec := h.postCommand(t, commandBody("cmd-unbounded", controlDeviceB, "status"))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("a command with no rate limiter wired = %d, want 202 (no bound applied, and "+
			"no stream is open) (body %q)", rec.Code, rec.Body.String())
	}
	if len(h.ledger.rows) != 1 {
		t.Errorf("the ledger holds %d row(s), want 1: a nil Rate must skip step (3) rather "+
			"than refuse the request", len(h.ledger.rows))
	}
}

// TestControlCommandReachesTheStreamsOwnChannel is the seam this card settled, asserted from
// the delivery side: step (5) writes to ControlDeps.Streams, and what arrives is the recorded
// row in CommandEnvelope's shape.
//
// WHY THIS CASE EXISTS BESIDE THE 502 ONE. The record-before-send proof drives the FAILURE arm
// of step (5) and so never looks at what a successful write contains. Without this case a
// handler could deliver a body with no verb in it, or a bare id, and every other pin in the
// package would still be green — which is the difference between a green test and a proof that
// the WIRE is right.
//
// WHAT PROVES THE WIRE IS THE SOCKET TEST, not this one. This case sees the queue's content,
// which is the CommandEnvelope's DATA; TestControlCommandArrivesOnTheWireAsOneFrame reads the
// bytes a Target actually receives and decodes them, and it is that one a double-framed write
// reddens. The two are not duplicates: this proves the DISPATCH put the right row on the
// channel, that one proves the CHANNEL became one well-formed frame on the wire.
func TestControlCommandReachesTheStreamsOwnChannel(t *testing.T) {
	h := newControlHarness(t)
	stream := h.streamForTarget(t, controlDeviceB)

	rec := h.postCommand(t, commandBody("cmd-wire", controlDeviceB, "decision"))
	if rec.Code != http.StatusOK {
		t.Fatalf("a delivered command = %d, want 200 (body %q)", rec.Code, rec.Body.String())
	}

	frames := h.drain(t, stream)
	if len(frames) != 1 {
		t.Fatalf("the Target's stream took %d frame(s), want 1: %q", len(frames), frames)
	}
	frame := frames[0]
	// THE QUEUE CARRIES A TYPED ControlFrame, and the assertion that the framing
	// is right lives in control_wire_frame_test.go, which reads a real SSE socket.
	// The event name travels with the data in the frame itself.
	if frame.Event != EventCommand {
		t.Errorf("the queued frame's event is %q, want %q: the queue carries a typed "+
			"ControlFrame, and the event name travels with the data", frame.Event, EventCommand)
	}
	if strings.Contains(frame.Data, "event:") || strings.Contains(frame.Data, "data:") {
		t.Errorf("the frame's data carries %q, which already looks like an SSE frame: the "+
			"channel holds the ControlFrame's DATA and writeSSE is the only place "+
			"that spells `event:` and `data:`", frame.Data)
	}
	for _, want := range []string{
		`"id":"cmd-wire"`,
		`"verb":"decision"`,
		`"target_id":"` + controlDeviceB + `"`,
		`"controller_id":"` + controlDeviceA + `"`,
	} {
		if !strings.Contains(frame.Data, want) {
			t.Errorf("the frame's data %q does not carry %s: R4 keys a command on the "+
				"client-issued id, and the two ids are what scope it", frame.Data, want)
		}
	}
	// THE NEVER-STORE RULE, read off the frame: there is no payload field to leak, so
	// the envelope's fields are the whole body.
	if strings.Contains(frame.Data, "prompt") {
		t.Errorf("the frame's data %q carries a `prompt` field: the ledger and the wire both hold "+
			"metadata only", frame.Data)
	}
}

// TestControlCommandToAnUnreadableStreamIsA502AndNotA202 is the OTHER half of step (5)'s two
// false answers, and the distinction is the card's central property.
//
// A Target with a live stream that is not reading is a DIFFERENT fact from a Target with no
// stream: the first is a wedge and the second is the ordinary offline state. The registry
// reports the wedge as an error so the handler answers 502 with the row still recorded, rather
// than answering a success status for a command that will not arrive.
func TestControlCommandToAnUnreadableStreamIsA502AndNotA202(t *testing.T) {
	h := newControlHarness(t)
	wedgeStream(t, h, controlDeviceB)

	rec := h.postCommand(t, commandBody("cmd-wedged", controlDeviceB, "status"))
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("a command to a Target whose only stream is unreadable = %d, want 502 "+
			"(body %q): the write could not be made, which is not the same as no stream",
			rec.Code, rec.Body.String())
	}
	if _, ok := h.ledger.rows["cmd-wedged"]; !ok {
		t.Error("the key is not in the ledger after a failed write, so a Controller that " +
			"read this as \"nothing happened\" would retry a command that ran")
	}
}

// TestControlCommandIsScopedToTheControllersOwnOwner is the self-scoping pin, and it reads the
// authorizer's RECORD rather than only its answer.
//
// A handler that passed the device id where the owner belongs would still ask a real question
// and still get a miss, which is the trap TestNotificationLooksTheOwnerUpAndNotTheDevice names
// for the notification route's lookup — and the recorded pair is the only way to see it.
func TestControlCommandIsScopedToTheControllersOwnOwner(t *testing.T) {
	h := newControlHarness(t)

	rec := h.postCommand(t, commandBody("cmd-scoped", controlDeviceB, "status"))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("the dispatch = %d, want 202 (body %q)", rec.Code, rec.Body.String())
	}
	if asked := h.authz.askedAbout(); len(asked) != 1 || asked[0] != controlUserA+"/"+controlDeviceB {
		t.Errorf("the authorizer was asked about %v, want exactly [%s/%s]: both ids come "+
			"from the authenticated device's context, and the body carries no owner field "+
			"to forge", asked, controlUserA, controlDeviceB)
	}
	if len(h.ledger.recorded) != 1 {
		t.Fatalf("the ledger took %d record(s), want 1", len(h.ledger.recorded))
	}
	got := h.ledger.recorded[0]
	if got.UserID != controlUserA || got.ControllerID != controlDeviceA {
		t.Errorf("the recorded row carries user %q and controller %q, want %q and %q: the "+
			"ledger is scoped by the CONTEXT and not by anything a body could name",
			got.UserID, got.ControllerID, controlUserA, controlDeviceA)
	}
}

// TestControlCommandRefusesABodyThatCouldCarryAPayload is the never-store rule read at the
// wire, and it is the reason decodeControlBody's bound is 512 bytes.
//
// A `prompt`, an `args` or a `user_id` key is refused by the DECODER rather than by a check,
// which is the structural form of the rule: a field this handler never reads cannot be smuggled
// in beside one it does. The forged owner in the third case is the one that would otherwise be
// written into the ledger.
func TestControlCommandRefusesABodyThatCouldCarryAPayload(t *testing.T) {
	h := newControlHarness(t)

	bodies := map[string]string{
		"a prompt": `{"command_id":"cmd-x","target_id":"` + controlDeviceB +
			`","verb":"prompt","prompt":"rm -rf /"}`,
		"an args": `{"command_id":"cmd-x","target_id":"` + controlDeviceB +
			`","verb":"start","args":["-la"]}`,
		"a user_id": `{"command_id":"cmd-x","target_id":"` + controlDeviceB +
			`","verb":"status","user_id":"` + controlUserB + `"}`,
	}
	for name, body := range bodies {
		rec := h.postCommand(t, body)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("a command body carrying %s = %d, want 400 (body %q)",
				name, rec.Code, rec.Body.String())
			continue
		}
		if strings.Contains(rec.Body.String(), controlUserB) {
			t.Errorf("the refusal for %s echoes the forged owner back, which is a schema "+
				"disclosure in an error body", name)
		}
	}
	if len(h.ledger.recorded) != 0 {
		t.Errorf("the ledger was asked to record %d row(s) for three bodies that carry a "+
			"field the route does not declare", len(h.ledger.recorded))
	}
}

// TestControlCommandIsSafeUnderConcurrentDispatch is the -race pin on the two process-wide
// values the route holds: the outstanding-command bound and the stream registry.
//
// It is concurrent because both are shared across requests and the gate runs -race, and the
// assertion is the SHAPE rather than the statuses: every request answers one of the three the
// route owes a command, and none panics, deadlocks or answers something else. What a concurrent
// retry CANNOT prove is that the command ran once — lever has no delivery record to suppress a
// second write with — and this case does not claim to.
func TestControlCommandIsSafeUnderConcurrentDispatch(t *testing.T) {
	h := newControlHarness(t)
	h.streamForTarget(t, controlDeviceB)

	const requests = 8
	errs := make(chan error, requests)
	for i := range requests {
		go func(i int) {
			rec := h.postCommand(t, commandBody(fmt.Sprintf("cmd-concurrent-%d", i),
				controlDeviceB, "status"))
			switch rec.Code {
			case http.StatusOK, http.StatusAccepted, http.StatusTooManyRequests:
				errs <- nil
			default:
				errs <- fmt.Errorf("concurrent command %d answered %d (body %q)",
					i, rec.Code, rec.Body.String())
			}
		}(i)
	}
	for range requests {
		if err := <-errs; err != nil {
			t.Error(err)
		}
	}
}

// TestControlCommandProductionRateLimiterEnforcesBurstAnd429 is the production wiring
// pin: a REAL ratelimit.Memory (not the fake) built from a config.AttemptBudget with a
// small burst enforces the bound and answers 429 with a Retry-After once the burst is
// spent. This is the test that proves the production limiter — not just the fake —
// actually throttles.
func TestControlCommandProductionRateLimiterEnforcesBurstAnd429(t *testing.T) {
	// A real limiter with a burst of 2 and a 30-second window: two commands are
	// allowed, the third is refused with a Retry-After of about 30 seconds
	// (within respondRetryAfter's 600-second cap, so the header is present).
	realLimiter := ratelimit.New(config.AttemptBudget{Burst: 2, Interval: 30 * time.Second})

	h, _ := newControlHarnessLogged(t, controlOverrides{
		limiter: realLimiter,
	})

	// Two commands are allowed (202: no stream open, recorded and undelivered).
	for i := 0; i < 2; i++ {
		rec := h.postCommand(t, commandBody(fmt.Sprintf("cmd-burst-%d", i), controlDeviceB, "status"))
		if rec.Code != http.StatusAccepted {
			t.Fatalf("command %d within the burst = %d, want 202 (body %q)", i, rec.Code, rec.Body.String())
		}
	}

	// The third is refused with 429 and a Retry-After.
	rec := h.postCommand(t, commandBody("cmd-burst-3", controlDeviceB, "status"))
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("the third command over the burst = %d, want 429 (body %q)", rec.Code, rec.Body.String())
	}
	if got := rec.Result().Header.Get("Retry-After"); got == "" {
		t.Error("the 429 carries no Retry-After header: a refusal that says \"retry now\" " +
			"is the opposite of a rate bound")
	}
	// The refused command is NOT recorded: step (3) refuses before step (4) records.
	if _, ok := h.ledger.rows["cmd-burst-3"]; ok {
		t.Error("the rate-refused command was recorded: step (3) must refuse BEFORE step (4) records")
	}
}
