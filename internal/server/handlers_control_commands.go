// Package server — the two control-command routes: dispatch a verb to a live
// Target, and read back the ledger's metadata.
//
// SIX STEPS, IN AN ORDER THAT MATTERS, and the order is the card's substance rather
// than its plumbing:
//
//	(0)  the per-controller outstanding bound — control_commands_bound.go
//	(1)  authorise the Controller owns the Target   ControlAuthorizer.OwnsTarget
//	(2)  check the Target holds a live lease        presence.Registry.LiveFor
//	(3)  bound the rate                             ratelimit.Limiter.Allow
//	(4)  RECORD THE KEY                             ControlStore.RecordCommand
//	(5)  write the command to the Target's stream   controlCommandSender
//	(6)  stamp the delivery                         ControlStore.MarkCommandDelivered
//
// THREE OF THE SIX ARE THE ONES A READER SHOULD ARGUE WITH, so they are named here
// rather than left to the code:
//
//   - (2) BEFORE (3), and a command to a Target that is not live is a 409 rather
//     than a queue entry. The two are a pair: lever has no queue, so accepting a
//     command for a Target that is not reading its stream would create a row
//     promising something nothing will do. 409 and not 404 because the Target may
//     well exist and be the caller's — "not live" is a state, not a lookup miss, and
//     collapsing it into 404 would let a Controller probe which device ids are
//     paired.
//   - (4) BEFORE (5), and this is the at-most-once guarantee. The key is recorded
//     before the dispatch, so a crash between the two leaves a row with an
//     accepted_at and no delivered_at — the UNKNOWN state, visible rather than
//     silently re-runnable. Reversing the two would mean a crash after the write
//     leaves a command that ran and was never recorded, which is the failure
//     internal/store's RecordCommand doc exists to prevent, and the test that proves
//     it is TestControlCommandRecordsTheKeyBeforeTheStreamWrite.
//   - (0) BEFORE (4), which is the reason control_commands_bound.go is a separate
//     file and a separate step: a bound that gated AFTER the record would refuse the
//     dispatch and leave the row behind, which is the backlog this bound exists to
//     stop, one step later.
//
// THE VERB COMES FROM A CLOSED SET AND NOWHERE ELSE. controlCommandVerbValid accepts
// five words — `prompt`, `decision`, `start`, `stop`, `status` — and an open-ended
// verb string is refused with 400. R1's argument is that the vocabulary IS the
// security boundary: a relay that would forward any string it is given forwards
// whatever the caller's shell does with it, and a closed set is the only form of
// "lever relays control messages, not bytes" that a handler can enforce.
//
// THE BODY CARRIES NO PAYLOAD, AND THAT IS THE NEVER-STORE RULE READ FROM THE WIRE.
// controlCommandRequest has three fields and none of them can hold a prompt, a tool
// argument or an output. The `prompt` VERB is not a contradiction: it says "ask the
// human something", and the question itself is composed on the Target, under the
// Target's own authority — which is the whole of ADR 0012's "evaluation stays on the
// Target". A body field for it would put plaintext prompts in a request log beside a
// ledger that was designed not to be able to hold one.
//
// WHAT THIS FILE DOES NOT DO, settled rather than omitted:
//
//   - No retry, no queue and no auto-replay of an undelivered command. The ledger is
//     not a queue and an unacknowledged command is UNKNOWN.
//   - No decision round trip. `decision` is a VERB the Controller may send; the route
//     that carries a Target's ANSWER to a decision is the control surface's own, and
//     it is not this file's subject.
//   - No per-route deadline, for the reason handlers_control_presence.go's header
//     gives.
//   - No stream registry of its own. Step (5) reaches one seam, and the registry
//     behind it holds STREAMS ONLY: it exposes a stream count for the shutdown log
//     and it exposes no command counter, because the outstanding bound is
//     control_commands_bound.go's.
package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/archimedes-codes/lever/internal/auth"
	"github.com/archimedes-codes/lever/internal/ratelimit"
	"github.com/archimedes-codes/lever/internal/store"
)

// THERE IS NO controlCommandSender INTERFACE, and the absence is the Wave 2 seam
// decision this card settled rather than an omission.
//
// Task 4's sibling draft declared one — SendCommand(ctx, targetID, row) (delivered, err) —
// and hung it on a SECOND ControlDeps field named `Sender`. The registry behind it is the
// registry ControlDeps.Streams already is, so one field carries both duties: a `Streams` with
// no `Sender` compiles and silently 202s every command, which is exactly the partially wired
// state ControlDeps' own doc refuses to represent.
//
// THE SIGNATURE SURVIVES AS THE METHOD'S, on control.go's *controlStreamRegistry.SendCommand,
// and with it the two facts the interface existed to state: the ledger ROW is the parameter
// rather than the request body, which is the never-store rule enforced on a parameter list —
// there is no payload to pass, and passing the recorded row makes it structurally impossible
// for a field this handler never validated to reach a Target — and the bool is a STATE and not
// an error. A false bool means the Target has no stream: the command was recorded and nothing
// will deliver it, which the handler renders as 202. An error means a stream was there and the
// write could not be made, which it renders as 502 with the row still recorded.
//
// THE TYPE IS *controlStreamRegistry AND NOT AN INTERFACE FOR ONE REASON: it is
// unexported, so it can only be named inside this package, and a seam that only this package
// can satisfy is not a seam — it is a field. controlCommandRateLimiter is the counterexample
// and it stays an interface, because Task 7 wires a ratelimit.Limiter from another package
// into it.
//
// controlCommandVerb is one member of the closed verb set.
//
// It is a named string type rather than a bare constant so the five members are one
// vocabulary and the validation is a method on the type, the way notify.Kind.Valid
// already is in this tree. A sixth member is a board decision, not a line added
// here: R1 says the vocabulary is the security boundary, and a boundary that grows
// by adding a case is not one.
type controlCommandVerb string

// The five verbs, spelled exactly as the plan and ADR 0012 spell them.
const (
	// controlVerbPrompt asks the Target to put a question to its human. The
	// question is composed ON THE TARGET — see the file header.
	controlVerbPrompt controlCommandVerb = "prompt"
	// controlVerbDecision is a Controller's answer to a decision the Target asked
	// for. It is a verb on this route; the Target's side of the exchange is not.
	controlVerbDecision controlCommandVerb = "decision"
	// controlVerbStart starts a session on the Target.
	controlVerbStart controlCommandVerb = "start"
	// controlVerbStop stops a session on the Target.
	controlVerbStop controlCommandVerb = "stop"
	// controlVerbStatus asks the Target what it is doing, and it is the one verb
	// whose answer needs no authority to re-check — it reads state rather than
	// changing it.
	controlVerbStatus controlCommandVerb = "status"
)

// controlCommandVerbValid reports whether v is one of the five.
//
// It is the ONLY gate on the verb, and it is exhaustive over the five constants:
// there is no prefix match, no length check standing in for a vocabulary, and no
// default-allow. An empty verb fails it, which is what makes a body with no `verb` a
// 400 rather than a command carrying a zero-value verb.
func (v controlCommandVerb) controlCommandVerbValid() bool {
	switch v {
	case controlVerbPrompt, controlVerbDecision, controlVerbStart, controlVerbStop, controlVerbStatus:
		return true
	default:
		return false
	}
}

// controlCommandRateLimiter is the rate seam step (3) reaches, and it is declared
// here rather than through ratelimit.Limiter for ONE reason: Task 7 wires the
// control surface's own limiter, whose burst comes from LEVER_CONTROL_COMMAND_BURST
// (Task 5), and a collaborator slot on the control surface is where that wiring
// lands.
//
// THE METHOD SET IS ratelimit.Limiter's Allow AND ALONE — same signature, same
// Decision — so the value Task 7 wires is a ratelimit.Limiter with no adapter, on
// the NotifierAddress precedent. Sweep is deliberately NOT in the set: eviction of
// idle buckets is the limiter owner's goroutine, and the claim path's
// TestClaimBudgetNeverSweeps pins that a request path never sweeps for the same
// reason this set cannot offer it.
type controlCommandRateLimiter interface {
	// Allow reports whether controllerID may spend one more command now, spending a
	// unit when it may.
	Allow(ctx context.Context, key string, now time.Time) (ratelimit.Decision, error)
}

// controlCommandRequest is the body of POST /v1/control/commands, and it carries
// three fields.
//
// THERE IS NO PAYLOAD FIELD AND NONE MAY BE ADDED. The three below are two ids and a
// vocabulary member, which is the ledger's own field set read from the wire — a body
// that could carry a prompt would put plaintext in a request log beside the ledger
// that was designed not to be able to hold one.
//
// There is no `user_id` and no `controller_id`: both come from the authenticated
// device's context, so the route is self-scoped by construction and there is no
// ownership field to forge. DisallowUnknownFields is what makes a `prompt`, an
// `args` or a `user_id` a 400.
type controlCommandRequest struct {
	// CommandID is the Controller's idempotency key. The Controller generates it
	// BEFORE the POST and it must be stable across a retry of the same command —
	// that stability is the feature, not a convention.
	CommandID string `json:"command_id"`
	// TargetID is the device the command is addressed to.
	TargetID string `json:"target_id"`
	// Verb is one of the five controlCommandVerb members.
	Verb string `json:"verb"`
}

// controlCommandResponse is what a dispatch answers, and it reports what is KNOWN
// rather than what happened.
//
// THE TWO STAMPS ARE THE AUDIT TRAIL'S WHOLE CONTENT and they are different facts:
// AcceptedAt is when lever took the key and DeliveredAt is when the Target's stream
// took the command. A row with the first and without the second is a command lever
// accepted and may never have delivered — the unknown state, returned rather than
// papered over, and the reason conflating the two is the audit trail's failure mode.
type controlCommandResponse struct {
	// CommandID is the key, echoed so a retry path can read the row it found
	// without re-deriving the key it sent.
	CommandID string `json:"command_id"`
	// Verb is the vocabulary member as recorded.
	Verb string `json:"verb"`
	// AcceptedAt is when the key was recorded.
	AcceptedAt time.Time `json:"accepted_at"`
	// DeliveredAt is when the Target's stream took the command, or null when it did
	// not — which includes the case where no stream was open, and the two are
	// indistinguishable on purpose.
	DeliveredAt *time.Time `json:"delivered_at"`
	// ResultCode is the normalized outcome code, or "" when the outcome is not yet
	// known. A code is never free text.
	ResultCode string `json:"result_code"`
}

// controlRecentCommandsResponse is the body of GET /v1/control/commands/recent.
type controlRecentCommandsResponse struct {
	// Commands is the caller's ledger, newest first, METADATA ONLY.
	Commands []controlCommandResponse `json:"commands"`
	// Limit is the bound this response was built under.
	Limit int `json:"limit"`
}

// controlRecentCommandsDefault is how many ledger rows the audit route returns when
// the query names none, and controlRecentCommandsMax the most one request may ask
// for. Both are constants on controlRecentTargetsDefault's stated ground.
const (
	controlRecentCommandsDefault = 100
	controlRecentCommandsMax     = 500
)

// The command routes' client-visible messages. Each names a fact no presence-route
// message states, on the ground handlers_sync.go's message block gives for its own.
const (
	// controlCommandMalformedMessage answers a body that is well-formed JSON and
	// missing a field this route requires.
	controlCommandMalformedMessage = `the command must be a JSON object with "command_id", "target_id" and "verb"`
	// controlCommandBadVerbMessage answers a verb outside the five. Its own message
	// because the body is WELL-FORMED and within the bound, so the malformed one
	// would be FALSE — and because a client sending `run` or `exec` needs to be told
	// it is outside a closed set rather than sent to re-read its JSON.
	controlCommandBadVerbMessage = `the "verb" must be one of "prompt", "decision", "start", "stop" or "status"`
	// controlUnownedMessage answers an authenticated device with no owner. 403 and
	// not 404, on notifyUnownedMessage's and syncUnownedMessage's stated reasoning:
	// the device is authenticated and correctly scoped, and the resource does not
	// exist FOR THIS CALLER.
	//
	// It is not a defensive-only arm the way controlUnauthenticatedMessage is. A
	// device row with a null user_id authenticates fine, and a command from it would
	// otherwise be recorded with an empty user_id — a row that no ledger read can
	// ever return, and one whose foreign key to users would have to be nullable to
	// be written at all.
	controlUnownedMessage = "the device has no user, so it cannot command anything"
	// controlNotYoursMessage answers a Target the caller does not own AND a Target
	// that does not exist, and the two are ONE answer on purpose: the enumeration
	// defence revokeOwnedDeviceSQL and store's errCommandNotFound both state.
	// Telling them apart would let a Controller probe which device ids are paired,
	// which is a leak about other households.
	//
	// 404 and not 403, because the honest claim is "there is nothing here for you",
	// and a 403 would assert the resource exists.
	controlNotYoursMessage = "no such target for this device"
	// controlTargetNotLiveMessage answers a Target the caller owns whose lease is
	// not live. 409 and not a queue entry, on the file header's argument, and not
	// controlNotYoursMessage's: the Target IS the caller's, so this is a state
	// rather than a lookup, and a Controller retrying after a beat is the normal
	// recovery.
	controlTargetNotLiveMessage = "the target is not live: no recent beat, so nothing would deliver the command"
	// controlTooManyCommandsMessage answers the per-controller outstanding bound in
	// control_commands_bound.go. Its own message rather than
	// controlTooManyRequestsMessage's because the two refusals ask for different
	// things: this one says "finish what you have started" and carries no
	// Retry-After, the other says "wait" and does.
	controlTooManyCommandsMessage = "too many commands are recorded but not delivered: the target's stream is not keeping up"
	// controlTooManyRequestsMessage answers the rate limiter's refusal. It is
	// rendered with a Retry-After header by respondRetryAfter, called BEFORE
	// respondError — see handleControlCommand's step (3).
	controlTooManyRequestsMessage = "too many commands: the controller's rate budget is spent"
	// controlCommandConflictMessage answers a reused command_id whose content
	// differs from the row already recorded. 409, and the card's central rule:
	// collapsing it into "accepted" would let a Controller replay someone else's
	// verb under a key it already holds.
	controlCommandConflictMessage = "that command id is already recorded with different content"
	// controlLedgerFailedMessage answers a ledger read or write that failed for a
	// reason that is neither a conflict nor a disabled store.
	controlLedgerFailedMessage = "the command could not be recorded"
	// controlSendFailedMessage answers step (5)'s failure arm: the command IS
	// recorded and the write to the stream failed. 502 rather than 500 because the
	// collaborator that failed is the one this package reached out to, and the body
	// says nothing about what the Target did, because nothing was delivered.
	controlSendFailedMessage = "the command was recorded but could not be delivered to the target"
	// controlDeliveredUnstampedMessage answers step (6)'s failure arm, and it is the
	// one message on this surface that tells the caller something may have RUN. A
	// stamp that did not land is not a delivery that did not happen, so the body
	// must not invite a retry of an irreversible command.
	controlDeliveredUnstampedMessage = "the command was delivered but its delivery could not be recorded; do not retry it"
	// controlDeliverLogMsg is the fixed subject of step (5)'s log line, for the
	// reason notifySendLogMsg is a constant: one thing for a leak sweep to look
	// for, and two arms that cannot drift apart.
	controlDeliverLogMsg = "control: command delivery failed"
	// controlCommandLogMsg is the same, for step (4)'s, (6)'s and the audit read's
	// failures.
	controlCommandLogMsg = "control: command ledger failed"
)

// controlOutstandingCommands is the per-controller backlog count, and it is ONE value
// for the whole process rather than a field on Deps for two reasons.
//
//   - It is NOT configuration. Nothing a composition decides changes it; it is a
//     bound the package owns, so a package-level value is the honest shape and a Deps
//     field would imply a caller can vary it.
//   - It CANNOT be a field on Task 3's registry, because Task 3's registry holds
//     STREAMS ONLY and exposes no command counter. The bound is this file's and
//     control_commands_bound.go's, and a single process-wide value is what makes the
//     count true for every stream a Controller has open rather than for one of them.
//
// It is a POINTER TO A ZERO-VALUE STRUCT rather than a constructed value because
// controlCommandBound's map is created lazily, so a deployment that never dispatches
// a command never allocates one.
var controlOutstandingCommands = &controlCommandBound{}

// handleControlCommand answers POST /v1/control/commands: one verb to one Target,
// recorded before it is dispatched.
//
// THE SIX STEPS ARE IN THE ORDER THE FILE HEADER STATES, and the degrade order sits
// in front of them: nil control surface, defensive 401, unowned device, body. A body
// is not read before the device is known, so a caller cannot make lever parse a
// payload it is going to refuse.
//
// THE RETURN STATEMENTS BELOW ARE NOT BOILERPLATE. Every one is a fact a Controller
// must be able to tell apart — not yours, not live, over budget, backlog full,
// conflict, not recorded, not delivered — and collapsing any two would either hide a
// state the caller can act on or leak which device ids exist. Where two ARE
// deliberately one answer, the constant says so.
func (s *Server) handleControlCommand(w http.ResponseWriter, r *http.Request) {
	// The nil check first, on every control route, before any body is read.
	//
	// Deps.Control is a ControlDeps VALUE, so the absence answer is controlReady's
	// rather than a comparison against nil: a surface with no Auth, no Store or no
	// Presence cannot serve a control session, and that is the one fact this arm
	// reports. Every other control route reads it the same way.
	if !s.deps.Control.controlReady() {
		respondError(w, http.StatusServiceUnavailable, controlUnavailableMessage)
		return
	}

	device, ok := auth.DeviceFrom(r.Context())
	if !ok {
		respondError(w, http.StatusUnauthorized, controlUnauthenticatedMessage)
		return
	}
	if device.UserID == "" {
		respondError(w, http.StatusForbidden, controlUnownedMessage)
		return
	}

	var req controlCommandRequest
	if err := decodeControlBody(r.Body, &req); err != nil {
		respondControlDecodeError(w, err)
		return
	}
	if req.CommandID == "" || req.TargetID == "" {
		respondError(w, http.StatusBadRequest, controlCommandMalformedMessage)
		return
	}

	verb := controlCommandVerb(req.Verb)
	if !verb.controlCommandVerbValid() {
		respondError(w, http.StatusBadRequest, controlCommandBadVerbMessage)
		return
	}

	// STEP (0), the outstanding bound — and it is BEFORE the rate limiter rather
	// than after it, because the two refusals ask for different things: a full
	// backlog says "finish what you have started" and needs no wait, while a spent
	// budget says "come back" and carries a Retry-After. Spending a rate token to
	// discover the backlog is full would also charge the Controller for a command
	// that was never going to run.
	//
	// THE BOUND IS THIS FILE'S OWN AND IT IS NOT ON THE REGISTRY: Task 3's registry
	// holds STREAMS ONLY and exposes a stream count for the shutdown log, so the
	// count cannot live there even by delegation.
	acquired := controlOutstandingCommands.controlAcquire(device.ID)
	if !acquired {
		respondError(w, http.StatusTooManyRequests, controlTooManyCommandsMessage)
		return
	}

	// STEP (1), authorisation, and it runs before anything is recorded.
	if !s.controlOwnsTarget(r, device.UserID, req.TargetID) {
		// ONE answer for "not yours" and "not found", and the slot is released on
		// the way out: the acquire above is spent whether or not the command runs,
		// and leaving it held would let a Controller that addresses someone else's
		// devices exhaust its own backlog.
		controlOutstandingCommands.controlRelease(device.ID)
		respondError(w, http.StatusNotFound, controlNotYoursMessage)
		return
	}

	// STEP (2), the live lease, and it is what makes the route REFUSE rather than
	// queue: a command to a Target with no recent beat would be a row promising a
	// delivery nothing will perform.
	lease, live, err := s.deps.Control.Presence.LiveFor(r.Context(), req.TargetID, time.Now())
	switch {
	case err != nil:
		controlOutstandingCommands.controlRelease(device.ID)
		s.logger.Error("control: live-lease lookup failed", "error", errLogControlFailed(err),
			"target_id", req.TargetID)
		respondError(w, http.StatusInternalServerError, controlInternalMessage)
		return
	case !live:
		// The lease's Name is logged beside the id because an id alone does not tell
		// an operator WHICH device stopped beating, and neither field is a secret:
		// auth.Device.String() renders exactly these two.
		controlOutstandingCommands.controlRelease(device.ID)
		s.logger.Warn("control: command refused, target not live",
			"target_id", req.TargetID, "target_name", lease.Name, "verb", string(verb))
		respondError(w, http.StatusConflict, controlTargetNotLiveMessage)
		return
	}

	// STEP (3), the rate. Allow AND NEVER Wait: Wait would block a request
	// goroutine for as long as the budget took to refill, which on this surface means
	// holding a connection open against the very resource being protected. Allow plus
	// an explicit refusal is the lever-shaped choice, and ratelimit's
	// Decision{Allowed, RetryAfter} is the pair that encodes it.
	//
	// A nil limiter is a configuration answer and the step is skipped, on
	// Deps.Limiter's stated ground: a budget nobody configured must not invent one.
	if rate := s.deps.Control.Rate; rate != nil {
		decision, err := rate.Allow(r.Context(), device.ID, time.Now())
		if err != nil {
			controlOutstandingCommands.controlRelease(device.ID)
			s.logger.Error("control: rate decision failed", "error", errLogControlFailed(err))
			respondError(w, http.StatusInternalServerError, controlInternalMessage)
			return
		}
		if !decision.Allowed {
			// THE HEADER IS SET BEFORE respondError, AND THE ORDER IS NOT
			// NEGOTIABLE: respondJSON writes Content-Type and then calls
			// WriteHeader, so a header set after that is DROPPED and Go logs
			// "superfluous WriteHeader call". A 429 with no Retry-After is the easy
			// mistake to ship, and a test that reads only rec.Code does not notice —
			// which is why the pin reads rec.Result().Header.
			respondRetryAfter(w, decision.RetryAfter)
			respondError(w, http.StatusTooManyRequests, controlTooManyRequestsMessage)
			return
		}
	}

	// STEP (4), RECORD BEFORE DISPATCH, and it is the at-most-once guarantee: a
	// crash between here and step (5) leaves a recorded-but-undelivered key rather
	// than a silently re-runnable one.
	row, err := s.deps.Control.Store.RecordCommand(r.Context(), store.CommandIn{
		CommandID:    req.CommandID,
		UserID:       device.UserID,
		TargetID:     req.TargetID,
		ControllerID: device.ID,
		Verb:         req.Verb,
	})
	if err != nil {
		controlOutstandingCommands.controlRelease(device.ID)
		switch {
		case errors.Is(err, store.ErrCommandConflict):
			// Same key, DIFFERENT content. 409, and this is the card's central rule:
			// collapsing a conflict into "accepted" would let a Controller replay
			// someone else's verb under a key it already holds, and the retry that
			// was supposed to be safe becomes a second execution nobody approved.
			respondError(w, http.StatusConflict, controlCommandConflictMessage)
		case errors.Is(err, store.ErrDisabled):
			// A deployment with no database. 503 and the same message as the nil
			// collaborator's, because it is the same deployment fact reached by a
			// collaborator that is wired but poolless.
			respondError(w, http.StatusServiceUnavailable, controlUnavailableMessage)
		default:
			// Everything else: a driver failure, a cancelled context, or a
			// foreign-key violation. Nothing was recorded and nothing was sent.
			s.logger.Error(controlCommandLogMsg, "error", errLogControlFailed(err),
				"target_id", req.TargetID, "verb", string(verb))
			respondError(w, http.StatusInternalServerError, controlLedgerFailedMessage)
		}
		return
	}

	// STEP (5) AND (6) ARE BEHIND THIS DEFER, and the reason is the one hazard this
	// type has: from here the command is in the ledger, so the backlog it occupies is
	// a fact about the ledger rather than something this counter may hold forever.
	// Releasing on every path out means a future arm cannot forget to — and forgetting
	// would LEAK backlog room, which fails closed, while releasing early would let a
	// Controller out-run the bound, which fails open. The defer is the direction that
	// cannot fail open.
	defer controlOutstandingCommands.controlRelease(device.ID)

	// STEP (5), and it reaches the SAME registry ControlDeps.Streams is: the field
	// carries the open-stream count for Task 7's shutdown log AND the delivery, so
	// there is one registry per process and the handler cannot deliver to a different
	// one than it counted.
	delivered, err := s.deps.Control.Streams.SendCommand(r.Context(), req.TargetID, row)
	if err != nil {
		// 502, and the command IS recorded: the body says so, because a caller that
		// read this as "nothing happened" would retry a key the ledger already holds.
		s.logger.Error(controlDeliverLogMsg, "error", errLogControlFailed(err),
			"target_id", req.TargetID, "verb", string(verb), "command_id", req.CommandID)
		respondError(w, http.StatusBadGateway, controlSendFailedMessage)
		return
	}
	if !delivered {
		// No stream was open. The command is RECORDED and this is the unknown state
		// made visible: 202 rather than 204, because lever accepted the work and has
		// not done it, which is the case RFC 9110 §15.3.3 reserves 202 for — and the
		// same reading the notification queue's 202 took.
		respondJSON(w, http.StatusAccepted, controlCommandResponse{
			CommandID:   row.CommandID,
			Verb:        row.Verb,
			AcceptedAt:  row.AcceptedAt,
			DeliveredAt: row.DeliveredAt,
			ResultCode:  row.ResultCode,
		})
		return
	}

	// STEP (6), stamp the delivery. The stamp is the handover the CALLER observed, so
	// it carries the caller's clock rather than the database's commit time.
	deliveredAt := time.Now()
	if err := s.deps.Control.Store.MarkCommandDelivered(r.Context(), device.UserID, row.CommandID, deliveredAt); err != nil {
		// The command WAS delivered, and the stamp is what the audit trail reads. A
		// failure here is a ledger failure about a fact that already happened, so it
		// is a 500 whose body warns against a retry — never a 409, which would
		// invite a second execution of an irreversible command.
		s.logger.Error(controlCommandLogMsg, "error", errLogControlFailed(err),
			"target_id", req.TargetID, "verb", string(verb), "command_id", req.CommandID)
		respondError(w, http.StatusInternalServerError, controlDeliveredUnstampedMessage)
		return
	}

	row.DeliveredAt = &deliveredAt
	respondJSON(w, http.StatusOK, controlCommandResponse{
		CommandID:   row.CommandID,
		Verb:        row.Verb,
		AcceptedAt:  row.AcceptedAt,
		DeliveredAt: row.DeliveredAt,
		ResultCode:  row.ResultCode,
	})
}

// handleControlRecentCommands answers GET /v1/control/commands/recent with the
// caller's ledger, newest first, and METADATA ONLY.
//
// METADATA ONLY IS THE NEVER-STORE RULE READ FROM THE READ SIDE rather than a
// trimming: the ledger has no column that could hold a prompt, a tool argument or
// command output, so there is nothing to redact and nothing to leak. A future card
// that wants the outcome DETAIL adds it to the vocabulary of result_code, not to a
// payload column.
//
// THE OWNER COMES FROM THE CONTEXT, so this route is self-scoped by construction and
// the ledger's own user_id predicate is the second bound rather than the first.
func (s *Server) handleControlRecentCommands(w http.ResponseWriter, r *http.Request) {
	if !s.deps.Control.controlReady() {
		respondError(w, http.StatusServiceUnavailable, controlUnavailableMessage)
		return
	}

	device, ok := auth.DeviceFrom(r.Context())
	if !ok {
		respondError(w, http.StatusUnauthorized, controlUnauthenticatedMessage)
		return
	}
	if device.UserID == "" {
		respondError(w, http.StatusForbidden, controlUnownedMessage)
		return
	}

	limit, err := controlRecentCommandsLimit(r)
	if err != nil {
		respondError(w, http.StatusBadRequest, controlBadLimitMessage)
		return
	}

	rows, err := s.deps.Control.Store.RecentCommandsForUser(r.Context(), device.UserID, limit)
	if err != nil {
		if errors.Is(err, store.ErrDisabled) {
			respondError(w, http.StatusServiceUnavailable, controlUnavailableMessage)
			return
		}
		s.logger.Error(controlCommandLogMsg, "error", errLogControlFailed(err), "user_id", device.UserID)
		respondError(w, http.StatusInternalServerError, controlLedgerFailedMessage)
		return
	}

	commands := make([]controlCommandResponse, 0, len(rows))
	for _, row := range rows {
		commands = append(commands, controlCommandResponse{
			CommandID:   row.CommandID,
			Verb:        row.Verb,
			AcceptedAt:  row.AcceptedAt,
			DeliveredAt: row.DeliveredAt,
			ResultCode:  row.ResultCode,
		})
	}

	respondJSON(w, http.StatusOK, controlRecentCommandsResponse{Commands: commands, Limit: limit})
}

// controlRecentCommandsLimit reads the ?limit= query parameter, with the same three
// rules controlTargetsLimit makes and its own ceiling.
func controlRecentCommandsLimit(r *http.Request) (int, error) {
	value := strings.TrimSpace(r.URL.Query().Get("limit"))
	if value == "" {
		return controlRecentCommandsDefault, nil
	}
	parsed, err := parseControlInt(value)
	if err != nil {
		return 0, err
	}
	if parsed <= 0 {
		return 0, fmt.Errorf("server: control recent-commands limit %d is not positive", parsed)
	}
	if parsed > controlRecentCommandsMax {
		// Clamped DOWN, not refused, on controlTargetsLimit's stated ground.
		return controlRecentCommandsMax, nil
	}
	return parsed, nil
}

// controlOwnsTarget answers whether the authenticated device's owner holds
// targetID, and it answers NO for every failure — an error, a nil authorizer, all of
// them.
//
// FAIL-CLOSED IS THE ONLY DIRECTION, on ADR 0012's stated ground for the re-check's
// three arms: a control session whose authority cannot be established is not one
// lever can vouch for. An authorizer that could not be asked is an authorizer that
// did not say yes.
//
// It is a method rather than an inline call for one reason: the fail-closed rule has
// to have ONE spelling, and a reader looking for "where does a lookup error go" has
// one place to look. It does NOT re-check here — the re-check is the held-stream's
// timer's job, and doing it per command would conflate the lease's bound with the
// credential's, which ADR 0012 separates deliberately.
func (s *Server) controlOwnsTarget(r *http.Request, userID, targetID string) bool {
	owns, err := s.deps.Control.Auth.OwnsTarget(r.Context(), userID, targetID)
	if err != nil {
		// The TYPE only, on errLogControlFailed's stated ground: a driver error from
		// an ownership query wraps the two ids and a statement fragment.
		s.logger.Error("control: ownership check failed", "error", errLogControlFailed(err),
			"target_id", targetID)
		return false
	}
	return owns
}
