// Package web — POST /control/decisions, the ONE route in lever that accepts a
// remote answer to a permission prompt.
//
// R3 — ONLY A HUMAN SESSION MAY ANSWER A PERMISSION PROMPT. A device token proves a
// machine, not a person: auth.Device is exactly {ID, Name, Scope, UserID} and carries
// nothing about who is holding it, and the desktop has no notion of who answered
// either (ADR 0012). So the answer is accepted HERE and nowhere else, behind
// RequireHumanSession, and internal/server's device-token arm answers 403 for the
// same rule from the other side.
//
// THE TWO PATHS ARE ONE RENAME APART, AND THE FAILURE IS SILENT.
// /control/decisions is this router's, mounted at "/" by the composition root.
// /v1/control/decisions is internal/server's, and its handler is
// handleControlDecisionDenied — a 403 that exists so a device Controller gets a
// legible refusal instead of a router 404. CHI DOES NOT PANIC WHEN TWO GROUPS
// REGISTER THE SAME METHOD ON THE SAME PATTERN; MEASURED, THE SECOND SILENTLY WINS.
// So if a future card "tidies" this route to /v1/control/decisions, the 403 arm
// disappears WITH NO ERROR AND NO TEST FAILURE, and a device Controller would reach
// the human-only route. Two guards make that edit loud instead:
//
//   - controlDecisionPath is written out as a literal rather than derived from any
//     other path constant, in routes.go's syncPath/syncExportPath style.
//   - render_test.go's TestWebsiteRouteCountIsPinned enumerates the router's
//     registered paths AND asserts this one is present and does not begin with /v1.
//     Neither guard can see internal/server, so neither is complete on its own, and
//     the two together are the most this package can do.
//
// THE ROUTE IS BROWSER-ONLY BY DESIGN, AND THAT IS R3 RATHER THAN AN OVERSIGHT. A
// non-browser Controller cannot satisfy the Origin / Sec-Fetch-Site check that
// CrossOriginMiddleware mounts on this line, and MUST NOT be able to: the defence's
// whole subject is "this came from a page a human is looking at". A same-origin
// fetch from the human's own browser satisfies http.CrossOriginProtection with no
// bypass of any kind — which is why AddInsecureBypassPattern is deliberately NOT
// called for this route either. A bypass is "a decision for the card that owns those
// routes", and THIS CARD OWNS ONE NOW: the decision is NO BYPASS, and it is recorded
// here rather than left for the next reader to discover.
//
// THE AUDIT LINE COPIES revokeDeviceHandler'S SHAPE: fixed vocabulary, Warn, written
// BEFORE the response, carrying the human and the device id — identity, not a
// credential — and NOTHING ELSE. The decision itself is not logged, the request id
// is not logged, and no body byte is: a prompt's answer is a fact about a human's
// judgement, and the line that records it exists to say who and which device, not
// what was decided.
//
// THE TARGET IS PROVEN TO BE THE CALLER'S BEFORE IT IS RELAYED TO. Every other
// control route is self-scoped by construction or gated in SQL; this one takes a
// `target_id` from the body, and the relay writes to any stream whose target id
// matches, so the ownership seam — web.ControlOwnership, declared in
// handlers_control_ownership.go and adapted in cmd/lever's web_decisions.go — is
// called between the body check and the handover. A miss is a 404 that is
// indistinguishable from a device that does not exist, and a deployment with no
// ownership collaborator relays nothing.
package web

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// The decision route's client-visible messages. Every one is a fixed literal and
// NEVER a wrapped error's text: a wrapped error can carry SQL, a file path or a
// connection string, and this response goes to a browser.
const (
	// controlDecisionUnavailableMessage answers a nil DecisionRelay. It is a
	// SEPARATE constant from devicesUnavailableMessage and from
	// settingsUnavailableMessage, and the reason is that the three name different
	// collaborators: "lever cannot read your devices", "lever cannot read your
	// settings" and "lever cannot relay your answer". One shared string would be
	// three facts wearing one sentence, which is the opposite of what the
	// per-handler constants in this package are for.
	controlDecisionUnavailableMessage = "control decisions are unavailable: lever cannot relay your answer right now"
	// controlDecisionMalformedMessage answers every way a body can be wrong:
	// absent, unparseable, not an object, carrying trailing data, carrying an
	// unknown key, carrying a field that is missing or empty, or carrying an
	// oversized body.
	//
	// ONE message for all of them, on the ground internal/server's
	// controlMalformedBodyMessage states: telling a client which keys the handler
	// knows would document lever's schema in an error body. The oversized case gets
	// a 413 of its own because a body over the bound is a DIFFERENT client fact and
	// folding it into a 400 hides a version skew behind a syntax error.
	controlDecisionMalformedMessage = "the answer must be a JSON object with \"target_id\", \"request_id\" and \"decision\""
	// controlDecisionTooLargeMessage answers a body over maxControlDecisionBodyBytes.
	controlDecisionTooLargeMessage = "your answer is too large"
	// controlDecisionInternalMessage is the catch-all on a relay failure. The
	// underlying error is logged, never sent: it wraps whatever the adapter wraps,
	// and a stream write can name a device and a queue.
	controlDecisionInternalMessage = "your answer could not be relayed"
	// controlDecisionUndeliveredMessage answers the OTHER arm, a relay that wrote
	// nothing because the Target had no open stream. Its own message rather than
	// controlDecisionInternalMessage's, because the two ask the human for different
	// things: this one says the answer never arrived and must be given again, and
	// the other says lever could not send it. Collapsing them would leave a human
	// who must retry and a human who need not with one sentence between them.
	controlDecisionUndeliveredMessage = "your answer was not delivered: the device is not listening, so answer again"
)

// maxControlDecisionBodyBytes bounds one answer's body.
//
// 512 is internal/server's maxControlBodyBytes number and it is the right class for
// a body whose whole payload is an id pair and one vocabulary word. The bound exists
// so a browser cannot make lever read an arbitrary amount of memory per request, and
// it is small enough that a body carrying a PROMPT would not fit — the never-store
// rule enforced at the wire rather than only argued in a comment.
const maxControlDecisionBodyBytes = 512

// controlDecision is one member of the answer vocabulary, and it is a CLOSED ENUM OF
// TWO on this side of the seam as well as on internal/server's.
//
// THE STRING IS A NAMED TYPE AND NOT A BARE CONSTANT so the validation is a method
// on the type — control_wire.go's Decision and controlCommandVerb both do it, and
// the reason is the same: a sixth member is a board decision rather than a line
// added here, and a bare string comparison cannot be exhaustive by construction.
//
// THE TWO SPELLINGS MATCH control_wire.go BYTE FOR BYTE ("allow" and "reject"),
// because the adapter in cmd/lever turns this value into a server.Decision and a
// typo here would be a decision that never arrives. The adapter, not this handler,
// is what has to be trusted to translate; this side's job is to make the value it
// receives one of exactly two.
type controlDecision string

// The two members. There is no third, and there is no reserved one.
const (
	// controlDecisionAllow permits the prompted action.
	controlDecisionAllow controlDecision = "allow"
	// controlDecisionReject refuses it. A reject and a dropped connection are the
	// SAME answer under R2, and neither is approval.
	controlDecisionReject controlDecision = "reject"
)

// valid reports whether d is one of the two members.
//
// It is the ONLY gate on the answer and it is exhaustive over the two constants: no
// prefix match, no case folding and no default-allow. An empty decision fails it,
// which is what makes a body with no `decision` a 400 rather than an answer carrying
// a zero value — and an unknown value is refused rather than treated as a reject,
// because answering a prompt on the human's behalf is not something this route is
// here to do.
func (d controlDecision) valid() bool {
	return d == controlDecisionAllow || d == controlDecisionReject
}

// String renders the decision for a log line, in control_wire.go's Decision's stated
// reasoning: a renderer is a closed set and a struct is not.
func (d controlDecision) String() string { return string(d) }

// controlDecisionRequest is the body of POST /control/decisions, and it carries three
// fields.
//
// THERE IS NO PAYLOAD FIELD AND NONE MAY BE ADDED. The three below are two ids and a
// vocabulary member, which is the same set internal/server's controlCommandRequest
// carries and for the same reason: a body that could hold a prompt's text would put
// plaintext in a request log beside the surface that carries ids only.
//
// There is no `user_id`: it comes from the Human on the context, so the route is
// self-scoped by construction and there is no owner field to forge.
// DisallowUnknownFields is what makes a `prompt`, an `args` or a `user_id` a 400.
type controlDecisionRequest struct {
	// TargetID is the device that asked.
	TargetID string `json:"target_id"`
	// RequestID is the client-issued key the Target put on the prompt. It is a KEY
	// and not a lookup: nothing in this package verifies that the prompt exists.
	RequestID string `json:"request_id"`
	// Decision is one of the two controlDecision members.
	Decision string `json:"decision"`
}

// controlDecisionHandler answers POST /control/decisions with the CSRF protection
// mounted, and it is the only place in lever where a remote answer to a gate is
// accepted.
//
// THE ORDER OF THE CHECKS IS THE ORDER OF THIS FILE'S HEADER, and the two 503 arms
// in it come from DIFFERENT LAYERS: a nil Protection is answered by
// CrossOriginMiddleware BEFORE this handler runs at all, and a nil DecisionRelay is
// answered here. A THIRD 503 lives one call further in — a nil ControlOwnership is
// answered by controlOwnershipCheck, after the body is read and before anything is
// relayed — so the three are told apart by their messages and not by their status.
// handlers_control_decisions_test.go asserts WHICH layer produced each one, because
// a status-only assertion passes for the wrong reason.
func controlDecisionHandler(cfg WebsiteConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// First statement, before the body is read: a deployment with no relay
		// must not spend a request's worth of work to answer 503.
		if cfg.DecisionRelay == nil {
			respondHTML(w, http.StatusServiceUnavailable, controlDecisionUnavailableMessage)
			return
		}

		// Defensive, mirroring every other handler behind this middleware: the
		// route sits behind RequireHumanSession, but a zero Human would relay an
		// answer for a person who does not exist — and on this route the human id
		// is the WHOLE of what R3 adds, so it is not a formality.
		human, ok := HumanFrom(r.Context())
		if !ok {
			respondHTML(w, http.StatusUnauthorized, notSignedInMessage)
			return
		}

		var req controlDecisionRequest
		if err := decodeControlDecisionBody(r.Body, &req); err != nil {
			respondControlDecodeError(w, err)
			return
		}

		if req.TargetID == "" || req.RequestID == "" {
			respondHTML(w, http.StatusBadRequest, controlDecisionMalformedMessage)
			return
		}

		// THE OWNERSHIP GATE, AND IT RUNS BEFORE THE RELAY AND NOT AROUND IT.
		//
		// Every other control route is self-scoped by construction or gated in SQL;
		// this one takes a `target_id` from the body, and the relay writes to any
		// stream whose target id matches — the registry has no owner field, by
		// design. So the only thing that could stand between signed-in human A and
		// human B's prompt is that A does not know B's device id, and "A does not
		// know an id" is not an authorisation rule. The check is here rather than in
		// the relay because the relay's subject is delivery;
		// handlers_control_ownership.go is where the seam and the three answers are
		// declared.
		//
		// IT SITS AFTER THE BODY AND BEFORE THE ENUM, and the order is deliberate in
		// both directions. After the body, because a target id that is empty or a
		// decision that is not one of the two is a 400 with no database read behind
		// it — the same rule internal/server's control route states when it refuses to
		// parse a payload it is going to refuse. Before the enum would be the wrong
		// way round for a different reason: a 400 on somebody else's device id would
		// confirm the id exists, and the 404 below must be the first answer a stranger
		// can get.
		//
		// A MISS IS A 404 AND NOT A 403, and the body is the "no such device" one, so
		// "not yours" and "never existed" stay ONE answer.
		if status, message := cfg.controlOwnershipCheck(r, human, req.TargetID); status != 0 {
			respondHTML(w, status, message)
			return
		}

		// THE CLOSED ENUM, APPLIED TO THE RAW STRING BEFORE IT CAN GO ANYWHERE
		// ELSE. An answer outside the two members is refused with 400 rather than
		// coerced into a reject: rejecting an unknown answer would be lever
		// answering the prompt on the human's behalf, which R2's deny-on-drop rule
		// does not authorise — that rule covers a connection that ENDED, not an
		// answer that was malformed.
		decision := controlDecision(strings.TrimSpace(req.Decision))
		if !decision.valid() {
			respondHTML(w, http.StatusBadRequest, controlDecisionMalformedMessage)
			return
		}

		// THE HANDOVER, AND THE THREE ANSWERS IT OWES ARE NOT INTERCHANGEABLE. The
		// target id has been proven to be the caller's device by the gate above, so
		// this is the first point at which the answer and the stream it rides to
		// belong to the same principal.
		delivered, err := cfg.DecisionRelay.RelayDecision(r.Context(), req.TargetID, req.RequestID,
			string(decision), human.ID)
		if err != nil {
			// A stream was there and the write could not be made. The answer is NOT
			// recorded and NOT delivered; saying so is the whole of the body, because
			// a human who read this as "your answer went through" would not answer
			// again and the prompt would hang.
			cfg.LoggerOr(defaultLogger).Error("web: relay control decision failed",
				"error", errLogControlDecisionFailed(err))
			respondHTML(w, http.StatusBadGateway, controlDecisionInternalMessage)
			return
		}
		if !delivered {
			// The Target has no open stream. THE ANSWER IS NOT PENDING AND IT IS NOT
			// APPROVED — under R2 a dropped connection is a DENY, so the human has to
			// be told to answer again rather than left watching a page that implies
			// the question is still open. 202 would be a lie in this direction: it is
			// the status internal/server gives a device Controller that asked to be
			// told "accepted, unknown", and a browser must not be handed an unknown
			// about its own judgement.
			//
			// IT IS A 409 AND NOT A 404 OR A 502. 404 would assert the Target does not
			// exist, which nothing here knows; 502 would assert lever's own write
			// failed, which is the arm above. "The answer did not arrive and the
			// Target is not listening" is a STATE, and 409 is what a state is
			// answered with on this route pair — internal/server's
			// controlTargetNotLiveMessage is the same fact from the device side.
			cfg.LoggerOr(defaultLogger).Warn("control decision not delivered: the target has no open stream",
				"user_id", human.ID,
				"device_id", req.TargetID,
			)
			respondHTML(w, http.StatusConflict, controlDecisionUndeliveredMessage)
			return
		}

		// The audit record, in revokeDeviceHandler's shape: fixed vocabulary, Warn,
		// written BEFORE the response. It carries the human and the device id —
		// identity, not a credential — and NOTHING ELSE: not the answer, not the
		// request id, and not a byte of the body.
		cfg.LoggerOr(defaultLogger).Warn("control decision relayed",
			"user_id", human.ID,
			"device_id", req.TargetID,
			"route", controlDecisionPath,
			"remote", r.RemoteAddr,
		)
		respondHTML(w, http.StatusOK, "your answer was sent")
	}
}

// decodeControlDecisionBody reads one bounded body into target, refusing everything
// this route's contract does not allow.
//
// THE THREE RULES ARE internal/server's decodeControlBody, restated here because
// this package cannot import it and because the rules are the route's rather than
// the package's:
//
//   - DisallowUnknownFields, so a key the handler does not declare is a 400. On a
//     body whose whole payload is an id pair and a vocabulary word, an unknown key
//     is either a version skew or a probe for a field this handler never reads —
//     and a `prompt` or `args` key is BOTH.
//   - decoded.More() refuses a second JSON value rather than discarding it.
//   - http.MaxBytesReader's first argument is deliberately NIL: the writer argument
//     ties the bound to the connection by asking it to CLOSE it on overflow, and
//     this route answers 413 WITH A BODY — a closed connection would make that body
//     undeliverable.
//
// body is an io.ReadCloser and not an io.Reader because http.MaxBytesReader takes
// one; net/http owns r.Body and it is never closed here.
func decodeControlDecisionBody(body io.ReadCloser, target any) error {
	if body == nil {
		return fmt.Errorf("web: decode control decision body: %w", io.EOF)
	}
	decoded := json.NewDecoder(http.MaxBytesReader(nil, body, maxControlDecisionBodyBytes))
	decoded.DisallowUnknownFields()
	if err := decoded.Decode(target); err != nil {
		// io.EOF is what a Decode on an ABSENT body returns. It is not a syntax
		// error anyone can act on, but it is still the same 400: there is no
		// answer to relay.
		return fmt.Errorf("web: decode control decision body: %w", err)
	}
	if decoded.More() {
		return fmt.Errorf("web: decode control decision body: %w", errors.New("a second JSON value followed the first"))
	}
	return nil
}

// respondControlDecodeError maps a body failure to its one status: 413 over the
// bound, 400 for every other way a body can be wrong.
//
// The two are not collapsible, and internal/server's respondControlDecodeError takes
// the same split: a body over the bound is a distinct client fact, and folding it
// into a 400 hides a version skew behind a syntax error.
func respondControlDecodeError(w http.ResponseWriter, err error) {
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		respondHTML(w, http.StatusRequestEntityTooLarge, controlDecisionTooLargeMessage)
		return
	}
	respondHTML(w, http.StatusBadRequest, controlDecisionMalformedMessage)
}

// errLogControlDecisionFailed is the one thing between a relay's error and the log
// line above: the error's TYPE and nothing of its text.
//
// WHY IT EXISTS, in handlers_settings.go's errLogSettingsFailed's terms rather than a
// third answer. The relay is cmd/lever's adapter over internal/server's stream
// registry, and an error from it wraps whatever the layer below wrapped — a stream
// write can name a TARGET and a QUEUE, and a future relay could name a store. The
// audit rule this file states is "identity, not a credential — and nothing else", and
// an error's text is the one field on a log line that is not identity.
//
// IT TAKES ONLY AN error, and that is not carelessness about the shape of the rule:
// this package's imports are internal/config and internal/oidc plus the standard
// library, so it cannot name internal/server's types to branch on. %T is what the
// rule needs anyway — the class, not the message.
func errLogControlDecisionFailed(err error) error {
	return fmt.Errorf("web: control decision relay failure (%T)", err)
}
