// Package server — the two notification routes: the operator probe and the real
// notification, and the collaborator seams they reach through.
//
// THE TWO ROUTES AND WHY THEIR BODIES DIFFER. `POST /v1/notifications` takes
// `{"kind":…}` and NOTHING else, and resolves the recipient from the
// authenticating device's owner; `POST /v1/notifications/test` takes
// `{"kind":…,"to":…}` because an operator probing SMTP is entitled to name an
// address without a `users` row existing. Merging the two would either let a
// device pick its own recipient — phishing relay under lever's own `From:` by
// construction — or make the probe untestable without a provisioned human. The
// difference is the split, not an inconsistency.
//
// WHAT A DEVICE MAY NOT SAY. The body carries one field on the real route, and
// `dec.DisallowUnknownFields()` makes a `to`, a `subject`, a `body` or a
// `session_id` a 400 rather than a hint. The subject and the body of the message
// are chosen by a `switch kind` over TWO FIXED-LITERAL PAIRS — no fmt, no
// template, no interpolation anywhere in this file — so the device's input reaches
// neither the subject nor the body and cannot travel into mail lever sends under
// its own From:. There is no prose-composition helper in this tree and that is
// deliberate: this file holds no format string at all, the standard library's
// template package is imported by no Go file in the tree, and internal/web/templates
// holds six HTML files and no email template.
//
// THE RECIPIENT MISS IS A 204, AND THE NOTIFIER IS NEVER CALLED. A miss — no email
// value, `email_verified` not true, or no such user — is ONE answer on purpose, and
// it maps to 204 rather than to an error: a miss is not a client error, telling the
// three causes apart would reveal which humans have unverified addresses (the
// enumeration defence revokeOwnedDeviceSQL makes the same argument for), and a 503
// would make every default authentik deployment look broken.
//
// AN EMPTY `To` IS NEVER SUBMITTED "to let it fail", AND THE GUARD IS IN THIS FILE
// RATHER THAN IN A COLLABORATOR'S CONTRACT. store.PG.NotifyAddress cannot answer
// ("", true, nil) TODAY — notifyAddressSQL carries `AND email IS NOT NULL`, so every
// row it can return carries an address — but the collaborator seam is where that
// stops being true: any future implementation, or any test double, can answer
// found-with-no-address, and submitNotification would then hand To: "" to the
// notifier, notify.Log would return Message.Validate's error and the route would
// answer 500 for a perfectly normal state. So submitNotification refuses an empty
// recipient itself and answers 204, the miss's own status: an unaddressable
// recipient is not a client error, and distinguishing the causes would tell a caller
// which humans have unverified addresses. The claim in this paragraph is enforced by
// a guard, not inherited from a WHERE clause.
//
// THE TWO SEAMS, AND THEY ARE THE TREE'S TWO SHAPES RATHER THAN ONE. internal/server
// imports internal/store directly for the concrete *store.PG (service → store
// needs no interface: settings_service.go and sync_service.go both say why), but
// the HANDLER consumes the lookup through a narrow collaborator interface on Deps —
// NotifierAddress below — following SettingsStore and SyncStore, because a unit test
// has to reach the "no address" and "notifier down" arms and store.NewDisabled()
// answers ErrDisabled for every statement. cmd/lever therefore gains NO adapter for
// NotifyAddress: it would be a third wiring shape with no precedent and no test that
// needs it. The import of internal/store is not new to this file either —
// handlers_pairing.go, handlers_settings.go and handlers_sync.go all carry it — and
// the one name it contributes here is store.ErrDisabled, which the lookup's error
// arm branches on to answer 503 for a deployment with no database.
//
// WHAT THIS FILE DOES NOT DO, settled rather than omitted:
//
//   - No "no notifier" 503 branch. server.New defaults Deps.Notifier to
//     notify.NewLog and Server.Notifier() is documented never-nil, so there is no
//     state in which the notifier is absent. Answering 503 when SMTP is unconfigured
//     would make every default deployment fail every notification, which contradicts
//     README's boot property.
//   - No per-route deadline. LEVER_CLAIM_TIMEOUT exists for the one route an
//     unauthenticated client can reach; the send itself is bounded by
//     notify.Email's own unconditional socket deadline.
//   - No queue, no outbox, no background delivery goroutine, and no 202. RFC 9110
//     §15.3.3 reserves 202 for work that has not completed, and an acceptance lever
//     cannot honour is what ErrNotConfigured's doc calls out.
//   - No per-user quota and no (device, kind) cooldown: both are filed as backlog
//     cards rather than smuggled in, and the group's ThrottleBacklog is the only
//     bound this route ships.
package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/archimedes-codes/lever/internal/auth"
	"github.com/archimedes-codes/lever/internal/notify"
	"github.com/archimedes-codes/lever/internal/store"
)

// NotifierAddress is the collaborator the real notification route reaches to find
// out WHO to mail: the authenticated device's owner, resolved by the owner's own
// verified address.
//
// WHY THIS IS AN INTERFACE, on SettingsStore's and SyncStore's stated grounds. A
// concrete *store.PG cannot be driven through the arms this route's contract is
// made of: store.NewDisabled() answers store.ErrDisabled for every statement, so
// neither the miss nor a driver failure is reachable from a unit test, and both are
// statuses this file answers. The nil is still a REAL nil — cmd/lever builds the
// production implementation over a *store.PG and leaves the field nil when there is
// no database — so the typed-nil hazard SettingsStore's doc names cannot arise.
//
// THE SERVICE→STORE DIRECTION IS THE OPPOSITE ANSWER AND IS NOT A CONTRADICTION:
// there is no NotifyService here at all, and internal/server may import
// internal/store directly, so a service type over *store.PG "would cost a second
// type and buy nothing". This seam exists for the HANDLER's testability, which is
// the only reason the other two exist too.
//
// THERE IS EXACTLY ONE IMPLEMENTATION, *store.PG's NotifyAddress method, reached
// through cmd/lever with no adapter in between.
type NotifierAddress interface {
	// NotifyAddress returns the owner's delivery address and whether they have one.
	//
	// address is "" whenever found is false, and the three miss causes — no email
	// value, `email_verified` not true, no such user — are ONE answer by design. A
	// miss is NOT an error and maps to 204 with the notifier uncalled. An error maps
	// to 503 when it wraps store.ErrDisabled — the deployment has no database, which
	// is a deployment fact rather than an outage — and to 500 otherwise, which is a
	// driver failure or a cancelled context.
	//
	// THE CONTRACT IS `found == true` ENTAILS A NON-EMPTY ADDRESS, and the handler
	// does NOT rely on it: submitNotification refuses an empty `to` and answers 204
	// without a submit, so an implementation that ever answered ("", true, nil)
	// cannot turn a normal state into a 500. That is the point of the seam: the arm a
	// concrete poolless store cannot reach is the arm a future implementation is most
	// likely to get wrong.
	NotifyAddress(ctx context.Context, userID string) (address string, found bool, err error)
}

// errTrailingNotificationData means a second JSON value followed the first.
//
// It is UNEXPORTED and no caller branches on it: the handler answers ONE 400 for
// every body failure, and it exists so the wrap a reader sees in a stack says which
// of the failures it was. Nothing here needs a sentinel in the AGENTS.md sense —
// the status mapping in respondNotificationDecodeError branches on
// *http.MaxBytesError and on nothing declared here.
var errTrailingNotificationData = errors.New("the notification body carries a second JSON value")

// maxNotificationBodyBytes bounds one notification request, on BOTH routes.
//
// A CONSTANT and not a LEVER_ variable, on maxSettingsBytes' stated ground: nothing
// branches on the value, so a knob would buy configurability for a number no
// decision reads, at the cost of a variable's eight registration points.
//
// 512 is maxClaimBodyBytes' number and it is the right class for a body whose whole
// payload is one short vocabulary word: `{"kind":"question"}` is 20 bytes and the
// probe's `{"kind":"finished","to":"…"}` is a few dozen more with any plausible
// address. The headroom is for indentation and a client that sends extra
// whitespace, and the bound exists so a device cannot make lever read an arbitrary
// amount of memory per request.
const maxNotificationBodyBytes = 512

// The notification routes' client-visible messages.
//
// Every one is a fixed literal here and NEVER a wrapped error's text, per
// respond.go's contract: a wrapped error can carry SQL, a host or a connection
// string, and on this route the transport's error carries a RELAY HOST and can
// carry the recipient's address.
const (
	// notifyUnavailableMessage answers a nil Deps.NotifierAddress, AND a lookup that
	// answers store.ErrDisabled: both arms say "this deployment cannot resolve a
	// recipient", and reusing one constant rather than declaring a second is the
	// point — two texts for one deployment fact is two things to keep in step.
	//
	// It is NOT an answer for "SMTP is not configured" — that state has no handler
	// code at all, because the notifier defaults to notify.NewLog and the message
	// is logged. See the file header.
	notifyUnavailableMessage = "notifications are unavailable: no database is configured"
	// notifyUnauthenticatedMessage answers a request that reached a handler with no
	// device in its context. DEFENSIVE and unreachable through the router, exactly as
	// devicesUnauthenticatedMessage and settingsUnauthenticatedMessage are.
	notifyUnauthenticatedMessage = "a device token is required"
	// notifyUnownedMessage answers an authenticated device with no owner: there is
	// no human to notify, so there is nothing to resolve.
	//
	// 403 and not a 204-with-no-send, and not 404: the device is authenticated and
	// correctly scoped, and the resource does not exist FOR THIS CALLER — the same
	// argument settingsUnownedMessage and syncUnownedMessage make.
	notifyUnownedMessage = "the device has no user, so it cannot notify anyone"
	// notifyMalformedMessage answers every way a body can be wrong, on BOTH routes:
	// absent, unparseable, not an object, carrying trailing data, carrying an unknown
	// key, or carrying a kind that is missing or not one of lever's two.
	//
	// ONE MESSAGE FOR ALL OF THEM is the precedent (handlers_settings.go's
	// "the client gets the fact, never the parse error's text") and it does real work
	// here: on the probe an unknown key IS a version skew, and telling a client which
	// keys the handler knows would document lever's schema in an error body.
	notifyMalformedMessage = "the request body must be a JSON object with \"kind\""
	// notifyTooLargeMessage answers a body over maxNotificationBodyBytes. It is
	// 413 and not 400, on the sync precedent rather than the pairing one — see
	// readNotificationBody.
	notifyTooLargeMessage = "the notification is too large"
	// notifyInternalMessage is the catch-all on both routes. The underlying error is
	// logged through errLogNotifyFailed, never sent.
	notifyInternalMessage = "the notification could not be sent"
	// notifySendFailedMessage answers the one status this API had no member for: the
	// notifier was configured, Send returned an error, nothing was sent and a retry
	// is safe. It says nothing about the transport, because the transport's error can
	// carry a relay host and a recipient address.
	notifySendFailedMessage = "the notification could not be delivered: the configured " +
		"notification channel returned an error"
	// notifyStoreFailedMsg is the fixed message of the 500 log line on both routes,
	// a constant for the reason settingsServiceFailedMsg is: one thing for a leak
	// sweep to look for, and two arms that cannot drift apart.
	notifyStoreFailedMsg = "notifications: address lookup failed"
	// notifySendFailedMsg is the same, for the 502 line.
	notifySendLogMsg = "notifications: send failed"
)

// The two notification kinds' prose, as TWO FIXED-LITERAL PAIRS.
//
// These are the ONLY user-facing notification prose in the tree, and there is no
// mechanism around them on purpose: no fmt, no text/template and no interpolation
// anywhere in this file, because the moment a message is composed from decoded
// input it can carry a device's text into mail lever sends under its own From:. The
// register — a short imperative subject, one line of body — is helpers_test.go's
// testMessage() fixture's, which is the only other notification prose that exists.
//
// A device chooses WHICH pair it gets by sending a kind, and nothing else.
const (
	// notifyQuestionSubject and notifyQuestionBody answer notify.KindQuestion: a
	// session is blocked waiting for a human answer.
	notifyQuestionSubject = "Archimedes: a session needs your answer"
	notifyQuestionBody    = "A session is waiting for an answer before it can continue. " +
		"Open Archimedes to respond."
	// notifyFinishedSubject and notifyFinishedBody answer notify.KindFinished: the
	// session completed its work.
	notifyFinishedSubject = "Archimedes: a session finished"
	notifyFinishedBody    = "A session finished its work. Open Archimedes to see the result."
)

// notificationRequest is the body of the REAL route, and it carries ONE field.
//
// There is no `to`, no `subject`, no `body` and no `session_id`, and each absence is
// a decision rather than a trimming. Message.Validate requires a non-empty Subject
// AND Body, so lever must compose them — and composing them from anything the device
// sent is the spoof this route exists to prevent: a device-supplied body under
// lever's own `From:` is phishing relay by construction, and wireMessage's B-encoding
// and quoted-printable are TRANSPORT safety rather than anti-spoofing. `kind` is the
// one field that genuinely is the device's fact, it already has a validated
// vocabulary (notify.Kind.Valid) and it already has a wire use (the X-Lever-Kind:
// header internal/notify/email.go sets), so it is the one field that survives.
//
// DisallowUnknownFields is what makes the other four a 400 rather than a hint: a
// client sending one is either a version skew or is probing for a field this handler
// never reads.
type notificationRequest struct {
	// Kind is which event to report. It must be one of notify.Kind's two validated
	// values; anything else is a 400.
	Kind string `json:"kind"`
}

// notificationProbeRequest is the body of the PROBE, and it is the real route's body
// plus one field.
//
// A SEPARATE TYPE RATHER THAN A SECOND FLAG, and the reason is that `to` has to be
// refused on one route and required on the other. DisallowUnknownFields refuses a
// key that is not declared on the struct it decodes into, so a shared struct would
// have to be told which route it is on — and a decoder that takes a policy argument
// is a decoder whose behaviour depends on something the request does not say. Two
// types make the asymmetry structural: `to` is simply not in the real route's
// vocabulary, so sending it is an unknown key and a 400 without any code deciding
// that.
type notificationProbeRequest struct {
	// Kind is which event to report, and the validation is the real route's.
	Kind string `json:"kind"`
	// To is the recipient address, REQUIRED on this route. An empty one is a 400
	// rather than a submit: notify.Message.Validate refuses an empty To, so
	// forwarding it would answer a malformed request with a 500.
	To string `json:"to"`
}

// notifyProse is one of lever's two fixed pairs, and a struct rather than two
// returns so proseForKind has one thing to hand back.
type notifyProse struct {
	// subject is the Message's Subject line.
	subject string
	// body is the Message's Body.
	body string
}

// proseForKind returns lever's fixed subject and body for a validated kind.
//
// IT IS A SWITCH OVER A VALIDATED VOCABULARY AND NOT A COMPOSITION: two literals in,
// two literals out, no fmt and no template anywhere in the file. That is the whole
// anti-spoofing argument for the message CONTENT — the device chooses which pair it
// gets and nothing more.
//
// The default arm is unreachable, because notificationKind has already refused
// anything Kind.Valid does not accept. It answers the question pair rather than an
// empty one so that an impossible case cannot become a Message that
// Message.Validate refuses — which would turn a routing bug into a 500.
func proseForKind(kind notify.Kind) notifyProse {
	switch kind {
	case notify.KindFinished:
		return notifyProse{subject: notifyFinishedSubject, body: notifyFinishedBody}
	case notify.KindQuestion:
		return notifyProse{subject: notifyQuestionSubject, body: notifyQuestionBody}
	default:
		return notifyProse{subject: notifyQuestionSubject, body: notifyQuestionBody}
	}
}

// notificationKind decodes the one string the device is allowed to choose, and
// refuses anything outside notify.Kind's two validated values.
//
// THE VOCABULARY IS notify.Kind's AND NOT A SECOND LIST HERE. Kind.Valid is the
// same predicate notify.Message.Validate runs, so a kind that passes this check
// cannot fail Validate on that count — which is what keeps the two routes' 400
// taxonomy and the notifier's own validation saying the same thing.
func notificationKind(raw string) (notify.Kind, error) {
	kind := notify.Kind(raw)
	if !kind.Valid() {
		return "", fmt.Errorf("server: notification kind %q is not one lever emits", raw)
	}
	return kind, nil
}

// errLogNotifyFailed is the one thing between a collaborator error and the log line
// on either failure arm.
//
// It is errLogSettingsFailed's and errLogSyncFailed's shape — a fixed subject plus
// the error's TYPE with %T, and none of its text — and the reason it is a third
// copy rather than an import is the same one handlers_sync.go's header gives: the
// three packages answer different leaks, and what must not drift is the BEHAVIOUR.
//
// On this route the leak is specific and it is not a secret: a driver error from
// notifyAddressSQL wraps the user id, and an error from notify.Email's transport can
// carry the RELAY HOST and, in a message an operator would recognise, the recipient.
// Neither belongs in a journal line that the request logger already writes next to.
func errLogNotifyFailed(err error) error {
	return fmt.Errorf("notifications: %T", err)
}

// handleNotification answers POST /v1/notifications: one message to the
// authenticated device's owner, composed by lever.
//
// THE DEGRADE ORDER IS THE TREE'S AND IT IS STATEMENT ORDERED: nil collaborator
// first (a 503 for the one deployment fact, before any request work), then the
// defensive 401, then the unowned 403, then the body. Reading a body before
// authenticating would let a caller make lever parse a payload it was going to
// refuse anyway.
//
// THE LOOKUP'S ERROR ARM SITS AT THE END OF THAT ORDER and has two answers, not one:
// store.ErrDisabled is 503 (a deployment fact — no database) and anything else is
// 500 (a driver failure or a cancelled context). See the arm's own comment for why
// the sentinel is branched on rather than folded into the catch-all.
//
// The owner comes from auth.DeviceFrom(r.Context()) and never from a path, a query
// parameter or a body field, so the route is self-scoped by construction and there
// is no ownership check to write.
func (s *Server) handleNotification(w http.ResponseWriter, r *http.Request) {
	// First statement, before any body is read: a deployment with no database
	// must not spend a request's worth of parsing to answer 503.
	if s.deps.NotifierAddress == nil {
		respondError(w, http.StatusServiceUnavailable, notifyUnavailableMessage)
		return
	}

	device, ok := auth.DeviceFrom(r.Context())
	if !ok {
		respondError(w, http.StatusUnauthorized, notifyUnauthenticatedMessage)
		return
	}

	if device.UserID == "" {
		respondError(w, http.StatusForbidden, notifyUnownedMessage)
		return
	}

	var req notificationRequest
	if err := decodeNotificationBody(r.Body, &req); err != nil {
		respondNotificationDecodeError(w, err)
		return
	}

	kind, err := notificationKind(req.Kind)
	if err != nil {
		respondError(w, http.StatusBadRequest, notifyMalformedMessage)
		return
	}

	address, found, err := s.deps.NotifierAddress.NotifyAddress(r.Context(), device.UserID)
	if err != nil {
		// THE TWO FAILURES THE LOOKUP CAN ANSWER WITH, AND THEY ARE NOT ONE FACT.
		//
		// store.ErrDisabled is a DEPLOYMENT fact and it is 503: the feature is
		// implemented, this deployment has no database, and those are different
		// things a caller must be able to tell apart — handlers_devices.go's
		// auth.ErrStoreUnavailable branch is the tree's precedent for exactly that,
		// and the sentinel's own doc says the routes that need a database report
		// 503 with it. It reaches here rather than through the nil-collaborator
		// 503 above whenever a future composition hands the route a collaborator
		// that is a *store.PG with no pool, so it is branched on rather than left to
		// fall into the catch-all and answer "the notification could not be sent" —
		// an internal-error message for a deployment fact.
		if errors.Is(err, store.ErrDisabled) {
			respondError(w, http.StatusServiceUnavailable, notifyUnavailableMessage)
			return
		}
		// Everything else is a driver failure or a cancelled context, and it is 500
		// and NEVER 502: 502 asserts the notifier was reached and errored, and here
		// nothing was ever composed. It is also never a 401, which would blame the
		// device for our outage.
		s.logger.Error(notifyStoreFailedMsg, "error", errLogNotifyFailed(err))
		respondError(w, http.StatusInternalServerError, notifyInternalMessage)
		return
	}
	if !found {
		// THE MISS, and the row Decision 1's authentik cost lands in. 204, no log
		// line at ERROR — this is the normal state of a deployment whose provider
		// sends email_verified=False — and above all NO SUBMIT: the empty address
		// this lookup answers is the one submitNotification refuses, and the two
		// arms agree on 204 so a caller cannot tell a miss from an unaddressable
		// recipient.
		respondJSON(w, http.StatusNoContent, nil)
		return
	}

	s.submitNotification(w, r, kind, address)
}

// notificationTest answers POST /v1/notifications/test: one message to an address
// the REQUEST names, so an operator can check SMTP settings without a `users` row.
//
// It is the SAME handler shape as handleNotification with the recipient resolved
// differently, and the differences are exactly three: it reads `to` from the body,
// it never consults the address lookup, and its degrade order has no unowned-device
// arm because there is no owner involved — a device token is what authorises the
// send and nothing else.
//
// THE PROBE IS NOT AN UNAUTHENTICATED RELAY. It sits behind RequireDeviceToken like
// every other leaf here, it refuses an empty `to` (which would otherwise submit an
// empty To and earn a 500), and it refuses an unknown key like the real route does.
func (s *Server) notificationTest(w http.ResponseWriter, r *http.Request) {
	// The defensive read, and on THIS route it is not only defensive: the probe is
	// the one handler in the tree that submits to an address the REQUEST names, so
	// the credential is the only thing standing between it and an open relay. The
	// device is not used for anything else — the address is not resolved from an
	// owner here, and nothing about the device is logged or sent, because a recipient
	// must not be told which device asked.
	if _, ok := auth.DeviceFrom(r.Context()); !ok {
		respondError(w, http.StatusUnauthorized, notifyUnauthenticatedMessage)
		return
	}

	var req notificationProbeRequest
	if err := decodeNotificationBody(r.Body, &req); err != nil {
		respondNotificationDecodeError(w, err)
		return
	}

	kind, err := notificationKind(req.Kind)
	if err != nil {
		respondError(w, http.StatusBadRequest, notifyMalformedMessage)
		return
	}
	if req.To == "" {
		// Required HERE and not on the real route, because there is no lookup to
		// fall back to: an empty To would be refused by Message.Validate and answered
		// as a 500 for what is plainly a malformed request. The message is the same
		// fixed one, so the probe's 400 taxonomy stays ONE message across all its
		// arms.
		respondError(w, http.StatusBadRequest, notifyMalformedMessage)
		return
	}

	s.submitNotification(w, r, kind, req.To)
}

// submitNotification composes lever's fixed prose for kind, submits it to the
// notifier, and maps the outcome to 204 or 502.
//
// THE COMPOSITION HAPPENS HERE AND IN ONE PLACE, from two constants, so the two
// routes cannot drift into different wording for the same kind.
//
// THE EMPTY-RECIPIENT GUARD IS HERE, and it is the enforcement behind the file
// header's claim that an empty `To` is never submitted. Both routes already refuse
// an empty recipient before they reach this line — the real route's miss answers
// 204 without a submit, and the probe answers 400 — so today the guard is
// belt-to-braces. It earns its place anyway because the recipient is a COLLABORATOR
// ANSWER: NotifierAddress is an interface, and an implementation that answered
// ("", true, nil) would otherwise put To: "" into a Message, which notify's
// Validate refuses, which would make the route answer 500 for a normal state rather
// than a client error. The answer is the MISS's own 204 and not a status of its own:
// a recipient lever cannot address is not a client error, and a distinct status per
// cause would tell a caller which humans have unverified addresses.
func (s *Server) submitNotification(w http.ResponseWriter, r *http.Request, kind notify.Kind, to string) {
	if to == "" {
		respondJSON(w, http.StatusNoContent, nil)
		return
	}

	prose := proseForKind(kind)

	err := s.Notifier().Send(r.Context(), notify.Message{
		To:      to,
		Subject: prose.subject,
		Body:    prose.body,
		Kind:    kind,
	})
	if err != nil {
		// 502, and the one status in this API whose whole meaning is "the configured
		// channel returned an error": nothing was sent, so a retry is safe. The
		// log line carries the error's TYPE and not its text, because a transport
		// error can carry a relay host and a recipient.
		s.logger.Error(notifySendLogMsg, "error", errLogNotifyFailed(err))
		respondError(w, http.StatusBadGateway, notifySendFailedMessage)
		return
	}

	respondJSON(w, http.StatusNoContent, nil)
}

// respondNotificationDecodeError maps a body failure to its one status: 413 over
// the bound, 400 for every other way a body can be wrong.
//
// THE TWO ARE NOT COLLAPSIBLE, AND THE TREE'S TWO PRECEDENTS DISAGREE.
// handlePairingClaim passes its ResponseWriter to http.MaxBytesReader and answers an
// oversized body 400; handlePutSettings and readSyncPushBody distinguish 413. This
// route takes the SYNC precedent, because a body over the bound is a distinct client
// fact and folding it into a 400 hides a version skew behind a syntax error. The
// 400 is then ONE message for every other arm, on handlers_settings.go's stated
// rule.
func respondNotificationDecodeError(w http.ResponseWriter, err error) {
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		respondError(w, http.StatusRequestEntityTooLarge, notifyTooLargeMessage)
		return
	}
	respondError(w, http.StatusBadRequest, notifyMalformedMessage)
}

// decodeNotificationBody reads one bounded body into target, refusing everything
// this pair of routes' contract does not allow.
//
// target is *notificationRequest on the real route and *notificationProbeRequest on
// the probe, and THAT is what makes `to` a 400 on one and a requirement on the
// other: DisallowUnknownFields refuses a key that is not declared on the struct it
// decodes into, so no code has to decide which route this is.
//
// THE BOUND IS maxNotificationBodyBytes ON BOTH ROUTES, and MaxBytesReader's first
// argument is deliberately NIL, on readSyncPushBody's stated ground: the writer
// argument ties the bound to the connection by asking it to CLOSE the connection on
// overflow, and this route answers 413 WITH A BODY — a closed connection would make
// that body undeliverable. The bound itself is unchanged, and the read still fails
// with *http.MaxBytesError at the same byte.
//
// decoded.More() refuses a second JSON value rather than silently discarding it, on
// readSettingsObject's reasoning: one request is one notification, and a client that
// sent two has a bug worth a 400.
//
// The body is an io.ReadCloser and not an io.Reader because http.MaxBytesReader
// takes one; net/http owns r.Body and it is never closed here — handlePairingClaim's
// comment states the rule.
func decodeNotificationBody(body io.ReadCloser, target any) error {
	decoded := json.NewDecoder(http.MaxBytesReader(nil, body, maxNotificationBodyBytes))
	decoded.DisallowUnknownFields()
	if err := decoded.Decode(target); err != nil {
		// io.EOF is what a Decode on an ABSENT body returns. It is not a syntax
		// error anyone can act on, but it is still the same 400: there is no
		// notification to send.
		return fmt.Errorf("server: decode notification body: %w", err)
	}
	if decoded.More() {
		return fmt.Errorf("server: decode notification body: %w", errTrailingNotificationData)
	}
	return nil
}
