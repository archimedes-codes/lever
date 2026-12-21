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
//   - WHAT CHANGED HERE, AND WHAT DID NOT. This bullet used to read "No queue, no
//     outbox, no background delivery goroutine, and no 202", and every clause of it is
//     now false: 0009_notification_queue.sql is the outbox, the route answers 202 for
//     the work it has NOT completed (the case RFC 9110 §15.3.3 reserves 202 for, so the
//     citation that argued against it authorises it now), and the delivery goroutine
//     exists in cmd/lever. It is ALSO WIRED, which it was not when this bullet was
//     first corrected: buildServerDeps assigns Deps.NotificationQueue over the
//     *store.PG and run() starts the fifth background goroutine — before those two
//     lines the 202 was unreachable on a real deployment, which is the failure mode
//     TestBuildAppWiresTheQueueAndTheFanoutOverIt exists to catch. Rewritten rather
//     than deleted, because the argument in it was right and the tree moved.
//     WHAT IS STILL TRUE OF THIS FILE: no delivery goroutine runs HERE. The worker is
//     cmd/lever's, joined by runBackgroundSweepers, because a sweeper started in the
//     server package would outlive the store it sweeps.
//   - No per-user quota and no (device, kind) cooldown: both are filed as backlog
//     cards rather than smuggled in, and the group's ThrottleBacklog is the only
//     bound this route ships. THE QUEUE MAKES THE MISSING BUDGET WORSE RATHER THAN
//     BETTER, and that is recorded here rather than discovered later: one device can
//     now fill the queue and starve every other human's notifications, and the backlog
//     survives a restart. docs/api-v1.md §11 names it beside the "No per-user quota"
//     line for the same reason.
//
// WHERE THE TWO COLLABORATOR SEAMS WENT, and it is a move rather than a deletion:
// NotifierAddress and NotificationQueue are now in notifications_seams.go, in the same
// package and reached the same way, because this file crossed AGENTS.md's 600-line
// tripwire while this card was moving the prose out of it. The routes, the handlers, the
// status taxonomy and the body decoding all stay HERE.
package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/archimedes-codes/lever/internal/auth"
	"github.com/archimedes-codes/lever/internal/notify"
	"github.com/archimedes-codes/lever/internal/store"
)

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
	// notifier was configured, Send returned an error. A channel may already have
	// accepted the message at/after DATA, so a client retry may duplicate. It says
	// nothing about the transport, because the transport's error can carry a relay
	// host and a recipient address.
	notifySendFailedMessage = "the notification could not be delivered: the configured " +
		"notification channel returned an error"
	// notifyEnqueueFailedMessage answers the queue's own failure arm: the collaborator
	// was wired, EnqueueNotification returned an error, NOTHING was queued and NOTHING
	// was sent.
	//
	// IT IS A SEPARATE CONSTANT FROM notifySendFailedMessage AND NOT A REUSE, and the
	// reason is this file's own rule for its other pairs — one thing per fact, so two
	// arms cannot drift apart. A body saying "the configured notification channel
	// returned an error" on a row that never reached a channel would send an operator to
	// the channel when the database is what failed.
	//
	// IT SAYS NOTHING ABOUT THE FAILURE EITHER, for the reason the constant above does:
	// an enqueue error wraps a driver error, and a driver error can carry a statement
	// fragment and the owner id.
	notifyEnqueueFailedMessage = "the notification could not be queued: the queue returned an error"
	// notifyStoreFailedMsg is the fixed message of the 500 log line on both routes,
	// a constant for the reason settingsServiceFailedMsg is: one thing for a leak
	// sweep to look for, and two arms that cannot drift apart.
	notifyStoreFailedMsg = "notifications: address lookup failed"
	// notifySendFailedMsg is the same, for the 502 line.
	notifySendLogMsg = "notifications: send failed"
	// notifyEnqueueLogMsg is the same again, for the queue's 502 line — and a THIRD
	// constant rather than a reuse of notifySendLogMsg, because those two lines are how
	// an operator tells "the channel is down" from "the database is down" and one message
	// for both would answer the first question with the second.
	notifyEnqueueLogMsg = "notifications: enqueue failed"
)

// The two notification kinds' prose MOVED TO internal/notify, and this file now
// READS it rather than holding it — which is why there is no prose literal here any
// more and no notifyProse struct either.
//
// WHY THE MOVE HAPPENED, in this file's own words before the move: "THE COMPOSITION
// HAPPENS HERE AND IN ONE PLACE, … so the two routes cannot drift into different
// wording for the same kind". The queued delivery path cannot reach an unexported
// function in internal/server, so the pairs had to move or be duplicated — and
// duplicating two literals into a second package is exactly what the sentence above
// forbids. Moving them is the only option that keeps ONE copy, and there is one:
// internal/notify/prose.go holds the two pairs, the notify.Prose type that
// implements notify.QueueProse, and the switch that selects between them.
//
// WHAT DID NOT MOVE WITH THEM, and the absence is the invariant this file is
// responsible for: no fmt, no text/template and no interpolation on ANY path. The
// device still chooses WHICH pair it gets by sending a kind, and nothing else.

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

// notifyProse and proseForKind MOVED TO internal/notify as notify.Prose, and the
// two call sites below read notify.Prose{}.Prose(kind) rather than a struct. The
// struct did NOT stay behind, and the reason is the one the move exists to serve:
// keeping it would leave two shapes for one pair and the delegation would fill one
// from the other, which is the duplication the move removes.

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
// refuse anyway. The lookup's ERROR arm sits at the end of that order and has two
// answers, not one: store.ErrDisabled is 503 (a deployment fact — no database) and
// anything else is 500 (a driver failure or a cancelled context).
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

	// THE OWNER IS PASSED ALONGSIDE THE ADDRESS, AND THE ADDRESS IS NOW RESOLVED AND
	// THEN DISCARDED on the queued path. Both arguments are needed because the two paths
	// want different things from the same lookup: the synchronous send needs an ADDRESS,
	// and the queue needs an OWNER whose address is resolved at delivery (0009's section
	// 2). handleNotification has already refused an empty UserID, so the owner id it
	// passes is never the empty string.
	s.submitNotification(w, r, kind, address, device.UserID)
}

// notificationTest answers POST /v1/notifications/test: one message to an address
// the REQUEST names, so an operator can check SMTP settings without a `users` row.
//
// THE DIFFERENCES FROM handleNotification ARE EXACTLY THREE — it reads `to` from the
// body, it never consults the address lookup, and it has no unowned-device arm because
// there is no owner involved — and a FOURTH that the queue added: it ALWAYS answers
// synchronously, because submitNotification's queue branch is keyed on a non-empty
// userID and this handler passes "". It sits behind RequireDeviceToken, refuses an empty
// `to` and refuses an unknown key, so it is not an unauthenticated relay.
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

	s.submitNotification(w, r, kind, req.To, "")
}

// submitNotification either DURABLY ACCEPTS a notification or sends it synchronously,
// and the two answers are 202 and 204.
//
// THE BRANCH IS Deps.NotificationQueue, AND IT IS THE WHOLE OF WHAT CHANGED ON THIS
// ROUTE. With a queue wired the route writes one row and answers 202 without touching
// the notifier — the send happens later, on a worker's goroutine, and the client is told
// the truth rather than an outcome lever has not reached yet. With no queue it does
// exactly what it did before the queue landed: compose, send, answer 204.
//
// THE 202's BODY IS `null`, because respondJSON marshals for every status except 204
// and 304 and there is no representation worth returning: the row's id is internal, no
// route exposes it, and inventing a body shape for the tree's FIRST 202 would be a new
// API contract in a card whose subject is delivery.
//
// WHY THE BRANCH TAKES A user_id RATHER THAN AN ADDRESS. The queue's row stores the
// OWNER and the address is resolved at DELIVERY (0009's section 2): a queue that accepted
// an address would freeze one ADR 0008's section 5 makes mutable, and would put a
// recipient in a table whose at-rest property is that it holds none. So the recipient is
// looked up and DISCARDED on this path, which is why the resolution stays AHEAD of the
// branch rather than moving into it.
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
//
// THE GUARD RUNS BEFORE THE QUEUE BRANCH AND BOTH ARMS ANSWER 204 FOR IT, which is the
// property that matters: an unaddressable recipient is a miss on either path, and a
// 202 that meant "queued" for a row that was never written would be the one lie this
// route is not allowed to tell.
func (s *Server) submitNotification(w http.ResponseWriter, r *http.Request, kind notify.Kind, to, userID string) {
	if to == "" {
		respondJSON(w, http.StatusNoContent, nil)
		return
	}

	// THE QUEUE BRANCH, and it is keyed on userID rather than on `to` because the two
	// are different facts: the real route resolved an owner and can queue one, the
	// PROBE named an address and has no owner to queue. A probe row would be a row with
	// no `user_id` to resolve an address from at delivery, which the FK forbids.
	if userID != "" && s.deps.NotificationQueue != nil {
		s.enqueueNotification(w, r, kind, userID)
		return
	}

	// THE PROSE IS LEVER'S AND IT IS READ FROM internal/notify, which is where the
	// two fixed pairs now live. The composition is still ONE composition: notify's
	// own doc carries the sentence this file used to say about it, so the two routes
	// and the queued delivery path cannot drift into different wording for one kind.
	subject, body := notify.Prose{}.Prose(kind)

	err := s.Notifier().Send(r.Context(), notify.Message{
		To:      to,
		Subject: subject,
		Body:    body,
		Kind:    kind,
	})
	if err != nil {
		// 502, and the one status in this API whose whole meaning is "the configured
		// channel returned an error": a channel may already have accepted the message
		// at/after DATA, so a client retry may duplicate. The log line carries the
		// error's TYPE and not its text, because a transport error can carry a relay
		// host and a recipient.
		s.logger.Error(notifySendLogMsg, "error", errLogNotifyFailed(err))
		respondError(w, http.StatusBadGateway, notifySendFailedMessage)
		return
	}

	respondJSON(w, http.StatusNoContent, nil)
}

// enqueueNotification writes one row to the queue and answers 202 with a `null` body.
//
// IT IS A SEPARATE FUNCTION AND NOT AN ARM INSIDE submitNotification because the two
// paths share nothing but their entry: this one never composes prose, never touches the
// notifier and never sees an address, and folding it in would make the synchronous path
// readable only by holding two branches in one head.
//
// THE 502 IS THE SAME STATUS AS THE SEND FAILURE AND IT MEANS SOMETHING DIFFERENT, which
// is why the message and the log line are both their own constants: nothing was queued,
// nothing was sent, a retry is safe, and an operator reading the journal has to be able
// to tell a database failure from a channel failure. The log line carries the error's
// TYPE and none of its text, through the same errLogNotifyFailed, because a driver error
// from the enqueue wraps the owner id and a statement fragment beside it.
//
// THE ERROR IS NOT BRANCHED ON FOR store.ErrDisabled THE WAY THE ADDRESS LOOKUP'S IS.
// A poolless store cannot be reached on this path at all — NotifierAddress is nil when
// there is no database, and that arm answers 503 earlier in handleNotification — so a
// second sentinel branch here would be an arm no deployment can produce.
func (s *Server) enqueueNotification(w http.ResponseWriter, r *http.Request, kind notify.Kind, userID string) {
	if _, err := s.deps.NotificationQueue.EnqueueNotification(r.Context(), userID, string(kind)); err != nil {
		s.logger.Error(notifyEnqueueLogMsg, "error", errLogNotifyFailed(err))
		respondError(w, http.StatusBadGateway, notifyEnqueueFailedMessage)
		return
	}

	// 202, and the body is the four bytes `null` — see submitNotification's doc for
	// why that is the decision rather than an oversight.
	respondJSON(w, http.StatusAccepted, nil)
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
