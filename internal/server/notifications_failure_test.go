// The pins on the two notification routes' FAILURE arms: what each failure answers,
// and the two that must never be confused with one another.
//
// WHY IT IS A FILE OF ITS OWN. handlers_notifications_test.go's subject is the
// routes' success and client-error halves — the happy path, the body taxonomy, the
// recipient MISS and the bound — and this file's subject is the other half of the
// same contract: the three statuses a failure can earn and the two that must not
// be collapsed. That is a different argument from the taxonomy's, and AGENTS.md's
// rule is one subject per file named for its subject: the failure arms borrow from
// THREE production files (the degrade order is handlers_sync.go's, the 503
// sentinel branch is handlers_devices.go's, the fixed-message constants are
// handlers_settings.go's), and a reader holding this file in one pass sees which
// failure belongs to which.
//
// THE THREE FAILURES AND THE THREE STATUSES, because two of them are one word
// apart in a journal and nothing in the response says which happened:
//
//   - the notifier was configured, Send returned an error → 502; a channel may
//     already have accepted the message at/after DATA, so a client retry may duplicate;
//   - the address lookup failed for a REASON (a driver failure, a cancelled
//     context) → 500, and never 502, because nothing was ever composed;
//   - the address lookup failed because there is NO DATABASE (store.ErrDisabled) →
//     503, the same status the nil-collaborator arm answers, because it is the same
//     deployment fact reached by a second path.
//
// The last two are the pair this file exists for. Both are errors from the same
// call, and answering the second with the first's message would tell an operator
// running with LEVER_DATABASE_URL unset that lever hit an internal error.
//
// WHAT IS NOT HERE and is pinned in the files beside this one: the log side of the
// two failure arms (notifications_log_test.go owns the leak boundary — no address
// and no transport text in any record), and the composition root's own wiring of
// them (cmd/lever's e2e file owns the boot property that a no-database deployment's
// DEFAULT notifier accepts a send rather than being unavailable — while the real
// route still answers 503 there, because its NotifierAddress is nil, and it is the
// PROBE that answers through the log notifier).
package server

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/archimedes-codes/lever/internal/notify"
	"github.com/archimedes-codes/lever/internal/store"
)

// TestNotificationTransportFailureIs502 pins the one status this API did not have
// before this card, and the two things it must not leak.
//
// 502 MEANS EXACTLY ONE THING HERE: the notifier was configured, Send returned an
// error. A channel may already have accepted the message at/after DATA, so a client
// retry may duplicate. That distinction is why it is not a 500 — a 500 tells a client
// its request was mishandled, and here the request was fine and the relay blinked.
//
// The response carries NO internal error text and NO address, and both are
// asserted rather than assumed: the fixture error's text carries an address and a
// host, so a handler that passed the error through would fail this test.
func TestNotificationTransportFailureIs502(t *testing.T) {
	notifier := &fakeNotifier{send: func(notify.Message) error { return errNotifySend }}
	h, _ := newNotifyHarness(t, notifyOverrides{notifier: notifier})

	rec := h.postNotify(t, `{"kind":"question"}`)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("POST %s with a failing notifier = %d, want 502 (body %q)", notifyRealPath,
			rec.Code, rec.Body.String())
	}

	body := rec.Body.String()
	if got := errorText(t, rec); got != notifySendFailedMessage {
		t.Errorf("the 502 message is %q, want %q", got, notifySendFailedMessage)
	}
	if strings.Contains(body, notifyTestAddress) {
		t.Errorf("the 502 body carries the recipient's address: %q", body)
	}
	for _, fragment := range []string{"smtp", "550", "relay", "owner@example.com", "smtp.internal"} {
		if strings.Contains(body, fragment) {
			t.Errorf("the 502 body carries %q from the transport's error: %q", fragment, body)
		}
	}
	if len(notifier.sent) != 1 {
		t.Errorf("the notifier was called %d time(s), want 1: the handler submits once and "+
			"the retry policy is the decorator's, not this route's", len(notifier.sent))
	}
}

// TestNotificationStoreFailureIs500AndNever502 separates the two failures that
// could both be described as "something behind the handler did not work".
//
// A lookup failure is 500 and a send failure is 502, and the difference is not
// pedantry: 502 asserts the notifier was reached and errored, so a route that
// answered 502 for a database outage would tell an operator to retry a send that
// never got as far as being composed.
//
// The fixture error is a DRIVER failure and not store.ErrDisabled, and that is what
// keeps this arm's 500 true: a lookup that could not be performed at all is a
// different fact and answers 503, pinned beside this one.
func TestNotificationStoreFailureIs500AndNever502(t *testing.T) {
	h, _ := newNotifyHarness(t, notifyOverrides{storeErr: errNotifyStoreDown})

	rec := h.postNotify(t, `{"kind":"question"}`)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("POST %s with a failing lookup = %d, want 500 (body %q)", notifyRealPath,
			rec.Code, rec.Body.String())
	}
	if got := errorText(t, rec); got != notifyInternalMessage {
		t.Errorf("the 500 message is %q, want %q", got, notifyInternalMessage)
	}
	if len(h.notifier.sent) != 0 {
		t.Error("the notifier was called even though the lookup failed: an empty address " +
			"must never be submitted")
	}
}

// TestNilAddressLookupAnswers503 is the no-database answer, and it exists on this
// route for the same reason it does on the settings and sync ones: a deployment
// with no database cannot resolve a recipient, and answering that with a 204 would
// be the one lie a silent no-op is not allowed to tell.
//
// THE CONTRAST WITH THE MISS IS THE POINT OF THE TEST. A miss answers 204 and the
// notifier stays uncalled, so the two arms must never be collapsed: one is "this
// human has no verified address" (normal, and ADR 0008's authentik cost) and the
// other is "lever cannot ask" (a deployment fact).
func TestNilAddressLookupAnswers503(t *testing.T) {
	h, _ := newNotifyHarness(t, notifyOverrides{nilAddresses: true})

	rec := h.postNotify(t, `{"kind":"question"}`)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("POST %s with no address lookup = %d, want 503 (body %q)", notifyRealPath,
			rec.Code, rec.Body.String())
	}
	if got := errorText(t, rec); got != notifyUnavailableMessage {
		t.Errorf("the 503 message is %q, want %q", got, notifyUnavailableMessage)
	}
	if len(h.notifier.sent) != 0 {
		t.Error("the notifier was called with no address lookup wired")
	}
}

// TestDisabledAddressLookupIs503AndNot500 is the second route to the SAME
// deployment fact, and it is the one the nil-collaborator arm above cannot reach.
//
// store.ErrDisabled is what store.PG.NotifyAddress answers when its pool is nil, and
// that is a NORMAL state rather than a failure: buildApp runs the whole server over
// store.NewDisabled() whenever LEVER_DATABASE_URL is unset. A collaborator wired
// over a poolless *store.PG therefore reaches this route with an error that says
// "no database", and answering it with notifyInternalMessage — "the notification
// could not be sent" — would tell a caller an internal error happened on a deployment
// whose own configuration says otherwise.
//
// THE PRECEDENT IS handlers_devices.go, whose 500 arm switches on
// errors.Is(err, auth.ErrStoreUnavailable) and answers 503 on the sentinel's own doc
// ("the feature is implemented, the deployment has no database, and those are
// different facts that a caller must be able to tell apart"). The sentinel is
// internal/store's OWN, not a second one declared here: store.ErrDisabled's doc already
// says the routes that need a database report 503 with it, and inventing a parallel
// sentinel for this route would be two names for one deployment fact.
func TestDisabledAddressLookupIs503AndNot500(t *testing.T) {
	h, _ := newNotifyHarness(t, notifyOverrides{storeErr: fmt.Errorf("store: notify address: %w", store.ErrDisabled)})

	rec := h.postNotify(t, `{"kind":"question"}`)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("POST %s with a lookup that answers store.ErrDisabled = %d, want 503 (body %q): "+
			"the deployment has no database and that is a deployment fact, not an internal error",
			notifyRealPath, rec.Code, rec.Body.String())
	}
	if got := errorText(t, rec); got != notifyUnavailableMessage {
		t.Errorf("the 503 message is %q, want %q: the same one the nil-collaborator arm uses, "+
			"because it is the same fact", got, notifyUnavailableMessage)
	}
	// The 500 arm's own message must not appear: a body saying "the notification
	// could not be sent" on a deployment that is configured as it is meant to be is
	// the misleading answer this branch exists to remove.
	if strings.Contains(rec.Body.String(), notifyInternalMessage) {
		t.Errorf("the body carries the 500 arm's message %q", notifyInternalMessage)
	}
	if len(h.notifier.sent) != 0 {
		t.Error("the notifier was called even though the lookup could not be performed")
	}
}
