// The 202/204 split: what POST /v1/notifications answers once there is a queue behind
// it, and the four arms that decide between them.
//
// WHY IT IS A FILE OF ITS OWN, and the reason is that the split is a NEW SUBJECT rather
// than a new case. handlers_notifications_test.go owns the real route's taxonomy in the
// state the tree was in BEFORE the queue landed — every one of its pins is a synchronous
// send, because its harness installs no queue — and this file owns the state AFTER: the
// route writes a row, answers 202 with a `null` body, and does NOT send. A reader holding
// this file sees the whole decision in one pass:
//
//  1. a queue wired and an address found  -> 202, body exactly `null`, ONE enqueue,
//     ZERO sends;
//  2. a queue wired and an address MISSED -> 204, ZERO enqueues, ZERO sends, and the
//     queue never written — the enumeration defence, restated for a table;
//  3. NO queue wired                     -> 204 and the synchronous send still happens,
//     which is where the COMPOSITION assertions live — the prose is compared against
//     notify.Prose{}.Prose(kind), so it proves the route composed through Prose and not
//     what Prose returns. The WORDING is pinned in internal/notify/prose_test.go;
//  4. a queue that fails                 -> 502, with the error's TYPE and none of its
//     text in the journal.
//
// WHY THE PROSE ASSERTIONS ARE HERE AND NOT IN THE QUEUE CASE. The route composes prose
// on the SYNCHRONOUS path only — a queued row carries a KIND and no message at all, which
// is 0009's section 2 read from the handler's side. So "the route composes lever's prose" is
// provable on exactly one of the four arms, and that arm is number 3.
//
// WHAT THAT ARM CANNOT PROVE, and the sentence this file used to get wrong: its comparison
// is `got.Subject != wantSubject` where `wantSubject` came from `notify.Prose{}.Prose(kind)`
// — the VALUE UNDER TEST. It is a wiring assertion, and it stays green when both literals
// in internal/notify are reworded, because the expected value moves with them. The
// byte-exact WORDING is pinned in internal/notify/prose_test.go, which spells the four
// literals out. Both files are needed and neither is redundant.
//
// THE PAIRS THESE ASSERTIONS READ MOVED TO internal/notify, and the reason is the
// queue's: notify.QueueProse needs an implementor, cmd/lever cannot reach an
// unexported function in internal/server, and duplicating two literals into a second
// package is what the route's own "THE COMPOSITION HAPPENS HERE AND IN ONE PLACE"
// comment forbids. So notify.Prose is the only copy, and this file reads it rather
// than holding a second one that could drift from the pair the route sends.
package server

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/archimedes-codes/lever/internal/notify"
)

// TestNotificationWithAQueueAnswers202WithANullBodyAndNeverSends is the card's headline
// on the wire, and it is THREE assertions rather than one because each of them rules out
// a different wrong implementation.
//
// THE 202 says the route accepted work it has not completed. THE `null` BODY IS THE ONE
// THAT IS A DECISION RATHER THAN AN ACCIDENT: respondJSON marshals for every status except
// 204 and 304, so a 202 through it carries four bytes and the four bytes are `null`
// because there is no representation worth returning for a row that is internal — no id is
// exposed, and inventing a body shape for the tree's first 202 would be a new API contract
// in a card whose subject is delivery. WITHOUT THIS PIN THE NEXT READER DISCOVERS IT FROM
// A CLIENT.
//
// len(enqueued) == 1 AND len(sent) == 0 IS THE PAIR THAT PROVES THE SEND STOPPED. A route
// that queued AND sent would answer 202 with len(enqueued) == 1 and len(sent) == 1, so the
// status alone cannot tell the two apart and neither count alone can either.
func TestNotificationWithAQueueAnswers202WithANullBodyAndNeverSends(t *testing.T) {
	for _, tc := range []struct {
		name     string
		body     string
		wantKind string
	}{
		{"a question", `{"kind":"question"}`, string(notify.KindQuestion)},
		{"a finished session", `{"kind":"finished"}`, string(notify.KindFinished)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, _ := newNotifyHarness(t, notifyOverrides{queue: &fakeQueueEnqueuer{}})

			rec := h.postNotify(t, tc.body)
			if rec.Code != http.StatusAccepted {
				t.Fatalf("POST %s %s = %d, want 202 (body %q)", notifyRealPath, tc.body,
					rec.Code, rec.Body.String())
			}
			// THE BODY IS EXACTLY `null` AND NOT EMPTY. An empty body would mean the
			// handler wrote the status directly rather than through respondJSON, and a
			// body carrying an id would mean a row's primary key reached a client.
			if got := rec.Body.String(); got != "null" {
				t.Errorf("the 202's body is %q, want exactly %q: there is no representation "+
					"worth returning for a row that is internal, and a body shape invented for "+
					"the tree's first 202 would be a new API contract", got, "null")
			}
			if ct := rec.Header().Get("Content-Type"); ct == "" {
				t.Error("the 202 carried no Content-Type: respondJSON sets one for every status " +
					"except 204 and 304, so an absent header means the status was written " +
					"directly rather than through it")
			}

			if len(h.queue.enqueued) != 1 {
				t.Fatalf("the queue recorded %d enqueue(s), want exactly 1", len(h.queue.enqueued))
			}
			got := h.queue.enqueued[0]
			if got.userID != notifyTestUser {
				t.Errorf("the queued row's user_id is %q, want the device's OWNER %q: the row is "+
					"keyed on an owner so the address can be resolved at DELIVERY", got.userID, notifyTestUser)
			}
			if got.kind != tc.wantKind {
				t.Errorf("the queued row's kind is %q, want %q", got.kind, tc.wantKind)
			}
			// THE SEND DID NOT HAPPEN. This is the assertion that inverted
			// handlers_notifications_test.go's old len(sent) == 1 pin.
			if len(h.notifier.sent) != 0 {
				t.Fatalf("the notifier was called %d time(s) on the queued path, want 0: a "+
					"notification that was both queued AND sent is delivered twice, and at-least-once "+
					"does not licence a duplicate on the happy path", len(h.notifier.sent))
			}
			// The lookup was still consulted, and that is not a contradiction with the
			// address being discarded: the MISS arm below is what the lookup exists for,
			// and a queued row is only written for a human who has a deliverable address.
			if len(h.addresses.lookups) != 1 {
				t.Errorf("the address lookup was called %d time(s), want 1: the miss has to be "+
					"caught before the row is written or the queue gains a row nobody can deliver",
					len(h.addresses.lookups))
			}
		})
	}
}

// TestNotificationWithAQueueStillAnswers204OnAMiss is the enumeration defence restated
// for a table, and the reason it is its own test is that the failure mode it guards is
// the quiet one: a queue turns "unaddressable" into a row, and a row is a thing a later
// inspector can read.
//
// 204 ON BOTH PATHS, AND THE TWO ARE NOT THE SAME 204. The miss answers 204 because there
// is nothing to queue; the synchronous fallback answers 204 because the send happened
// inside the request. A caller cannot tell them apart, which is the point — which one the
// route answers is information, and "204 means nothing was queued" is the only reading that
// stays true on both.
func TestNotificationWithAQueueStillAnswers204OnAMiss(t *testing.T) {
	cases := []struct {
		name      string
		overrides notifyOverrides
	}{
		{
			// The owner has no row at all, or a row with no address.
			name: "the owner has no address",
			overrides: notifyOverrides{
				queue:     &fakeQueueEnqueuer{},
				addresses: &fakeAddressLookup{addresses: map[string]string{}},
			},
		},
		{
			// Found, and with NO address — the arm no production implementation can
			// answer and which submitNotification's guard exists for.
			name:      "the lookup reports found with an empty address",
			overrides: notifyOverrides{queue: &fakeQueueEnqueuer{}, emptyAddress: true},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, _ := newNotifyHarness(t, tc.overrides)

			rec := h.postNotify(t, `{"kind":"question"}`)
			if rec.Code != http.StatusNoContent {
				t.Fatalf("POST %s on a miss = %d, want 204 (body %q): a queue must not turn "+
					"unaddressable into an acceptance, or a dead-letter row leaks which humans "+
					"have no address", notifyRealPath, rec.Code, rec.Body.String())
			}
			if len(h.queue.enqueued) != 0 {
				t.Fatalf("the queue recorded %d enqueue(s) on a miss, want 0", len(h.queue.enqueued))
			}
			if len(h.notifier.sent) != 0 {
				t.Errorf("the notifier was called %d time(s) on a miss, want 0", len(h.notifier.sent))
			}
		})
	}
}

// TestNotificationWithNoQueueFallsBackToTheSynchronousSendAnd204 is the third arm, and it
// is the one that keeps the pre-queue behaviour TESTED rather than deleted.
//
// Deps.NotificationQueue nil is a REAL state and not a missing wiring: it is what the
// tree looked like before 0009, and it is what a deployment with a database but no queue
// table would be in. The route composes lever's prose, sends it, and answers 204.
//
// THE PROSE ASSERTIONS LIVE HERE, AND THE REASON IS STRUCTURAL rather than convenient: a
// queued row carries a KIND and NO MESSAGE, so "the route composes lever's prose" is provable
// on the synchronous path only. Both halves are compared against notify.Prose's own answer
// rather than against literals typed here, so a prose edit is one edit in one place — AND
// SO THIS TEST CANNOT SEE A REWORDING, which is why internal/notify/prose_test.go spells
// the four literals out. What is asserted here is the wiring: the route asked Prose, and the
// pair Prose returned is the pair that reached the notifier.
func TestNotificationWithNoQueueFallsBackToTheSynchronousSendAnd204(t *testing.T) {
	// THE PAIRS ARE READ FROM internal/notify, and that is the move rather than a
	// re-pointing: notify.Prose is the only copy of the two fixed pairs in the tree,
	// so a prose edit is still ONE edit in ONE place — the place the route sends from.
	questionSubject, questionBody := notify.Prose{}.Prose(notify.KindQuestion)
	finishedSubject, finishedBody := notify.Prose{}.Prose(notify.KindFinished)

	for _, tc := range []struct {
		name        string
		body        string
		kind        notify.Kind
		wantSubject string
		wantBody    string
	}{
		{
			name:        "a question",
			body:        `{"kind":"question"}`,
			kind:        notify.KindQuestion,
			wantSubject: questionSubject,
			wantBody:    questionBody,
		},
		{
			name:        "a finished session",
			body:        `{"kind":"finished"}`,
			kind:        notify.KindFinished,
			wantSubject: finishedSubject,
			wantBody:    finishedBody,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// NO queue override at all: the harness's default is nil, which is the arm.
			h, _ := newNotifyHarness(t, notifyOverrides{})

			rec := h.postNotify(t, tc.body)
			if rec.Code != http.StatusNoContent {
				t.Fatalf("POST %s with no queue = %d, want 204 (body %q)", notifyRealPath,
					rec.Code, rec.Body.String())
			}
			if len(h.notifier.sent) != 1 {
				t.Fatalf("the notifier was called %d time(s) with no queue wired, want 1: the "+
					"fallback is the send the route made before the queue landed", len(h.notifier.sent))
			}

			got := h.notifier.sent[0]
			if got.To != notifyTestAddress {
				t.Errorf("Message.To = %q, want the address the lookup answered", got.To)
			}
			if got.Kind != tc.kind {
				t.Errorf("Message.Kind = %q, want %q", got.Kind, tc.kind)
			}
			// THE PROSE IS LEVER'S AND IS COMPARED BYTE FOR BYTE. A non-empty check
			// would pass a handler that interpolated the request; this one does not.
			if got.Subject != tc.wantSubject {
				t.Errorf("Message.Subject = %q, want the fixed literal %q", got.Subject, tc.wantSubject)
			}
			if got.Body != tc.wantBody {
				t.Errorf("Message.Body = %q, want the fixed literal %q", got.Body, tc.wantBody)
			}
			if rec.Body.Len() != 0 {
				t.Errorf("a 204 carried %q, want no body at all", rec.Body.String())
			}
		})
	}
}

// TestNotificationWithAFailingQueueIs502 pins the fourth arm, and the two things it must
// not get wrong: the status is the same 502 the send failure answers and it means a
// DIFFERENT fact, so the body and the log line are both their own constants.
//
// NOTHING WAS QUEUED AND NOTHING WAS SENT, so a retry is safe — which is why it is a 502
// and not a 500. The body must not carry the driver's text, because an enqueue error wraps
// a driver error and a driver error can carry a statement fragment and the owner id.
func TestNotificationWithAFailingQueueIs502(t *testing.T) {
	leaky := fmt.Errorf("store: enqueue notification: %w",
		errors.New(`pq: insert or update on table "notification_queue" violates foreign key constraint`))
	h, buf := newNotifyHarness(t, notifyOverrides{enqueueErr: leaky})

	rec := h.postNotify(t, `{"kind":"question"}`)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("POST %s with a failing queue = %d, want 502 (body %q)", notifyRealPath,
			rec.Code, rec.Body.String())
	}
	if got := errorText(t, rec); got != notifyEnqueueFailedMessage {
		t.Errorf("the 502 message is %q, want the queue's own fixed literal %q: a body saying "+
			"the CHANNEL returned an error would send an operator to the channel when the database "+
			"is what failed", got, notifyEnqueueFailedMessage)
	}
	// The SEND arm's message must not appear: two facts, two texts, and this is the
	// assertion that keeps them from collapsing into one constant.
	if strings.Contains(rec.Body.String(), notifySendFailedMessage) {
		t.Errorf("the 502 body carries the send failure's message %q", notifySendFailedMessage)
	}
	if len(h.notifier.sent) != 0 {
		t.Error("the notifier was called even though nothing was queued: a failed enqueue must " +
			"not fall through to a synchronous send, or the notification is sent twice when the " +
			"enqueue is retried")
	}
	// THE LOG LINE NAMES A TYPE AND CARRIES NO PAYLOAD, through the same
	// errLogNotifyFailed the other two failure arms use.
	if field := recordErrorField(t, buf.String()); !strings.Contains(field, "*") {
		t.Errorf("the log record's error field is %q, want a rendered Go TYPE", field)
	}
	if !strings.Contains(buf.String(), notifyEnqueueLogMsg) {
		t.Errorf("no %q record in the journal: the enqueue failure has to be distinguishable "+
			"from a send failure in a journal, and one message for both answers the first "+
			"question with the second", notifyEnqueueLogMsg)
	}
}

// TestNotificationQueueIsConsultedAfterTheAddressIsResolved pins the ORDER, which is a
// property of handleNotification rather than of submitNotification and the one a refactor
// is most likely to break.
//
// THE NIL-COLLABORATOR 503 STILL FIRES FIRST, and that is why the queue's nil check sits
// AFTER the address resolution rather than at the top of the handler: a deployment with no
// database answers 503 before anything else, so a nil queue can only ever be reached on a
// deployment that HAS a database. Reordering the two would make the 503 arm answer 204.
func TestNotificationQueueIsConsultedAfterTheAddressIsResolved(t *testing.T) {
	// A queue wired, a lookup that REALLY answers store.ErrDisabled — the wrap is
	// the fixture's whole job, because the handler's arm is told apart by
	// errors.Is and an error that only reads like a store-down error is a driver
	// failure (see errNotifyStoreDisabled's doc). The 503 must still win, because
	// the address resolution is the first statement that can fail on this path.
	h, _ := newNotifyHarness(t, notifyOverrides{
		queue:    &fakeQueueEnqueuer{},
		storeErr: errNotifyStoreDisabled,
	})

	rec := h.postNotify(t, `{"kind":"question"}`)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("POST %s with a lookup answering store.ErrDisabled and a queue wired = %d, "+
			"want 503 (body %q): the no-database arm is the handler's first failure and the queue's "+
			"nil check sits AFTER the address resolution", notifyRealPath, rec.Code, rec.Body.String())
	}
	if len(h.queue.enqueued) != 0 {
		t.Error("the queue was written even though the address could not be resolved")
	}
}

// TestTheProbeKeeps204AndKeepsSendingSynchronously even when a queue is wired, and it is
// here rather than in notifications_probe_test.go because the QUEUE is what makes it a
// question: that file's pins run on a harness with no queue, so they cannot see this arm
// at all.
//
// THE PROBE HAS NO OWNER. It takes its address from the body, so there is no `user_id` to
// queue — and notification_queue.user_id is NOT NULL with a foreign key to users, so a
// probe row could not be written even if the route tried. Probing is an operator asking
// "does this work NOW", which is the opposite of what a queue means.
func TestTheProbeKeeps204AndKeepsSendingSynchronously(t *testing.T) {
	h, _ := newNotifyHarness(t, notifyOverrides{queue: &fakeQueueEnqueuer{}})

	body := `{"kind":"question","to":"operator@example.com"}`
	rec := h.postProbe(t, body)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("POST %s with a queue wired = %d, want 204: the probe sends synchronously "+
			"(body %q)", notifyProbePath, rec.Code, rec.Body.String())
	}
	if len(h.queue.enqueued) != 0 {
		t.Errorf("the queue recorded %d enqueue(s) from the probe: it has no owner, and "+
			"notification_queue.user_id is NOT NULL with a foreign key to users", len(h.queue.enqueued))
	}
	if len(h.notifier.sent) != 1 {
		t.Fatalf("the notifier was called %d time(s) by the probe, want 1", len(h.notifier.sent))
	}
	if got := h.notifier.sent[0]; got.To != "operator@example.com" {
		t.Errorf("Message.To = %q, want the address the probe's body named", got.To)
	}
}
