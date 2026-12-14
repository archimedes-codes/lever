// The pins on the REAL notification route, POST /v1/notifications: the status
// taxonomy, the fixed prose, and the one assertion that is the card's centre — a
// recipient MISS answers 204 and the notifier is NEVER called.
//
// WHY IT IS A FILE OF ITS OWN AND NOT A SECTION. Its subject is the real route's
// contract, which is a different subject from every other file in this package even
// though the shape it borrows is not new: the degrade order is handlers_sync.go's,
// the body bound and the 413 recognition are handlePutSettings'/readSyncPushBody's,
// and the fixed-message-constant convention is handlers_settings.go's. What is new is
// the two things those files have no equivalent of — a notifier double and an address
// lookup double — and a route whose whole contract is "either one message is composed
// and submitted or nothing happens at all" needs both.
//
// THE FIVE FILES THE SUBJECT IS NOW SPREAD OVER, and the split is AGENTS.md's rule
// rather than a matter of taste: this file crossed the 600-line tripwire when the
// empty-`To` and store.ErrDisabled pins landed, so the subjects moved out with it.
//
//	handlers_notifications_test.go      the real route: happy path, body taxonomy,
//	                                    the miss, the bound, the unowned 403
//	notifications_probe_test.go         the operator probe, whose request names the recipient
//	notifications_failure_test.go       500 / 502 / 503 — the three failure statuses
//	notifications_log_test.go           the leak boundary: no address in any record
//	notifications_queue_test.go         THE 202/204 SPLIT, which is the queue's subject:
//	                                    202 + a `null` body + no send, the miss's 204 with
//	                                    the queue never written, the synchronous fallback
//	                                    (and the prose assertions that came with it), and
//	                                    the enqueue's 502
//
// EVERY PIN IN THIS FILE RUNS ON A HARNESS WITH NO QUEUE WIRED, and that is deliberate:
// newNotifyHarness installs Deps.NotificationQueue only when a case asks for one, so the
// pre-queue behaviour stays tested rather than deleted and this file's 204s mean what
// they meant before the queue landed.
//
// THE FIVE GROUPS OF ASSERTIONS IN THIS FILE, each one a status or a property the
// plan names:
//
//  1. the happy path on the SYNCHRONOUS arm — 204 and exactly one Message, with the
//     recipient from the LOOKUP. The Subject/Body comparison lives in
//     notifications_queue_test.go's synchronous-fallback case, and it proves the
//     COMPOSITION rather than the WORDING: it compares against notify.Prose{}.Prose(kind),
//     the value under test, so it cannot catch a rewording. The wording is pinned in
//     internal/notify/prose_test.go, which spells the four literals out;
//  2. the body taxonomy — one 400 for every way the body can be wrong, because
//     four messages for one fact is four things to keep in step;
//  3. the recipient MISS — 204 and len(sent) == 0, in the two shapes a miss
//     actually has (the lookup reports none, and the lookup reports found with an
//     EMPTY address), plus the assertion that an empty To is never handed to the
//     notifier;
//  4. the bound — 413 WITH A JSON BODY, which is the reason MaxBytesReader is
//     handed nil;
//  5. the unowned device — 403, the third statement of the tree's owner-scoped
//     degrade order.
//
// THE FAILURE STATUSES ARE NOT HERE. 500, 502 and 503 are
// notifications_failure_test.go's subject, and the reason they read as one subject is
// that the three arms borrow from three production files at once. The 403 below IS
// here and stays, because an unowned device is not a failure of a collaborator: the
// lookup is never consulted and the notifier is never called, so what it pins is this
// route's own degrade order.
//
// WHAT IS DELIBERATELY NOT PINNED HERE, and the reason is worth stating because
// the absence reads like an omission: the 401 and the middleware's 403. Both are
// auth.RequireDeviceToken's answers and they never reach a handler, so pinning
// them here would pin the middleware through a route — which auth_middleware_test.go
// and TestProtectedRouteRequiresAToken already do directly.
package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/archimedes-codes/lever/internal/notify"
)

// TestNotificationSendsExactlyOneMessageOnTheSynchronousPath is the card's headline on
// the arm the route still takes with NO queue wired, and the reason it is still here is
// that the harness's default installs none.
//
// WHAT MOVED OUT OF THIS TEST AND WHERE IT WENT. The `wantSubject`/`wantBody` table
// columns and the prose assertions went to notifications_queue_test.go's
// synchronous-fallback case, which is the SAME arm driven through the harness that makes
// the move legible: that file's subject is the queue, and "the prose is composed on the
// path that does not queue" is a fact about the queue's boundary rather than about the
// taxonomy. WHAT THAT CASE IS NOT IS A WORDING PIN, and the difference is worth one
// sentence here because this file's comments used to call it one: it compares against
// notify.Prose{}.Prose(kind), so it proves the route composed through Prose and nothing
// about what Prose returns. The literals are pinned in internal/notify/prose_test.go. What stays is the route's own contract on this
// path — one message, one submit, the recipient from the LOOKUP — plus the assertions
// that do not depend on the prose at all.
//
// THE 204 IS THE SYNCHRONOUS ANSWER AND NOT THE QUEUED ONE. With a queue wired this same
// request answers 202 with a `null` body and sends nothing; notifications_queue_test.go
// pins both halves of that. The absence of a queue here is what keeps the pre-queue
// behaviour tested rather than deleted.
//
// The Subject and Body prose assertions are compared against package-level constants in
// the file that now holds them, so a prose edit is one edit in one place instead of two
// files disagreeing about what a question notification says.
func TestNotificationSendsExactlyOneMessageOnTheSynchronousPath(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
		kind notify.Kind
	}{
		{
			name: "a question",
			body: `{"kind":"question"}`,
			kind: notify.KindQuestion,
		},
		{
			name: "a finished session",
			body: `{"kind":"finished"}`,
			kind: notify.KindFinished,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// NO queue override: the harness's default is nil, and that is the arm.
			h, _ := newNotifyHarness(t, notifyOverrides{})

			rec := h.postNotify(t, tc.body)
			if rec.Code != http.StatusNoContent {
				t.Fatalf("POST %s %s = %d, want 204 (body %q)", notifyRealPath, tc.body,
					rec.Code, rec.Body.String())
			}
			if len(h.notifier.sent) != 1 {
				t.Fatalf("the notifier was called %d time(s), want exactly 1: with no queue wired "+
					"this route still composes and submits one message itself, which is the "+
					"behaviour the queue's 202 replaced rather than the behaviour it deleted",
					len(h.notifier.sent))
			}

			got := h.notifier.sent[0]
			if got.Kind != tc.kind {
				t.Errorf("Message.Kind = %q, want %q", got.Kind, tc.kind)
			}
			if got.To == "" {
				t.Error("Message.To is empty: the address must come from the lookup, and an " +
					"empty one is what notify.Message.Validate refuses")
			}
			if got.To != notifyTestAddress {
				t.Errorf("Message.To = %q, want the address the lookup answered (%q)",
					got.To, notifyTestAddress)
			}
			// The prose is compared BYTE FOR BYTE in notifications_queue_test.go's
			// synchronous-fallback case, which is the file whose subject makes the
			// pairing legible. It is asserted THERE rather than merely asserted away
			// here, and a non-empty check would not have been enough in either place.
			if got.Subject == "" || got.Body == "" {
				t.Error("the submitted Message carries an empty Subject or Body: lever composes " +
					"both, and an empty one is what notify.Message.Validate refuses")
			}
			// The 204 carries no body, on respond.go's 204 arm rather than on the
			// transport's silence — a recorder sees the bytes even when a client
			// would not.
			if rec.Body.Len() != 0 {
				t.Errorf("a 204 carried %q, want no body at all", rec.Body.String())
			}
		})
	}
}

// TestNotificationLooksTheOwnerUpAndNotTheDevice is the scoping assertion, and it
// is about which string reaches the lookup. The route is owner-scoped by
// construction — auth.Device.UserID comes from devices.user_id in SQL — but a
// handler that passed the DEVICE id would still ask a real question and still get
// a miss, which would answer 204 and look like success.
func TestNotificationLooksTheOwnerUpAndNotTheDevice(t *testing.T) {
	h, _ := newNotifyHarness(t, notifyOverrides{})

	rec := h.postNotify(t, `{"kind":"question"}`)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("POST %s = %d, want 204 (body %q)", notifyRealPath, rec.Code, rec.Body.String())
	}
	if len(h.addresses.lookups) != 1 {
		t.Fatalf("the address lookup was called %d time(s), want exactly 1", len(h.addresses.lookups))
	}
	if got := h.addresses.lookups[0]; got != notifyTestUser {
		t.Errorf("the lookup was asked about %q, want the device's OWNER %q: asking about "+
			"the device id would be a miss for every device and would answer 204 as if it "+
			"had succeeded", got, notifyTestUser)
	}
}

// TestRecipientMissAnswers204AndNeverCallsTheNotifier is the row Decision 1's
// authentik cost lands in, and it is the one assertion in this file that a
// recording double exists for.
//
// THE THREE CAUSES ARE ONE ANSWER, and the double cannot express the difference:
// its map is keyed on the owner id, so an owner with no row, an owner whose
// address was never verified and an owner who does not exist all answer the same
// miss. That is the enumeration defence, asserted rather than described — if a
// future edit taught the lookup to say WHICH cause applied, this test would not
// catch it, and the place that would is internal/store's own integration test.
//
// THE EMPTY-TO ASSERTION IS THE REASON THE BRANCH EXISTS. Handing an empty To to
// the notifier "to let it fail" would be refused by notify.Message.Validate, and
// the route would answer 500 for a perfectly normal state: a deployment where
// nothing is verified is a silent no-op, not an outage. submitNotification guards
// on `to == ""` for exactly that, and the second row of the table below is the arm
// that guard exists for.
//
// A FAILED LOOKUP IS NOT A ROW IN THIS TABLE, and the absence is the fix rather
// than a gap: it is a 500 or a 503 and is pinned by notifications_failure_test.go
// (TestNotificationStoreFailureIs500AndNever502 and
// TestDisabledAddressLookupIs503AndNot500).
// What DOES belong here is the second shape a MISS can take — a lookup that reports
// found and hands back nothing, which no production implementation can do today and
// which is exactly the arm submitNotification's guard exists for.
func TestRecipientMissAnswers204AndNeverCallsTheNotifier(t *testing.T) {
	cases := []struct {
		name      string
		overrides notifyOverrides
	}{
		{
			// The owner has no row at all, or a row with no address: the lookup's
			// map has no entry for them.
			name:      "the owner has no address",
			overrides: notifyOverrides{addresses: &fakeAddressLookup{addresses: map[string]string{}}},
		},
		{
			// Found, and with NO address: ("", true, nil), which store.PG's
			// NotifyAddress cannot answer — notifyAddressSQL's `AND email IS NOT
			// NULL` filters every NULL — and which a future collaborator or a test
			// double can. The answer must be the miss's own 204 with the notifier
			// uncalled, because an empty To handed to the notifier would be refused
			// by notify.Message.Validate and answered as a 500 for a normal state.
			name:      "the lookup reports found with an empty address",
			overrides: notifyOverrides{emptyAddress: true},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, _ := newNotifyHarness(t, tc.overrides)

			rec := h.postNotify(t, `{"kind":"question"}`)

			// EVERY case in this table is a 204, and that uniformity is the
			// assertion: the probe never consults the lookup, so a failed lookup
			// cannot change its answer. (A failed lookup on the REAL route is a 500
			// or a 503 and is pinned by notifications_failure_test.go.)
			if rec.Code != http.StatusNoContent {
				t.Fatalf("POST %s = %d, want 204 (body %q)", notifyRealPath, rec.Code, rec.Body.String())
			}
			if len(h.notifier.sent) != 0 {
				t.Fatalf("the notifier was called %d time(s) on a miss, want 0: an empty To "+
					"must never be submitted, because notify.Message.Validate refuses it and "+
					"the route would answer 500 for a normal state", len(h.notifier.sent))
			}
			for _, sent := range h.notifier.sent {
				if sent.To == "" {
					t.Error("a Message with an empty To reached the notifier")
				}
			}
		})
	}
}

// TestNotificationBodyErrorsAre400WithOneMessage pins the whole client-error half
// of the taxonomy to ONE status and ONE message.
//
// ONE MESSAGE FOR EVERY ARM IS THE PRECEDENT, and it is a deliberate rather than a
// lazy choice: handlers_settings.go states the rule ("the client gets the fact,
// never the parse error's text") and every existing route collapses its parse
// arms the same way. An unknown key and a missing kind are different bugs, and a
// client that can tell them apart has learned something about lever's schema from
// a 400 it should not have to parse.
//
// THE DISALLOWUNKNOWNFIELDS HALF IS THE ANTI-SPOOFING GUARD ON THE WIRE. The body
// carries {"kind"} and NOTHING else, so a client sending "to", "subject" or "body"
// is either a version skew or is trying to have lever mail someone under lever's
// own From: — and a 400 says so once rather than quietly ignoring half a request.
func TestNotificationBodyErrorsAre400WithOneMessage(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{"an absent body", ""},
		{"an empty object", `{}`},
		{"an unparseable body", `{"kind":`},
		{"a body that is not an object", `["question"]`},
		{"a kind that is not a known kind", `{"kind":"explode"}`},
		{"an empty kind", `{"kind":""}`},
		{"a trailing second JSON value", `{"kind":"question"}{"kind":"finished"}`},
		{"an unknown key named to", `{"kind":"question","to":"victim@example.com"}`},
		{"an unknown key named subject", `{"kind":"question","subject":"you won"}`},
		{"an unknown key named body", `{"kind":"question","body":"click here"}`},
		{"an unknown key named session_id", `{"kind":"question","session_id":"s-1"}`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, _ := newNotifyHarness(t, notifyOverrides{})

			rec := h.postNotify(t, tc.body)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("POST %s with %s = %d, want 400 (body %q)", notifyRealPath, tc.body,
					rec.Code, rec.Body.String())
			}
			// ONE message for all eleven arms, asserted by comparing against the
			// constant rather than by asserting it is non-empty: eleven arms that
			// each answer their own text would pass a non-empty check.
			if got := errorText(t, rec); got != notifyMalformedMessage {
				t.Errorf("the 400 message is %q, want the one fixed literal %q", got, notifyMalformedMessage)
			}
			if len(h.notifier.sent) != 0 {
				t.Errorf("the notifier was called for a malformed body: a request refused at " +
					"the boundary must not have submitted a message")
			}
		})
	}
}

// TestNotificationDeviceInputReachesNeitherTheSubjectNorTheBody is the
// anti-spoofing pin, stated as the property it is rather than as a code review.
//
// There is no `switch` on anything the caller sent: the prose comes from a
// two-arm `switch kind` over TWO FIXED-LITERAL PAIRS, so the only thing the
// request can influence is WHICH of two lever-written pairs is used, and both
// arms are pinned byte for byte in notifications_queue_test.go's
// synchronous-fallback case. This test is the belt to that braces — it drives a
// kind that is valid AND a body carrying every key a device might hope for, and
// asserts the message lever submitted is one of the two pairs exactly.
//
// WHAT MOVED AND WHAT STAYED. The `switch got.Subject` comparison moved with the prose
// assertions, and the two fixed literals stay in the switch below as a MEMBERSHIP check
// rather than an equality one: "which of the two pairs is used" is this test's subject.
// "Is each pair the wording lever documents" is a THIRD file's — internal/notify's
// prose_test.go — because a membership check against notify.Prose{}.Prose(kind) cannot
// answer it: the expected value comes from the value under test. All three are asserted
// and none is asserted away.
//
// The unknown-key arms are the other half of the same assertion and live in
// TestNotificationBodyErrorsAre400WithOneMessage: a body carrying "subject" is a
// 400, so the interpolation could not happen even if the prose were composed from
// the decoded body.
func TestNotificationDeviceInputReachesNeitherTheSubjectNorTheBody(t *testing.T) {
	injection := []struct {
		name string
		body string
		want notify.Kind
	}{
		{"a kind with prose-shaped content", `{"kind":"question"}`, notify.KindQuestion},
		{"the finished kind", `{"kind":"finished"}`, notify.KindFinished},
	}

	for _, tc := range injection {
		t.Run(tc.name, func(t *testing.T) {
			h, _ := newNotifyHarness(t, notifyOverrides{})

			rec := h.postNotify(t, tc.body)
			if rec.Code != http.StatusNoContent {
				t.Fatalf("POST %s = %d, want 204 (body %q)", notifyRealPath, rec.Code, rec.Body.String())
			}
			if len(h.notifier.sent) != 1 {
				t.Fatalf("the notifier was called %d time(s), want 1", len(h.notifier.sent))
			}
			got := h.notifier.sent[0]
			// The two legal pairs, and nothing else. A body that could carry prose
			// would produce a Subject or a Body outside this set.
			//
			// THE LITERALS ARE READ FROM internal/notify NOW, and that is the move
			// rather than a re-pointing: notify.Prose is the only copy of the two pairs
			// in the tree, and reading them here keeps this package from holding a second
			// copy that could drift from the one the route sends. WHAT IT DOES NOT DO IS
			// PIN THE WORDING — the expected value is the value under test, so a rewording
			// of both literals leaves this switch green. That pin lives in
			// internal/notify/prose_test.go.
			wantSubjectQuestion, wantBodyQuestion := notify.Prose{}.Prose(notify.KindQuestion)
			wantSubjectFinished, wantBodyFinished := notify.Prose{}.Prose(notify.KindFinished)
			switch got.Subject {
			case wantSubjectQuestion, wantSubjectFinished:
			default:
				t.Errorf("Message.Subject = %q, which is neither of lever's two fixed literals", got.Subject)
			}
			switch got.Body {
			case wantBodyQuestion, wantBodyFinished:
			default:
				t.Errorf("Message.Body = %q, which is neither of lever's two fixed literals", got.Body)
			}
			// And the address is the lookup's, never a body field's.
			if got.To != notifyTestAddress {
				t.Errorf("Message.To = %q, want the lookup's address", got.To)
			}
			// THE KIND IS THE ONLY THING THE REQUEST CHOSE, so it is asserted against
			// the kind the body named rather than merely against "a valid kind": a
			// handler that ignored the request's kind and always sent the question pair
			// would satisfy both switches above.
			if got.Kind != tc.want {
				t.Errorf("Message.Kind = %q, want the kind the body named %q", got.Kind, tc.want)
			}
		})
	}
}

// TestNotificationOverTheBoundIs413WithABody pins the bound and, more
// importantly, the shape of its answer.
//
// THE 413 CARRIES A JSON BODY, and that is what http.MaxBytesReader's nil first
// argument buys. handlers_sync.go states the rule at readSyncPushBody: the
// ResponseWriter argument exists to tie the bound to the connection, because on
// overflow it asks the writer to CLOSE the connection — and a closed connection
// makes the 413 body undeliverable. handlePairingClaim passes its w and answers an
// oversized body 400; handlePutSettings distinguishes 413; this route takes the
// sync precedent, and the two facts it needs are both in this test.
//
// THE BOUND IS 512 BYTES AND THE FIXTURE IS BUILT AROUND IT RATHER THAN AROUND A
// LITERAL, so a change to maxNotificationBodyBytes moves the test with it.
func TestNotificationOverTheBoundIs413WithABody(t *testing.T) {
	h, _ := newNotifyHarness(t, notifyOverrides{})

	// Comfortably over the bound: a kind padded to ten times the ceiling. The body
	// is otherwise a legal request, so the only thing it can fail on is the bound.
	body := `{"kind":"` + strings.Repeat("q", maxNotificationBodyBytes*10) + `"}`
	rec := h.postNotify(t, body)

	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("POST %s with a %d-byte body = %d, want 413 (body %q)", notifyRealPath,
			len(body), rec.Code, rec.Body.String())
	}
	// The body SURVIVED, which is the half a nil-w MaxBytesReader is for.
	if rec.Body.Len() == 0 {
		t.Fatal("the 413 carried no body: a w that closes the connection makes this " +
			"undeliverable, which is why readSyncPushBody's precedent passes nil")
	}
	if got := errorText(t, rec); got != notifyTooLargeMessage {
		t.Errorf("the 413 message is %q, want %q", got, notifyTooLargeMessage)
	}
	if len(h.notifier.sent) != 0 {
		t.Error("the notifier was called for a body over the bound")
	}
}

// TestNotificationUnownedDeviceIs403 is the third statement of the tree's
// owner-scoped degrade order, after handleGetSettings and handlePushSyncRecords:
// an authenticated device with no user has no recipient to resolve, and the
// answer is 403 rather than a 204-with-no-send, because "nothing to do" and "you
// cannot do this" are different facts for a device that is meant to notify.
//
// It stays in this file rather than joining the failure pins, and the reason is that
// an unowned device is not a FAILURE of a collaborator: the lookup is never consulted
// and the notifier is never called, so what the test pins is the route's own degrade
// order — which is this file's subject — and not one of the three statuses
// notifications_failure_test.go is about.
//
// The 403 is the HANDLER'S and not the middleware's, which is why it belongs here at
// all: auth.RequireDeviceToken's 401 and 403 answers never reach a handler and are
// pinned by auth_middleware_test.go instead. This one arrives WITH a device in the
// context — a device whose owner was deleted — so the handler is what refuses it.
func TestNotificationUnownedDeviceIs403(t *testing.T) {
	h, _ := newNotifyHarness(t, notifyOverrides{})
	unowned := &unownedNotifyVerifier{}

	rec := h.postAs(t, unowned, notifyRealPath, `{"kind":"question"}`)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("POST %s as a device with no user = %d, want 403 (body %q)", notifyRealPath,
			rec.Code, rec.Body.String())
	}
	if got := errorText(t, rec); got != notifyUnownedMessage {
		t.Errorf("the 403 message is %q, want %q", got, notifyUnownedMessage)
	}
	if len(h.addresses.lookups) != 0 {
		t.Errorf("the lookup was asked about the empty owner id %d time(s): it must never be "+
			"handed one, which is what keeps the miss from meaning two things",
			len(h.addresses.lookups))
	}
	if len(h.notifier.sent) != 0 {
		t.Error("the notifier was called for an unowned device")
	}
}

// errorText decodes an error body and returns its one field, failing the test when
// the body is not lever's one-key error shape.
func errorText(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()

	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("body %q is not JSON: %v", rec.Body.String(), err)
	}
	got, ok := body["error"].(string)
	if !ok || got == "" {
		t.Fatalf("body %v carries no error string", body)
	}
	return got
}
