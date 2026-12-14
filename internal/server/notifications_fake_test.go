// The test doubles and the harness behind the two notification routes.
//
// WHY THIS FILE EXISTS AT ALL, AND WHAT IS NEW IN IT. There is no notifier-shaped
// double anywhere in the tree: the only notification test code before this file
// was helpers_test.go's testMessage() fixture (a valid Message, consumed by
// TestNewDefaultsTheNotifier) and the production notify.Log. The two routes here
// need FOUR things a test has to choose, and every one of them is a status the
// handler answers:
//
//   - a NOTIFIER that RECORDS, so "a recipient MISS never calls the notifier" is
//     an assertion about len(sent) == 0 rather than about a log line, and so the
//     composed Subject and Body can be pinned exactly;
//   - a NOTIFIER that FAILS, which is the 502 arm, and which fails with an error
//     carrying a value that must not reach the journal;
//   - a RECIPIENT LOOKUP whose three miss causes are indistinguishable and whose
//     one success is the address the notifier is handed — unreachable through
//     store.NewDisabled(), which answers ErrDisabled for every statement;
//   - a VERIFIER that can put a device in the context WITH an owner id, because
//     the owner is what the lookup is keyed on.
//
// THE COLLABORATOR SEAMS, and why a double is the answer here and a store is not.
// Deps.Notifier and Deps.NotifierAddress are both interfaces on Deps — the
// SettingsStore and SyncStore pattern, and the tree's only two precedents for it.
// A concrete *store.PG with a nil pool cannot answer a successful address lookup,
// so the "no address" and "notifier down" arms would be untestable; that is the
// whole argument SettingsStore's doc gives for itself, restated for this route.
//
// THE SIXTH THING THIS FILE HAS TO CHOOSE, AND IT ARRIVED WITH THE QUEUE.
// Deps.NotificationQueue is a collaborator like the other two, and a POOLLESS
// *store.PG cannot answer a successful enqueue — so neither the 202 nor the enqueue
// 502 is reachable without a double. fakeQueueEnqueuer is that double, and it is the
// only one of the three whose happy path CHANGES A STATUS rather than merely proving
// a call was or was not made.
//
// THE ADDRESS NEVER APPEARS IN A RECORD NAME OR A FIELD NAME. fakeNotifier records
// a Message, whose To is the address, and fakeAddressLookup records the
// USER ID — the uuid, not the address. fakeQueueEnqueuer records the USER ID and the
// KIND and NOTHING ELSE, for the same reason and for a sharper one: the queue's whole
// at-rest property (0009's section 2) is that a row holds no recipient, so a recording
// double that held one would let a test assert the property away.
//
// THE LOOKUP'S ERR FIELD TAKES store.ErrDisabled TOO, and that is a status the
// handler now answers separately from a driver failure: store.PG.NotifyAddress
// answers it whenever its pool is nil, which is a deployment fact rather than an
// outage, so the 500 arm branches on the sentinel and this double is the only way
// to drive that arm without a pool. notifications_failure_test.go's
// TestDisabledAddressLookupIs503AndNot500 is the pin.
//
// THE FOUR FILES THESE DOUBLES SERVE, and the split is AGENTS.md's rule rather than
// a matter of taste: handlers_notifications_test.go (the real route's taxonomy and
// its miss), notifications_probe_test.go (the probe), notifications_failure_test.go
// (500 / 502 / 503) and this file's two siblings for the leak boundary. A double is
// shared across all four, which is the reason it lives in a file of its own at all.
// A FIFTH joins them — notifications_queue_test.go, the 202/204 split — and it shares
// the same doubles rather than declaring its own.
//
// Nothing here touches syncFakeStore, settingsFakeService or fakeDeviceReader, and
// adding a method to any of them would be a bug: their bodies deliberately fail
// loudly when a route that must not call them does.
package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/archimedes-codes/lever/internal/auth"
	"github.com/archimedes-codes/lever/internal/notify"
	"github.com/archimedes-codes/lever/internal/store"
)

// The notification fixtures. None is a real credential and none is a real human.
const (
	// notifyTestToken is the bearer credential this file presents. The "lever_dev_"
	// prefix is the tree's convention for a fixture token, so it cannot be
	// mistaken for a pairing code.
	notifyTestToken = "lever_dev_notify-test-device"
	// notifyTestDeviceID is devices.id. It is a DIFFERENT value from the owner id
	// below, on TestSettingsDeviceIDIsNotTheOwner's pattern: a handler that passed
	// the device id where the owner id belongs would still be a non-empty string
	// and would look plausible in a recording.
	notifyTestDeviceID = "notify-test-device"
	// notifyTestUser is devices.user_id, which is what the address lookup is keyed
	// on and what a tenant assertion has to see.
	notifyTestUser = "notify-test-user"
	// notifyTestAddress is the recipient the lookup answers. It is a fixture
	// address on a reserved domain, and it is the value the notifier must be handed.
	notifyTestAddress = "owner@example.com"

	// notifyProbePath and notifyRealPath are the two routes. They are named because
	// the pair differs in exactly one way — the probe takes an address in its body
	// and the real route resolves one — and a test that reads two literals per
	// assertion cannot keep that difference visible.
	notifyRealPath  = "/v1/notifications"
	notifyProbePath = "/v1/notifications/test"

	// notifyTestQueueRowID is what fakeQueueEnqueuer hands back as a row id. It is a
	// fixture uuid rather than a real one because nothing asserts on its shape, and it
	// NEVER REACHES A CLIENT: the 202's body is `null`, so the id's only job is to be a
	// distinguishable value if a future edit starts echoing one.
	notifyTestQueueRowID = "11111111-2222-3333-4444-555555555555"
)

// errNotifySend is the error the failing notifier returns.
//
// IT CARRIES A VALUE THAT MUST NOT REACH THE JOURNAL, and that is the reason it is
// not errors.New("dial tcp: refused"). errLogNotifyFailed renders an error's TYPE
// with %T rather than its text, so this error's payload is what a leak sweep would
// find if a future edit logged the error instead of the helper — the same
// adversarial fixture sync_log_test.go builds and for the same reason: a
// collaborator that failed cleanly could make a sweep pass by default.
var errNotifySend = errors.New("smtp: 550 relay refused for owner@example.com (host smtp.internal)")

// fakeNotifier is the injected notify.Notifier. It records every Message it was
// handed and answers from its send function field; a nil field is a successful
// send, which is a stated answer rather than a silent one.
type fakeNotifier struct {
	// sent records the Messages the handler submitted, in order. len(sent) == 0 is
	// the assertion a recipient MISS rests on, and sent[0].Subject/Body is the
	// assertion the fixed-literal prose rests on.
	sent []notify.Message
	// send, when non-nil, replaces the default successful answer.
	send func(notify.Message) error
}

// Send implements notify.Notifier.
func (f *fakeNotifier) Send(_ context.Context, msg notify.Message) error {
	f.sent = append(f.sent, msg)
	if f.send != nil {
		return f.send(msg)
	}
	return nil
}

// fakeAddressLookup is the injected NotifierAddress: the delivery gate's ONE
// question, "does this owner have an address we may mail", answered without
// naming which of the three miss causes applied.
type fakeAddressLookup struct {
	// addresses is what the lookup answers, keyed on the owner id. An owner absent
	// from the map is a miss, which is the same answer "no email", "unverified" and
	// "no such user" get — the collapse is in the CONTRACT, and this double cannot
	// break it.
	//
	// A MAP ENTRY WHOSE VALUE IS THE EMPTY STRING IS A DIFFERENT ANSWER FROM AN
	// ABSENT KEY, and that asymmetry is what emptyAddress drives: the map holds
	// ("", true) for an owner it has an entry for. No production implementation can
	// say it — notifyAddressSQL's `AND email IS NOT NULL` filters every NULL — so
	// the double is the only way the arm exists at all, which is the reason
	// submitNotification guards on `to == ""` rather than inheriting the guarantee
	// from a WHERE clause.
	addresses map[string]string
	// lookups records the owner ids the handler asked for, in order. A handler
	// that asked for the DEVICE id would record it here, which is how the
	// owner-is-not-the-device assertion is made.
	lookups []string
	// err, when non-nil, is what every lookup answers instead of a row.
	err error
	// emptyAddress, when true, answers ("", true, nil) for an owner it has a map
	// entry for: found, and with no address to hand.
	emptyAddress bool
}

// NotifyAddress implements NotifierAddress.
func (f *fakeAddressLookup) NotifyAddress(_ context.Context, userID string) (string, bool, error) {
	f.lookups = append(f.lookups, userID)
	if f.err != nil {
		return "", false, f.err
	}
	address, ok := f.addresses[userID]
	if !ok {
		return "", false, nil
	}
	if f.emptyAddress {
		// Found, and unaddressable. The handler's guard is what makes this a 204
		// rather than a submit of To: "" and a 500 out of Message.Validate.
		return "", true, nil
	}
	return address, true, nil
}

// queuedEnqueue is one call the queue double recorded: the owner id and the kind, and
// NOTHING ELSE.
//
// NO ADDRESS, AND THE ABSENCE IS THE POINT rather than a trimming. 0009's section 2 is
// the argument — a queue row holds no recipient — so a recording double that held one
// would let a test assert that property away from the harness's own field names. The
// route's contract is that the address is resolved and then DISCARDED on the queued
// path, and this is the shape that makes "discarded" observable rather than claimed.
type queuedEnqueue struct {
	// userID is devices.user_id, the owner the row is keyed on.
	userID string
	// kind is notify.Kind rendered as a plain string, because that is the type on both
	// sides of the notify seam and it is what store.EnqueueNotification takes.
	kind string
}

// fakeQueueEnqueuer is the injected NotificationQueue: the durable acceptance the real
// route reaches INSTEAD of the notifier when there is a queue.
//
// len(enqueued) == 1 AND len(sent) == 0 IS THE ASSERTION THIS DOUBLE EXISTS FOR. The
// first half says the route wrote a row; the second half says it did not also send,
// which is the property that inverts handlers_notifications_test.go's old
// len(sent) == 1 pin. Neither half is observable through the notifier alone, and
// neither is observable through the status alone: a route that queued AND sent would
// answer 202 with len(enqueued) == 1 and len(sent) == 1, and only the pair tells the
// two apart.
type fakeQueueEnqueuer struct {
	// enqueued records what the handler queued, in order.
	enqueued []queuedEnqueue
	// enqueueErr, when non-nil, is what every enqueue answers instead of an id. It
	// drives the route's 502 arm.
	enqueueErr error
	// id is what a successful enqueue returns. It is a fixture uuid and it NEVER
	// REACHES A CLIENT — the 202's body is `null` — so its only job is to be a
	// distinguishable value if a future edit starts echoing it.
	id string
}

// EnqueueNotification implements NotificationQueue.
func (f *fakeQueueEnqueuer) EnqueueNotification(_ context.Context, userID string, kind string) (string, error) {
	f.enqueued = append(f.enqueued, queuedEnqueue{userID: userID, kind: kind})
	if f.enqueueErr != nil {
		return "", f.enqueueErr
	}
	if f.id != "" {
		return f.id, nil
	}
	return notifyTestQueueRowID, nil
}

// notifyVerifier authenticates notifyTestToken and puts a device WITH AN OWNER in
// the context, because the owner is what the address lookup is keyed on. It
// captures nothing, so it is a value type.
//
// It is a NEW verifier rather than a reuse of fakeDeviceVerifier (whose doc
// forbids widening it) or liveDeviceStore (which answers one fixed owner,
// "user-1", and drives a request log assertion in auth_middleware_test.go).
type notifyVerifier struct{}

// VerifyDeviceToken implements auth.TokenVerifier.
func (notifyVerifier) VerifyDeviceToken(context.Context, string) (auth.Device, error) {
	return auth.Device{ID: notifyTestDeviceID, Name: "notify-test", Scope: auth.ScopeDevice, UserID: notifyTestUser}, nil
}

// notifyHarness is the server under test beside the doubles whose state a case
// asserts on.
type notifyHarness struct {
	// srv is the server under test, built through New over testDeps() so every
	// request runs the global middleware chain, the group's throttle and
	// s.requireDeviceToken() before it reaches a handler.
	srv *Server
	// notifier is the injected notify.Notifier, and notifier.sent is how a case
	// proves the notifier was called exactly once, or not at all.
	notifier *fakeNotifier
	// addresses is the injected NotifierAddress.
	addresses *fakeAddressLookup
	// queue is the injected NotificationQueue, and it is NIL UNLESS A CASE ASKED FOR
	// ONE. That default is the whole reason the pre-queue path is still testable:
	// notifyOverrides{} builds the harness in the state the route was in before
	// 0009 landed, so every existing pin in this package keeps asserting the
	// synchronous 204 rather than being rewritten around a queue nobody asked for.
	queue *fakeQueueEnqueuer
}

// notifyOverrides is the injection surface one case needs. It is a struct rather
// than four arguments because a case wants one of them and not the others, and a
// four-argument constructor would make every call site pass three zeroes.
type notifyOverrides struct {
	// notifier, when non-nil, replaces the recording notifier.
	notifier *fakeNotifier
	// addresses, when non-nil, replaces the recording address lookup.
	addresses *fakeAddressLookup
	// storeErr, when non-nil, makes every address lookup fail with it. It is the
	// arm that reaches the handler's ErrDisabled branch, so a case that drives it
	// passes store.ErrDisabled and nothing else: any other error is a driver failure
	// and answers 500.
	storeErr error
	// emptyAddress, when true, makes the lookup answer ("", true, nil) for its one
	// owner — found, and with no address. NO PRODUCTION IMPLEMENTATION CAN DO THIS
	// TODAY, because notifyAddressSQL carries `AND email IS NOT NULL`; the double can,
	// and that is the whole point of it. It drives submitNotification's empty-`To`
	// guard, which answers 204 without a submit rather than handing Message.Validate
	// an empty recipient and earning a 500 for a normal state.
	emptyAddress bool
	// nilAddresses, when true, leaves Deps.NotifierAddress nil — the state a
	// no-database deployment is in.
	nilAddresses bool
	// queue, when non-nil, is the injected NotificationQueue and the route then
	// answers 202 instead of sending. It is OPT-IN rather than the default because the
	// default harness is the state every other file in this package pins: a queue
	// installed by default would turn handlers_notifications_test.go's len(sent) == 1
	// into an index-out-of-range panic rather than a clean failure.
	queue *fakeQueueEnqueuer
	// enqueueErr, when non-nil, makes every enqueue fail with it and installs a queue
	// double if the case did not supply one. It is the 502 arm's driver, and the reason
	// it is a separate field rather than a field on the double is that a case wants the
	// failure without also having to build a double to hang it on.
	enqueueErr error
}

// newNotifyHarness builds the router the two notification routes are served by.
//
// It sets Deps.Notifier and Deps.NotifierAddress and nothing else, on
// syncRouter's pattern: testDeps() stays as it is for every other file, and the
// nil-collaborator cases stay reachable by leaving the fields out.
//
// THE LOG BUFFER IS KEPT AND RETURNED, which syncRouter does not do and
// newSyncLeakServer exists for: this file needs the stream for the leak assertion
// (an address in no line) and for the 502's log record, so the alternative — a
// second harness type — buys nothing.
func newNotifyHarness(t *testing.T, overrides notifyOverrides) (*notifyHarness, *bytes.Buffer) {
	t.Helper()

	logger, buf := newTestLogger()
	deps := testDeps()
	deps.Verifier = notifyVerifier{}

	notifier := overrides.notifier
	if notifier == nil {
		notifier = &fakeNotifier{}
	}
	deps.Notifier = notifier

	addresses := overrides.addresses
	if addresses == nil {
		addresses = &fakeAddressLookup{addresses: map[string]string{notifyTestUser: notifyTestAddress}}
	}
	if overrides.storeErr != nil {
		addresses.err = overrides.storeErr
	}
	if overrides.emptyAddress {
		// A double built by this harness carries the owner's entry, so the flag is
		// all a case has to pass; one handed in already gets the flag set too, which
		// is what makes the two overrides composable rather than exclusive.
		addresses.emptyAddress = true
	}
	if !overrides.nilAddresses {
		deps.NotifierAddress = addresses
	}

	// THE QUEUE IS OPT-IN, AND THE ORDER OF THESE TWO LINES IS THE PROPERTY.
	// enqueueErr installs a double so a case can drive the 502 without building one,
	// and a case that supplied both gets its own double with the error hung on it
	// rather than a harness-built one silently discarded.
	queue := overrides.queue
	if queue == nil && overrides.enqueueErr != nil {
		queue = &fakeQueueEnqueuer{}
	}
	if queue != nil && overrides.enqueueErr != nil {
		queue.enqueueErr = overrides.enqueueErr
	}
	if queue != nil {
		deps.NotificationQueue = queue
	}

	srv, err := New(testConfig(), logger, deps)
	if err != nil {
		t.Fatalf("New() returned an error: %v", err)
	}
	return &notifyHarness{srv: srv, notifier: notifier, addresses: addresses, queue: queue}, buf
}

// post drives one request through the REAL router and returns the recorder.
//
// An empty body means no body at all rather than an empty string, so the "absent
// body" and "empty body" cases are two requests and not two spellings of one.
func (h *notifyHarness) post(t *testing.T, path, token, body string) *httptest.ResponseRecorder {
	t.Helper()
	return h.postTo(t, h.srv, path, token, body)
}

// postTo is post against a named server, which is what postAs needs.
func (h *notifyHarness) postTo(t *testing.T, srv *Server, path, token, body string) *httptest.ResponseRecorder {
	t.Helper()

	// A nil *http.Request body, not a nil io.Reader: httptest.NewRequest type-switches
	// on *strings.Reader to set ContentLength, so a nil INTERFACE panics inside the
	// helper while a nil *strings.Reader of the concrete type is what "no body" means
	// to it. The zero-value pointer is the request shape the rest of this package's
	// helpers produce when they pass nil.
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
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

// postAs drives one request under a DIFFERENT verifier's identity, which is the
// only way to reach an arm the shared verifier cannot produce — the unowned device,
// whose UserID is empty and which the handler must refuse before it resolves
// anything.
//
// It builds a SECOND server rather than mutating the first: Deps is copied into the
// Server by value at construction, so there is no seam to change afterwards (the
// reason SettingsStore's doc gives for an interface at all).
func (h *notifyHarness) postAs(t *testing.T, verifier auth.TokenVerifier, path, body string) *httptest.ResponseRecorder {
	t.Helper()

	deps := testDeps()
	deps.Verifier = verifier
	deps.Notifier = h.notifier
	deps.NotifierAddress = h.addresses
	// The queue rides along, and only when the harness has one: postAs exists to reach
	// an arm the shared verifier cannot produce, and a second server that silently
	// dropped a collaborator the first one had would make the two answers incomparable.
	if h.queue != nil {
		deps.NotificationQueue = h.queue
	}

	logger, _ := newTestLogger()
	srv, err := New(testConfig(), logger, deps)
	if err != nil {
		t.Fatalf("New() returned an error: %v", err)
	}
	return h.postTo(t, srv, path, notifyTestToken, body)
}

// postNotify is the real route's spelling: a device token and a `{"kind":…}` body.
func (h *notifyHarness) postNotify(t *testing.T, body string) *httptest.ResponseRecorder {
	t.Helper()
	return h.post(t, notifyRealPath, notifyTestToken, body)
}

// postProbe is the operator probe's spelling, which takes an address in its body
// and so is the ONE route in the tree whose request may name a recipient.
func (h *notifyHarness) postProbe(t *testing.T, body string) *httptest.ResponseRecorder {
	t.Helper()
	return h.post(t, notifyProbePath, notifyTestToken, body)
}

// TestNotifyHarnessIsNotTheDeviceIDOrTheOwner is the fixture's own guard, on
// TestSyncDeviceIDIsNotTheOwner's pattern: the device id and the owner id are
// deliberately different values, so a handler that asked the lookup about the
// DEVICE could not look plausible in addresses.lookups.
func TestNotifyHarnessIsNotTheDeviceIDOrTheOwner(t *testing.T) {
	if notifyTestDeviceID == notifyTestUser {
		t.Fatalf("the fixture's device id %q equals its owner id: an owner-vs-device "+
			"assertion could not tell the two apart", notifyTestDeviceID)
	}
	if notifyTestToken == notifyTestDeviceID || notifyTestToken == notifyTestUser {
		t.Fatal("the fixture's credential equals an id it should not equal")
	}
}

// errNotifyStoreDown is the collaborator error the 500 arm is driven with. Its
// payload carries the owner id and a statement fragment, so a leak sweep has
// something to find if the type-only logger is ever bypassed.
//
// IT IS A DRIVER FAILURE AND NOT store.ErrDisabled, and that is what keeps this
// fixture's 500 true: a lookup that could not be performed at all is a different
// fact from a deployment with no database, and the handler answers 500 for the
// first and 503 for the second. The 503 arm's own fixture is errNotifyStoreDisabled
// below, which wraps the sentinel and therefore IS the deployment fact.
var errNotifyStoreDown = fmt.Errorf("store: notify address for %s: %w",
	notifyTestUser, errors.New(`pq: select notify_address from users where id = $2`))

// errNotifyStoreDisabled is the collaborator error the 503 arm is driven with, and
// it is the one that REALLY wraps store.ErrDisabled.
//
// WHY THIS EXISTS BESIDE errNotifyStoreDown: the handler's two arms are told apart
// by errors.Is(err, store.ErrDisabled), so an error that only LOOKS like a
// store-down error — one whose text says "store:" but whose chain does not carry
// the sentinel — is a driver failure and answers 500. A fixture that claimed to be
// the disabled-store case without being it would test the wrong arm while reading
// as the right one, which is exactly the mistake notifications_queue_test.go's
// 503 case made before this fixture landed. The wrap is the point: the payload is
// carried for the leak sweep, and the sentinel is what the handler branches on.
var errNotifyStoreDisabled = fmt.Errorf("notify address for %s: %w",
	notifyTestUser, store.ErrDisabled)

// unownedNotifyVerifier authenticates the SAME fixture token and hands back a
// device with an EMPTY UserID — the state a device whose owner was deleted is in,
// and the only way to reach the handler's 403 arm through a router.
//
// It is a new type rather than a field on notifyVerifier because notifyVerifier is
// a value type shared by every case in the file, and a flag on it would make every
// harness construction depend on a case's needs.
type unownedNotifyVerifier struct{}

// VerifyDeviceToken implements auth.TokenVerifier.
func (unownedNotifyVerifier) VerifyDeviceToken(context.Context, string) (auth.Device, error) {
	return auth.Device{ID: notifyTestDeviceID, Name: "notify-test", Scope: auth.ScopeDevice}, nil
}
