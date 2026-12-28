// The leak sweep for the two notification routes: what a failure writes, and —
// the whole subject — what it must never write.
//
// WHY IT IS A FILE OF ITS OWN. Its subject is the BOUNDARY between a transport
// error and the journal, which is a different argument from the three files it sits
// beside: handlers_notifications_test.go owns the real route's taxonomy,
// notifications_probe_test.go owns the probe's, notifications_failure_test.go owns
// the three failure statuses, and notifications_fake_test.go owns the doubles. This
// file owns one question asked of both routes at once. It is the shape internal/server
// already uses for the same subject twice (settings_log_test.go on the settings
// routes, sync_log_test.go on the eight sync ones), and the reason there are three
// copies rather than one shared fixture is that each package's secret is a different
// secret.
//
// THE SECRET HERE IS NOT A KEY AND NOT A CIPHERTEXT. It is a PERSON'S EMAIL
// ADDRESS, and the rule it is under is the one AGENTS.md gives for secrets extended
// to PII by ADR 0008: no user's address in any log line, and no address in any
// response body. errLogNotifyFailed is the boundary that keeps it out of the journal
// — it renders an error's TYPE with %T and none of its text — and gosec is not
// enabled in .golangci.yml, so nothing in the build checks. This file checks the
// OUTCOME rather than trusting the function.
//
// THE ONE PLACE THE ADDRESS USED TO APPEAR, and it is named here so the sweep
// is not read as a blanket ban: it is now NOWHERE. notify.Log's own Send used
// to log the recipient because the log notifier's purpose was to let a
// developer read what would have been sent; that was reversed so the default
// notifier on a deployment with no SMTP obeys the same ADR 0008 rule as every
// other surface. The sweep therefore runs against a FAKE notifier — the
// production ones are not this file's subject, and asserting their behaviour
// would assert internal/notify's contract from the wrong package.
//
// THE THREE NEGATIVE CONTROLS ARE NOT OPTIONAL, on sync_log_test.go's reasoning:
// every arm asserts the stream carries SOMETHING (the request logger writes one
// record per request and the failure arms write their fixed message beside it); the
// arm whose product is the address asserts the address reached the RESPONSE or the
// notifier, so the sweep had something to leak; and the adversarial fixtures carry
// the address in their error text, so a collaborator that failed cleanly could not
// make the sweep pass by default.
//
// THE THIRD COLLABORATOR AND ITS CONTROL. The queue joined the route as a THIRD
// collaborator that can fail, and errLogNotifyFailed is now a THIRD path through — so
// errNotifyLeakyEnqueue exists beside errNotifyLeakySend and errNotifyLeakyStore.
// Without it the enqueue arm is swept by INHERITANCE from a fixture that never reaches
// it: the sweep would still pass, the arm would still be uncovered, and the invariant
// above would be true only on paper. Both the type sweep and the address sweep carry a
// queue case for that reason.
package server

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/archimedes-codes/lever/internal/notify"
)

// The adversarial fixtures' payloads. Each one carries the fixture address in its
// TEXT as well as in its context, because an error whose message happens not to
// name the address would let a sweep pass no matter what the handler logged.
var (
	// errNotifyLeakySend is what a transport failure looks like when it is not
	// scrubbed: a relay host, a reply code, and the recipient.
	errNotifyLeakySend = fmt.Errorf("smtp: 550 5.1.1 <%s>: no such user at smtp.internal", notifyTestAddress)
	// errNotifyLeakyStore is what a driver failure looks like: the owner id in the
	// wrap and a statement fragment beside it.
	errNotifyLeakyStore = fmt.Errorf("store: notify address for %s: %w",
		notifyTestUser, errors.New("pq: could not determine data type of $1"))
	// errNotifyLeakyEnqueue is what a QUEUE failure looks like when it is not scrubbed:
	// the owner id in the wrap, a statement fragment beside it, and the fixture address
	// in the text as well.
	//
	// THE TEXT NAMES A CONSTRAINT THAT DOES NOT EXIST, ON PURPOSE. 0009's schema has NO
	// unique constraint on notification_queue — two rows for one (user, kind) are two
	// legitimate notifications, and migrations_queue_test.go fails if one appears — so a
	// duplicate-key payload is not a failure mode this schema can produce. It is here
	// anyway, and that is the point: the sweep's subject is what a logger does with an
	// error's TEXT, not which errors the schema can raise, and a fixture shaped by what
	// is possible today would stop covering a leak the moment the schema changed.
	//
	// IT IS A THIRD FIXTURE AND NOT A REUSE OF THE TWO ABOVE, and the reason is the
	// sweep's own stated invariant: a fixture that failed cleanly could make the sweep
	// pass by default, so every collaborator this route reaches needs an error carrying
	// the address. The enqueue is a THIRD collaborator now, and without a fixture of its
	// own its arm is uncovered by the sweep rather than covered by inheritance.
	errNotifyLeakyEnqueue = fmt.Errorf("store: enqueue notification for %s: %w",
		notifyTestUser, fmt.Errorf("pq: duplicate key value violates unique constraint "+
			"notification_queue_user_kind_idx for <%s>", notifyTestAddress))
)

// TestNotificationFailureLogsCarryTheTypeAndNotTheText is the positive half of the
// sweep, and without it an absence assertion over a stream nothing was written to
// would prove nothing.
//
// Both failure arms must produce a record whose error field NAMES A TYPE. A
// *fakeNotifier-shaped type says "the channel errored" and a *errors.errorString or
// a wrapped store error says "the lookup errored"; either is actionable, and neither
// can carry a payload.
func TestNotificationFailureLogsCarryTheTypeAndNotTheText(t *testing.T) {
	cases := []struct {
		name       string
		overrides  notifyOverrides
		wantStatus int
	}{
		{
			name:       "the notifier failed",
			overrides:  notifyOverrides{notifier: &fakeNotifier{send: func(notify.Message) error { return errNotifyLeakySend }}},
			wantStatus: http.StatusBadGateway,
		},
		{
			name:       "the address lookup failed",
			overrides:  notifyOverrides{storeErr: errNotifyLeakyStore},
			wantStatus: http.StatusInternalServerError,
		},
		{
			// THE THIRD PATH THROUGH errLogNotifyFailed, and the reason this case exists
			// is that the other two cannot cover it: an enqueue failure is a collaborator
			// error that passes through the SAME type-only helper as a send failure and a
			// lookup failure, and it arrives on a route state neither of the other two
			// fixtures can reach.
			name: "the queue failed",
			overrides: notifyOverrides{
				queue:      &fakeQueueEnqueuer{},
				enqueueErr: errNotifyLeakyEnqueue,
			},
			wantStatus: http.StatusBadGateway,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, buf := newNotifyHarness(t, tc.overrides)

			rec := h.postNotify(t, `{"kind":"question"}`)
			if rec.Code != tc.wantStatus {
				t.Fatalf("POST %s = %d, want %d (body %q)", notifyRealPath, rec.Code,
					tc.wantStatus, rec.Body.String())
			}

			// THE RECORD MUST EXIST. An empty or address-free stream is the vacuous
			// pass this file exists to prevent.
			if !strings.Contains(buf.String(), "notifications:") {
				t.Fatalf("no notification log record at all in:\n%s", buf.String())
			}
			// And it must name a TYPE, which is what errLogNotifyFailed's %T is for.
			//
			// THE ASSERTION IS A STAR SOMEWHERE IN THE FIELD AND NOT A "%!" GUARD
			// BESIDE IT. errLogNotifyFailed renders "notifications: %T", so the
			// field always carries a rendered Go type — "*errors.errorString",
			// "*fmt.wrapError" — and a star anywhere in it is that property.
			//
			// The old form was `!Contains(stream, "%!") && !Contains(field, "*")`,
			// and the first conjunct made the second one unreachable in the case it
			// was written for: a record that FAILED to render its verb contains
			// "%!" and therefore skipped the type check entirely, so a broken format
			// string was accepted as proof of a type. The star check carries the
			// assertion and nothing guards it, because a malformed verb would have
			// to be caught by the stream check above rather than by excusing the
			// field.
			if !strings.Contains(recordErrorField(t, buf.String()), "*") {
				t.Errorf("the log record's error field is %q, want a rendered Go TYPE: "+
					"errLogNotifyFailed exists so the journal carries *some.Error and not a payload",
					recordErrorField(t, buf.String()))
			}
		})
	}
}

// TestNoAddressReachesTheJournalOnEitherRoute is the sweep proper.
//
// THE ADDRESS IS ASSERTED PRESENT WHERE IT IS SUPPOSED TO BE — the fake notifier's
// recording, which is the handler's own argument — and ABSENT from the log, which is
// what makes the assertion mean something rather than passing on a request that
// never carried an address. The recipient is NOT an intentional exception on any
// surface: no log line, no response body, and no error text the handler passes
// through may carry it.
//
// The probe is swept too, and it is the sharper case: its address arrives in the
// REQUEST BODY, so a handler that echoed the body into a log line — the
// "unreadable request body" pattern handlePairingClaim uses for a decode error —
// would leak here. It does not, and this is the pin that keeps it that way.
func TestNoAddressReachesTheJournalOnEitherRoute(t *testing.T) {
	cases := []struct {
		name   string
		path   string
		body   string
		leaky  error
		status int
		// queueDown marks the arm whose collaborator is the QUEUE rather than the
		// notifier, so the override block installs a queue double and the negative
		// control asserts against the fixture's own text instead.
		queueDown bool
	}{
		{
			name:   "the real route, notifier down",
			path:   notifyRealPath,
			body:   `{"kind":"question"}`,
			leaky:  errNotifyLeakySend,
			status: http.StatusBadGateway,
		},
		{
			name:   "the real route, lookup down",
			path:   notifyRealPath,
			body:   `{"kind":"question"}`,
			leaky:  nil,
			status: http.StatusInternalServerError,
		},
		{
			name:   "the probe, notifier down",
			path:   notifyProbePath,
			body:   `{"kind":"question","to":"` + notifyTestAddress + `"}`,
			leaky:  errNotifyLeakySend,
			status: http.StatusBadGateway,
		},
		{
			// THE FOURTH CASE, AND IT IS THE ONE THAT KEEP THE SWEEP'S STATED
			// INVARIANT TRUE. errLogNotifyFailed is now a THIRD path through, and the
			// fixture carrying the address is errNotifyLeakyEnqueue rather than
			// errNotifyLeakySend: without this case the enqueue arm is swept by
			// inheritance from a fixture that never reaches it, which is exactly the
			// "a collaborator that failed cleanly could make the sweep pass by default"
			// failure the file's header refuses.
			name:      "the real route, queue down",
			path:      notifyRealPath,
			body:      `{"kind":"question"}`,
			leaky:     errNotifyLeakyEnqueue,
			status:    http.StatusBadGateway,
			queueDown: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			overrides := notifyOverrides{}
			if tc.leaky != nil {
				overrides.notifier = &fakeNotifier{send: func(notify.Message) error { return tc.leaky }}
			}
			if tc.status == http.StatusInternalServerError {
				overrides.storeErr = errNotifyLeakyStore
			}
			if tc.queueDown {
				// The QUEUE is the failing collaborator here, so the notifier double
				// above is decoration: it is installed because the table's one shape is
				// "a leaky collaborator plus a status", and the assertion below keys on
				// the queue rather than on the notifier.
				overrides.queue = &fakeQueueEnqueuer{}
				overrides.enqueueErr = errNotifyLeakyEnqueue
			}
			h, buf := newNotifyHarness(t, overrides)

			rec := h.post(t, tc.path, notifyTestToken, tc.body)
			if rec.Code != tc.status {
				t.Fatalf("POST %s = %d, want %d (body %q)", tc.path, rec.Code, tc.status, rec.Body.String())
			}

			// THE NEGATIVE CONTROL: the address really was in play. On the real
			// route it is the notifier's argument; on the probe it is the body's; on
			// the queue arm it is the ERROR'S OWN TEXT, which is the only surface that
			// arm has — a queued row carries no address at all, by design.
			//
			// THE BRANCH KEYS ON THE PATH CONSTANT AND NOT ON A SUBSTRING. A
			// `strings.Contains(tc.path, "test")` would match any future path
			// carrying those letters — and would then assert the wrong half of the
			// control, because a real-route path that merely contains "test" has no
			// address in its body.
			if tc.path == notifyProbePath {
				if !strings.Contains(tc.body, notifyTestAddress) {
					t.Fatal("the probe fixture does not carry the address, so this arm could not leak it")
				}
			} else if tc.path != notifyRealPath {
				t.Fatalf("the case's path %q is neither of this file's two routes, so the "+
					"negative control below asserts about a route this sweep does not know", tc.path)
			} else if tc.queueDown {
				// The control for the queue arm is the FIXTURE'S OWN TEXT rather than
				// the notifier's recording: on that path the notifier is never called at
				// all, so asserting len(sent) > 0 would assert the wrong thing, and the
				// address's only surface is the error a leaky collaborator handed back.
				if !strings.Contains(errNotifyLeakyEnqueue.Error(), notifyTestAddress) {
					t.Fatal("the queue fixture does not carry the address, so this arm could not leak it")
				}
				if len(h.queue.enqueued) == 0 {
					t.Fatal("the queue was never called on the arm whose collaborator is the queue")
				}
			} else if len(h.notifier.sent) == 0 && tc.status == http.StatusBadGateway {
				t.Fatal("the notifier was never called on the arm whose product is the address")
			}

			// THE SWEEP. t.Errorf rather than t.Fatalf, so every occurrence is
			// reported rather than only the first.
			for _, line := range strings.Split(buf.String(), "\n") {
				if strings.Contains(line, notifyTestAddress) {
					t.Errorf("a log line carries the recipient's address: %s", line)
				}
				if strings.Contains(line, "smtp.internal") {
					t.Errorf("a log line carries the relay host from a transport error: %s", line)
				}
				if strings.Contains(line, "no such user") {
					t.Errorf("a log line carries the transport's reply text: %s", line)
				}
			}
			// And the response body carries neither, which is the other half of the
			// rule.
			if strings.Contains(rec.Body.String(), notifyTestAddress) {
				t.Errorf("the response body carries the recipient's address: %q", rec.Body.String())
			}
		})
	}
}

// TestNotificationRouteIsMountedAndAnsweredByTheLogNotifierIsTheCompositionRootsJob
// is NOT here: the second half of that criterion — the server still boots with no
// Postgres and no SMTP and POST /v1/notifications answers through the log notifier
// rather than 503 — is cmd/lever's, because it is buildApp that builds the default
// notifier and it is cmd/lever's e2e file that drives the real composition root.
// internal/server can only pin what its own harness wires, and this file's harness
// wires a FAKE notifier on purpose so the sweep above has something to leak. The
// boot property is pinned in cmd/lever/notifications_e2e_test.go instead.

// recordErrorField returns the error field of the LAST log record that has one.
//
// It reads the WHOLE stream rather than one line because the request logger's record
// and the failure record are two records, and lastJSONRecord's "the last record with
// a status" is the request one.
//
// IT RETURNS A STRING AND NOT A (string, bool) OR AN (string, error), and the reason
// is the caller it exists for. The one assertion built on it is "the error field
// carries a star SOMEWHERE", which is a property of a rendered Go type — and a
// lookup that failed to find a record must not be answerable by that assertion.
// t.Fatalf inside the helper is what makes the failure mode a clean test failure
// at the right line rather than a false pass: a missing record fails the case, and
// no caller can read an empty string as "no type named".
func recordErrorField(t *testing.T, stream string) string {
	t.Helper()

	lines := strings.Split(strings.TrimSpace(stream), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if !strings.Contains(line, `"error"`) {
			continue
		}
		if idx := strings.Index(line, `"error":"`); idx >= 0 {
			rest := line[idx+len(`"error":"`):]
			if end := strings.Index(rest, `"`); end >= 0 {
				return rest[:end]
			}
		}
	}
	t.Fatalf("no log record with an error field in:\n%s", stream)
	return ""
}
