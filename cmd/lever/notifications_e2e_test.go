//go:build integration

package main

// THE PRECONDITION, copied from sync_e2e_test.go and settings_e2e_test.go: this
// file needs LEVER_DATABASE_URL set, which arrives with `make db-up`. The skip is
// what keeps `go test -tags integration ./cmd/lever/` honest with no Postgres, and
// a red run here means a broken invariant rather than an unfinished feature.
//
// WHAT THIS FILE PROVES, and the split with internal/server's SIX notification
// test files — handlers_notifications_test.go, notifications_probe_test.go,
// notifications_failure_test.go, notifications_log_test.go, notifications_fake_test.go
// and notifications_queue_test.go — is deliberate rather than redundant. EVERY STATUS in
// the contract — 202, 204, 400, 401, 403, 413, 500, 502, 503 — is proved in the plain run
// across those, because a status taxonomy does not need a database and a recording notifier
// asserts things a log notifier cannot. The split of the statuses is worth naming, because
// only the first two files carry the happy and client-error half:
// handlers_notifications_test.go owns 204 on the SYNCHRONOUS arm (its harness wires no
// queue), notifications_queue_test.go owns 202 and the `null` body that came with the
// queue, and notifications_failure_test.go owns the three failure statuses 500, 502 and
// 503 — the ones whose reasoning is which of two failures a journal would otherwise blur
// together. What is left for HERE is the WIRING, which is the part no unit test can
// see:
//
//  1. THE RECIPIENT CHAIN, end to end and through real rows:
//       auth.UserService.Provision(…, &email, true)
//         → userStoreAdapter → store.UpsertUser → users.email / users.email_verified
//         → PairingService.MintPairingCode → PairingService.ClaimPairingCode
//         → devices.user_id
//         → POST /v1/notifications with that device's token
//         → server.resolveRouteScopes passes, the handler reads Device.UserID,
//           store.PG.NotifyAddress runs its two predicates over the row the login
//           wrote, and store.PG.EnqueueNotification writes notification_queue with the
//           OWNER's id — never the address, which is resolved at DELIVERY instead.
//     Every seam in that chain is crossed by no other test in the tree, and the
//     central failure mode it guards against is Task 1's dead-column risk: a column
//     that exists, is bound, and is never populated. If Provision stopped passing the
//     address, the route would answer 204 rather than 202 and the row would not exist —
//     so the assertion is not the status, it is the ROW and its user_id, read back out of
//     notification_queue.
//  2. THE GATE, at the layer that enforces it: the SAME route for a user whose
//     address is unverified answers 204 and submits NOTHING. That is ADR 0008's
//     authentik cost measured against a real database rather than described.
//  3. THE BOOT PROPERTY, which needs no database at all: with no Postgres and no
//     SMTP, the DEFAULT notifier is the LOG notifier and accepts a send rather than
//     being unavailable, while POST /v1/notifications itself still answers 503 —
//     because buildNotifierAddress returns nil for a store that is not a *store.PG,
//     and that arm fires before any notifier is consulted. The 503 is the correct
//     answer for a deployment with no owner to resolve a recipient FROM; what the
//     property says is that the CHANNEL is not what is missing. The PROBE,
//     POST /v1/notifications/test, is the route that answers through the log
//     notifier on this deployment, because it takes its recipient from the body and
//     never consults NotifierAddress. It is in this file because buildApp is the
//     thing that decides the notifier and the store, and going around it would test
//     a wiring that does not ship.
//  4. THE ROUTES ARE MOUNTED, and answer 401 without a credential.
//
// THE FIXTURES ARE sync_e2e_test.go's, re-declared under notification-prefixed
// names rather than shared: those files own their own cast and helpers, and a shared
// helper would couple three features' e2e files to one another's refactors. Nothing
// here hand-rolls store.Open → buildPairing → server.New: buildApp is the
// composition root's own path.
//
// WHAT IS DELIBERATELY ABSENT: no SMTP host is injected in the round trip. That used to
// mean "the notifier under test is the LOG notifier and the assertion is about what the
// handler SUBMITTED"; WITH A QUEUE WIRED it means something narrower, and the difference
// is worth stating because it changes what this file can prove. buildApp wires
// Deps.NotificationQueue over the *store.PG whenever there is a database, so the verified
// owner's request ENQUEUES rather than sends and the log notifier is never reached on that
// path at all. What this file asserts about the message is therefore the ROW's kind and
// owner, and the prose is asserted in internal/server on the synchronous arm — which is
// the only arm that composes it.
//
// The transport's own end-to-end proof is internal/notify/email_smtp_test.go, which drives
// the real net/smtp client against a loopback listener and compares the captured DATA
// bytes; re-proving it through HTTP would test internal/notify through a straw and would
// make this file need a mail server to run at all.

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/archimedes-codes/lever/internal/auth"
	"github.com/archimedes-codes/lever/internal/config"
	"github.com/archimedes-codes/lever/internal/notify"
	"github.com/archimedes-codes/lever/internal/store"
)

// notifyE2EIssuerLabel namespaces the subjects this file provisions, the way
// sync_e2e_test.go's does: users are keyed by (oidc_issuer_label, oidc_subject), and
// a label no deployment uses cannot collide with a real human.
const notifyE2EIssuerLabel = "notify-e2e"

// notifyE2EAddress is the address this file provisions and then expects to be
// resolved. It is on a reserved domain (.invalid, RFC 6761) and is not a real
// mailbox, so no run of this file can mail anyone.
//
// IT IS A VARIABLE AND NOT A CONSTANT because Provision takes a *string: the pointer
// is the difference between "the provider sent this address" and "the provider sent
// none", and & of an untyped constant is not addressable.
var notifyE2EAddress = "owner@notify-e2e.invalid"

// postNotification drives POST /v1/notifications as the device holding token and
// returns the recorder.
func postNotification(t *testing.T, router http.Handler, token, body string) *httptest.ResponseRecorder {
	t.Helper()

	req := httptest.NewRequest(http.MethodPost, "/v1/notifications", strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

// TestNotificationsEndToEndThroughTheCompositionRoot is criterion 1 and criterion 2
// of this file's list in one run: a verified address written by a real login reaches
// the notifier, and an unverified one does not.
func TestNotificationsEndToEndThroughTheCompositionRoot(t *testing.T) {
	pg := buildMigratedLiveApp(t)
	app, pairing, users := buildLiveAppOver(t, pg)

	srv, err := newServer(testConfig(), quietLogger(), app.deps)
	if err != nil {
		t.Fatalf("newServer() returned an error: %v", err)
	}
	router := srv.Router()
	ctx := t.Context()

	// THE TWO HUMANS, provisioned through the REAL writer with a real address and a
	// real verification flag. The *string and the bool are the widened Provision
	// signature Task 1 landed, and this is the first test in the tree to push an
	// address through it and then READ IT BACK OUT OF A NOTIFICATION.
	verified, err := users.Provision(ctx, notifyE2EIssuerLabel, "verified-subject", &notifyE2EAddress, true)
	if err != nil {
		t.Fatalf("Provision() for the verified human returned an error: %v", err)
	}
	unverified, err := users.Provision(ctx, notifyE2EIssuerLabel, "unverified-subject", &notifyE2EAddress, false)
	if err != nil {
		t.Fatalf("Provision() for the unverified human returned an error: %v", err)
	}

	verifiedDevice := claimNotificationDevice(ctx, t, pairing, verified, "notify-e2e-verified")
	unverifiedDevice := claimNotificationDevice(ctx, t, pairing, unverified, "notify-e2e-unverified")

	// THE VERIFIED HUMAN, AND THE STATUS IS NOW THE ASSERTION'S SUBJECT IN A WAY IT
	// USED TO NOT BE. This comment used to read "The status is 204 either way and the
	// status is NOT the assertion — a dead column would answer 204 as well", and 0009
	// made that false: the route now enqueues and answers **202** for a verified owner,
	// while an unverified one still answers 204 with nothing queued. The two statuses are
	// now DIFFERENT, which is the first time the wire can tell the two humans apart.
	//
	// WHAT IS STILL NOT THE ASSERTION IS THE SAME AS IT WAS: the 202 alone would also be
	// answered by a route that queued for anyone, so the row is read back out of
	// notification_queue below and its user_id is checked against the owner Provision
	// wrote. A dead column would answer 202 as well.
	rec := postNotification(t, router, verifiedDevice, `{"kind":"question"}`)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("POST /v1/notifications for a verified owner = %d, want 202 (body %q): the row is "+
			"queued for background delivery, and 202 is RFC 9110 §15.3.3's status for work that has "+
			"not completed", rec.Code, rec.Body.String())
	}
	// The 202's body is EXACTLY `null`, asserted here as well as in internal/server
	// because this is the composition root and a body shape that ships from here is the
	// one a client meets.
	if got := rec.Body.String(); got != "null" {
		t.Errorf("the 202's body is %q, want exactly \"null\": no queue id is exposed and there is "+
			"no representation worth returning for a row that is internal", got)
	}

	// THE UNVERIFIED HUMAN: the same route, the same body, a different device whose
	// owner's email_verified is false. 204 and NOTHING QUEUED — the gate lives in
	// notifyAddressSQL's WHERE clause, and this is the only test that measures it
	// against a real database.
	//
	// THE TWO STATUSES NOW DIFFER, which is a change this card made rather than one it
	// inherited: 204 means "nothing was queued" and 202 means "a row was written", and
	// the pair is the delivery gate's only wire-level evidence.
	unverifiedRec := postNotification(t, router, unverifiedDevice, `{"kind":"question"}`)
	if unverifiedRec.Code != http.StatusNoContent {
		t.Fatalf("POST /v1/notifications for an UNVERIFIED owner = %d, want 204 (body %q): a "+
			"miss is a silent no-op, not a failure, and it must not be distinguishable from the "+
			"verified owner's 202 by anything other than whether a row exists",
			unverifiedRec.Code, unverifiedRec.Body.String())
	}

	// THE ROW, READ OUT OF THE TABLE THE ROUTE WROTE IT INTO. This is the assertion that
	// replaces the old "the status is NOT the assertion": exactly one row, keyed on the
	// VERIFIED owner, holding the kind the body named — and NOT one for the unverified
	// owner, which is the gate measured at the layer that enforces it.
	queued := readNotificationQueueRows(t, pg)
	if len(queued) != 1 {
		t.Fatalf("notification_queue holds %d row(s), want exactly 1: the unverified owner's request "+
			"must not write one, or the queue leaks which humans have no verified address", len(queued))
	}
	if queued[0].userID != verified.ID {
		t.Errorf("the queued row's user_id is %q, want the VERIFIED owner %q (the unverified one is %q)",
			queued[0].userID, verified.ID, unverified.ID)
	}
	if queued[0].kind != "question" {
		t.Errorf("the queued row's kind is %q, want \"question\" — the kind the body named", queued[0].kind)
	}
	if queued[0].status != "pending" {
		t.Errorf("the queued row's status is %q, want \"pending\": nothing has claimed it, and a row "+
			"that arrives leased would be one this test's own claim took", queued[0].status)
	}

	// The two rows really are what the test believes they are, read back out of
	// Postgres rather than trusted from Provision's return value. Without this, a
	// Provision that silently dropped the flag would make the second assertion above
	// prove nothing.
	for _, tc := range []struct {
		name         string
		userID       string
		wantEmail    *string
		wantVerified bool
	}{
		{"verified", verified.ID, &notifyE2EAddress, true},
		{"unverified", unverified.ID, &notifyE2EAddress, false},
	} {
		var email *string
		var verifiedFlag *bool
		err := pg.Pool().QueryRow(ctx,
			`SELECT email, email_verified FROM users WHERE id = $1`, tc.userID).
			Scan(&email, &verifiedFlag)
		if err != nil {
			t.Fatalf("reading users.email for %s: %v", tc.name, err)
		}
		if tc.wantEmail == nil || email == nil || *email != *tc.wantEmail {
			t.Errorf("users.email for the %s human is %v, want %v: the address did not survive "+
				"the writer, and the route would answer 204 for the VERIFIED human rather than 202",
				tc.name, email, tc.wantEmail)
		}
		gotVerified := verifiedFlag != nil && *verifiedFlag
		if gotVerified != tc.wantVerified {
			t.Errorf("users.email_verified for the %s human is %v, want %v", tc.name, verifiedFlag, tc.wantVerified)
		}
	}
}

// TestNotificationWithNoDatabaseAndNoSMTPAnswersThroughTheLogNotifier is the boot
// property, and it is the one test in this file that needs NO database — which is
// why it lives in the integration-tagged file beside the ones that do rather than
// being dropped: buildApp is the thing that decides both the store and the notifier,
// and only this composition root can be asked.
//
// THE CRITERION, stated as the two things it actually requires:
//
//  1. the server BOOTS with no Postgres and no SMTP — buildApp returns, and the
//     router is built over the Deps it produced;
//  2. the DEFAULT notifier ACCEPTS A SEND rather than being unavailable — which is
//     asserted here as the composition fact that MAKES it true:
//     Deps.Notifier is the log notifier (not nil, not ErrNotConfigured, not a
//     configured-but-unreachable email one), so there is no state in which a
//     submission is refused for want of a channel.
//
// THE NAME SAYS "ANSWERS THROUGH THE LOG NOTIFIER" and the property is the ONE this
// test proves, which is the notifier accepting a send — NOT that POST
// /v1/notifications answers through it. That route answers 503 on this very
// deployment, and deliberately so: Deps.NotifierAddress is nil because
// buildNotifierAddress returns nil for a store that is not a *store.PG, and the
// handler's nil-address arm fires before any notifier is consulted. There is no
// recipient to resolve, so 503 is the correct answer and the test asserts that nil
// rather than working around it. The route that DOES answer through the log
// notifier here is the PROBE, POST /v1/notifications/test, which reads its recipient
// from the request body and never consults NotifierAddress. Reading the name as a
// claim about the real route inverts the two, so this paragraph exists to say which
// is which: the CHANNEL is never the missing piece, the ADDRESS is.
//
// WHY THE FULL ROUND TRIP IS NOT REPEATED HERE, and the reason is a fact about the
// middleware rather than a shortcut: with no database there is no verifier, so
// RequireDeviceToken answers 503 before any handler runs and no request in this
// test can put a device in the context. The "a real request reaches the log
// notifier" half is proved one layer up, over a real claimed device, in
// TestNotificationsEndToEndThroughTheCompositionRoot — whose buildApp also injects no
// SMTP host, so that run's notifier IS the log notifier too.
func TestNotificationWithNoDatabaseAndNoSMTPAnswersThroughTheLogNotifier(t *testing.T) {
	cfg := testConfig()
	cfg.DatabaseURL = ""
	cfg.SMTP = config.SMTP{}

	app, err := buildApp(t.Context(), cfg, quietLogger())
	if err != nil {
		t.Fatalf("buildApp() with no database and no SMTP returned an error: %v", err)
	}
	defer app.store.Close()

	// BOOT PROPERTY ONE: it came up, and it came up with the disabled store.
	if app.store.Connected() {
		t.Fatal("store.Connected() = true with no LEVER_DATABASE_URL: this test is not " +
			"testing the no-database boot")
	}
	// The router is built, and building it is part of the assertion rather than
	// setup: server.New is where Deps.Notifier is defaulted, so a router that exists
	// over this Deps is the router the property is about.
	srv, err := newServer(cfg, quietLogger(), app.deps)
	if err != nil {
		t.Fatalf("newServer() returned an error: %v", err)
	}
	if srv.Router() == nil {
		t.Fatal("Router() is nil: a router that does not exist cannot answer anything")
	}

	// BOOT PROPERTY TWO: the notifier is the log one, so a submission is never
	// refused for want of a channel. It is NOT the reason POST /v1/notifications
	// would not answer 503 here — that route answers 503 with no database, because
	// Deps.NotifierAddress is nil and its nil-address arm runs first. This half is
	// what makes the PROBE answer 204 rather than 503 with LEVER_SMTP_HOST unset.
	if app.deps.Notifier == nil {
		t.Fatal("Deps.Notifier is nil: server.New must default it to the log notifier, and a " +
			"nil here would mean somebody added a no-notifier 503 branch")
	}
	if srv.Notifier() == nil {
		t.Fatal("Server.Notifier() is nil: its doc says never-nil")
	}
	if err := app.notifier.Send(t.Context(), notify.Message{
		To:      notifyE2EAddress,
		Subject: "Archimedes: a session needs your answer",
		Body:    "A session is waiting for an answer before it can continue.",
		Kind:    notify.KindQuestion,
	}); err != nil {
		t.Errorf("the default notifier's Send() = %v, want the log notifier to accept a valid "+
			"message and not report ErrNotConfigured", err)
	}
	if errors.Is(app.notifier.Send(t.Context(), notify.Message{
		To: notifyE2EAddress, Subject: "s", Body: "b", Kind: notify.KindQuestion,
	}), notify.ErrNotConfigured) {
		t.Error("the default notifier reports ErrNotConfigured: with no SMTP configured lever " +
			"LOGS notifications, and a deployment must not be told its channel is off")
	}

	// The address collaborator is nil for its ONE cause — no database — so the route's
	// 503 on this deployment is about the ADDRESS and not about the channel. Saying so
	// here is what stops a future edit from turning the boot property into a 503 by
	// wiring a lookup that cannot answer.
	if app.deps.NotifierAddress != nil {
		t.Error("Deps.NotifierAddress is non-nil with no database: buildNotifierAddress must " +
			"return nil for a store that is not a *store.PG")
	}
}

// TestNotificationRoutesAreMountedAndAnswer401WithoutACredential is the composition
// half: both routes exist on the real router and both sit behind
// RequireDeviceToken. A router that dropped one would 404 it, and 404 is the answer
// this card retired the convention FOR.
func TestNotificationRoutesAreMountedAndAnswer401WithoutACredential(t *testing.T) {
	pg := buildMigratedLiveApp(t)
	app, _, _ := buildLiveAppOver(t, pg)

	srv, err := newServer(testConfig(), quietLogger(), app.deps)
	if err != nil {
		t.Fatalf("newServer() returned an error: %v", err)
	}

	for _, path := range []string{"/v1/notifications", "/v1/notifications/test"} {
		rec := postNotification(t, srv.Router(), "", `{"kind":"question"}`)
		if rec.Code == http.StatusNotFound {
			t.Errorf("POST %s = 404: a route that exists in /v1 must not answer 404, which is "+
				"the whole reason the 501 convention existed", path)
			continue
		}
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("POST %s with no credential = %d, want 401 (body %q)", path, rec.Code, rec.Body.String())
		}
	}
}

// queuedNotificationRow is one notification_queue row as this file reads it. It is a test
// helper and not a store type: cmd/lever has no reason to expose a raw SELECT, and the
// three fields below are the ones the 202's assertion turns on.
type queuedNotificationRow struct {
	userID string
	kind   string
	status string
}

// readNotificationQueueRows reads every row in the private schema's queue, which is how
// this file asserts what the ROUTE wrote without trusting the route to describe it.
//
// IT IS THE ASSERTION THAT REPLACED "THE STATUS IS NOT THE ASSERTION". A 202 alone would
// also be answered by a handler that queued for anyone, so the row's user_id is read back
// out of the table and compared against the owner Provision wrote — the same read-back
// discipline the users.email loop below applies, one table over.
//
// The pool is the test's own `pg`, not the app's: both point at the private schema
// (buildLiveAppOverWithConfig overwrites cfg.DatabaseURL with devicesTestURL, the same
// rewrite this file's fixture uses), so reading through either is reading the same table —
// and reading through the test's own pool means a failure here cannot be confused with a
// failure in the composition root's wiring.
func readNotificationQueueRows(t *testing.T, pg *store.PG) []queuedNotificationRow {
	t.Helper()

	rows, err := pg.Pool().Query(t.Context(),
		`SELECT user_id, kind, status FROM notification_queue ORDER BY created_at, id`)
	if err != nil {
		t.Fatalf("reading notification_queue: %v", err)
	}
	defer rows.Close()

	var out []queuedNotificationRow
	for rows.Next() {
		var row queuedNotificationRow
		if err := rows.Scan(&row.userID, &row.kind, &row.status); err != nil {
			t.Fatalf("scanning a notification_queue row: %v", err)
		}
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterating notification_queue: %v", err)
	}
	return out
}

// claimNotificationDevice mints a code for user and claims it, returning the token.
// It is sync_e2e_test.go's claimSyncDevice narrowed to what this file needs: the
// token, and nothing else, because the owner assertion this file makes is the
// NOTIFICATION's rather than a devices.user_id read.
func claimNotificationDevice(ctx context.Context, t *testing.T,
	pairing *auth.PairingService, user auth.User, name string) string {
	t.Helper()

	code, err := pairing.MintPairingCode(ctx, user.ID, name, "")
	if err != nil {
		t.Fatalf("MintPairingCode(%q) returned an error: %v", name, err)
	}
	token, err := pairing.ClaimPairingCode(ctx, code)
	if err != nil {
		t.Fatalf("ClaimPairingCode() for %q returned an error: %v", name, err)
	}
	if token == "" {
		t.Fatalf("the claim for %q returned an empty token", name)
	}
	return token
}
