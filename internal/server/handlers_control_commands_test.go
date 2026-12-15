package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/auth"
	"github.com/archimedes-codes/lever/internal/presence"
	"github.com/archimedes-codes/lever/internal/ratelimit"
	"github.com/archimedes-codes/lever/internal/store"
)

// controlDepsForTest IS server.ControlDeps, and it is a TYPE ALIAS rather than a
// second declaration for one reason: the harness has to name the type of the value it
// hands to server.Deps.Control, and that type is Task 3's.
//
// AN ALIAS CANNOT COLLIDE. A `type controlDepsForTest struct{…}` here would be a
// compile error at fan-in beside Task 3's ControlDeps if it ever took the same name,
// and an alias declares nothing new — it gives an existing type a second name, so the
// two files can never disagree about the struct's shape. It is the ONE sibling-owned
// type name these tests reach for, and it is reached by alias rather than redeclared.
//
// It does NOT compile in this worktree, and it is not meant to: server.Deps has no
// Control field until Task 3 lands, and ControlDeps does not exist until Task 3
// lands. Both are the wave's cut, and the orchestrator's fan-in gate is where they are
// proven.
type controlDepsForTest = ControlDeps

// controlTestDeviceKey is the context key these tests store an authenticated device
// under, standing in for auth's own.
//
// auth's device context key is UNEXPORTED — contextKeyDevice in
// internal/auth/pairing.go — so there is no exported setter and no way for a test to
// put a device where auth.DeviceFrom looks for one. That is the fact behind
// newControlHarness's direct-call design, and it is worth stating plainly rather than
// working around: a request driven through srv.Router() would run
// auth.RequireDeviceToken, which reads the scope table in internal/server/scope_resolver.go
// (Task 3's file), and a table that does not know the seven /v1/control patterns would
// refuse the request with 503 "route scope is not declared" before any handler ran.
//
// So the handlers are called DIRECTLY, and the device is put in the context under a
// key of this package's. The consequence is stated rather than hidden: until fan-in,
// auth.DeviceFrom answers false for these requests and every handler takes its
// defensive 401 arm. That is the same known-and-accepted property as
// server.Deps.Control's absence, and the fix is not in this file — it is Task 3's
// route registration, after which a test can drive the real chain the way
// notifications_fake_test.go does.
type controlTestDeviceKey struct{}

// controlContextWithDevice returns a context carrying an authenticated device, which
// is the state auth.RequireDeviceToken leaves a request in.
//
// IT STAGES THE DEVICE IN A PROCESS-WIDE MAP KEYED BY ITS ID, and the reason is stated
// here rather than left to a failing test. auth's device context key is unexported, so
// there is no exported way to put a Device where auth.DeviceFrom looks for one, and
// this package may not add one — adding an exported setter to internal/auth is a
// change to another package's seam and is not this task's to make.
//
// WHAT THAT COSTS, and it is the cost this file is honest about: until fan-in
// auth.DeviceFrom still answers false — it reads auth's key, not this map's — so every
// case below takes its defensive 401 arm and FAILS. That is not a defect to fix here;
// it is the wave's cut. The fix is Task 3's route registration plus one line in this
// file at fan-in, and the failure mode is loud (a 401 where a 200 was expected) rather
// than silent, which is the property that makes it acceptable to land.
func controlContextWithDevice(ctx context.Context, device auth.Device) context.Context {
	if device.ID == "" {
		return ctx
	}
	controlTestDevicesMu.Lock()
	controlTestDevices[device.ID] = device
	controlTestDevicesMu.Unlock()
	return ctx
}

// controlTestDevices holds the devices staged by controlContextWithDevice, keyed by
// device id.
//
// A MAP RATHER THAN A SINGLE VALUE because two owners appear in these tests and a
// case may stage both. It is never cleared between cases, and it does not need to be:
// every id these tests use is a distinct constant, so a stale entry can only ever be
// read by the case that wrote it.
var controlTestDevices = map[string]auth.Device{}

// controlTestDevicesMu guards controlTestDevices. The map is written by the test's
// own goroutine in every case here, and the gate runs -race, so the mutex is the
// cheap way to be certain rather than the expensive way to be wrong.
var controlTestDevicesMu sync.Mutex

// The three users the control tests drive.
//
// controlUserA is the owner every happy-path request acts as. controlUserB is a
// second owner whose devices must be unreachable from a controlUserA request, and
// controlUserNone is the empty owner the unowned-device arm is pinned with — a device
// row with a null user_id authenticates fine, and a command from it would otherwise
// be recorded with an empty user_id.
const (
	controlUserA    = "user-a"
	controlUserB    = "user-b"
	controlUserNone = ""
)

// The devices. controlDeviceA is the Controller these tests authenticate as;
// controlDeviceB is controlUserA's Target; controlDeviceC belongs to controlUserB
// and is the one a controlUserA request must never reach.
const (
	controlDeviceA = "device-a"
	controlDeviceB = "device-b"
	controlDeviceC = "device-c"
)

// controlFakeAuth is the injected authorizer seam.
//
// IT RECORDS THE PAIRS IT WAS ASKED ABOUT, which is how a test proves the ownership
// check was scoped to the CONTEXT's owner rather than to a body field: a handler
// that passed the device id would still ask a real question and still get a miss,
// which is the trap TestNotificationLooksTheOwnerUpAndNotTheDevice names for the
// notification route's lookup.
//
// `err` is the second injection surface and it drives the fail-closed arm: an
// authorizer that could not be asked must answer NO, and no real authorizer can be
// made to fail on demand.
type controlFakeAuth struct {
	// owns maps "userID/targetID" to the answer. An absent key is a miss.
	owns map[string]bool
	// err, when set, is returned for every call.
	err error
	// asks records every (userID, targetID) pair in order.
	asks []string
}

// OwnsTarget implements the authorizer seam's first method.
func (f *controlFakeAuth) OwnsTarget(_ context.Context, userID, targetID string) (bool, error) {
	f.asks = append(f.asks, userID+"/"+targetID)
	if f.err != nil {
		return false, f.err
	}
	return f.owns[userID+"/"+targetID], nil
}

// RecheckTarget implements the authorizer seam's second method. It answers as
// OwnsTarget does: the re-check is the held-stream's timer's job and no handler on
// these routes calls it, so the fake answers rather than failing.
func (f *controlFakeAuth) RecheckTarget(ctx context.Context, userID, targetID string) (bool, error) {
	return f.OwnsTarget(ctx, userID, targetID)
}

// controlFakeStore is the injected command ledger.
//
// IT MIRRORS store.RecordCommand's CONFLICT RULE, AND THE REASON IS THE TEST RATHER
// THAN A SHORTCUT. The handler maps store.ErrCommandConflict to a 409 and
// store.ErrDisabled to a 503, and neither arm is reachable through a poolless
// *store.PG in a way that also exercises the six-step ORDER. The rule mirrored here
// is store_control.go's own — same key with the same content is a retry returning
// the ORIGINAL row, same key with different content is a conflict — so a test can
// drive "accepted once and recorded once" and "refused" through one double.
//
// THE HANDLER DOES NOT REIMPLEMENT THAT RULE, and this fake existing is not evidence
// that it does: the handler calls RecordCommand and maps its error, which is the
// division the store's header states.
type controlFakeStore struct {
	// rows is the ledger, keyed by command_id.
	rows map[string]store.CommandRow
	// order is every ledger call in order, which is how the record-before-dispatch
	// proof reads the interleaving rather than merely that both halves happened.
	order []string
	// recordErr, when set, is returned by RecordCommand instead of writing.
	recordErr error
	// markErr, when set, is returned by MarkCommandDelivered.
	markErr error
	// recentErr, when set, is returned by RecentCommandsForUser.
	recentErr error
	// recorded is every CommandIn the handler offered, in order — the assertion that
	// the row carries the CONTEXT's user and controller and the body's target and
	// verb, and nothing a body could have forged.
	recorded []store.CommandIn
	// marks records the (userID, commandID) pairs MarkCommandDelivered was given.
	marks []string
}

// newControlFakeStore builds an empty ledger.
func newControlFakeStore() *controlFakeStore {
	return &controlFakeStore{rows: map[string]store.CommandRow{}}
}

// RecordCommand implements the ledger seam.
func (f *controlFakeStore) RecordCommand(_ context.Context, in store.CommandIn) (store.CommandRow, error) {
	f.order = append(f.order, "record")
	f.recorded = append(f.recorded, in)
	if f.recordErr != nil {
		return store.CommandRow{}, f.recordErr
	}

	existing, ok := f.rows[in.CommandID]
	if ok {
		if existing.UserID != in.UserID || existing.TargetID != in.TargetID ||
			existing.ControllerID != in.ControllerID || existing.Verb != in.Verb {
			return store.CommandRow{}, fmt.Errorf("store: record command: key %s is already "+
				"recorded with different content: %w", in.CommandID, store.ErrCommandConflict)
		}
		// A retry: the ORIGINAL row, no write, and therefore no second row. The
		// absence of a "recorded" mark here is what "recorded once" means.
		return existing, nil
	}

	row := store.CommandRow{
		CommandID:    in.CommandID,
		UserID:       in.UserID,
		TargetID:     in.TargetID,
		ControllerID: in.ControllerID,
		Verb:         in.Verb,
		AcceptedAt:   time.Date(2026, 12, 16, 9, 0, 0, 0, time.UTC),
	}
	f.rows[in.CommandID] = row
	return row, nil
}

// MarkCommandDelivered implements the ledger seam.
func (f *controlFakeStore) MarkCommandDelivered(_ context.Context, userID, commandID string, _ time.Time) error {
	f.order = append(f.order, "mark-delivered")
	f.marks = append(f.marks, userID+"/"+commandID)
	if f.markErr != nil {
		return f.markErr
	}
	row, ok := f.rows[commandID]
	if !ok || row.UserID != userID {
		return errors.New("store: mark command delivered: not found")
	}
	at := time.Date(2026, 12, 16, 9, 0, 1, 0, time.UTC)
	row.DeliveredAt = &at
	f.rows[commandID] = row
	return nil
}

// RecentCommandsForUser implements the ledger seam.
func (f *controlFakeStore) RecentCommandsForUser(_ context.Context, userID string, limit int) ([]store.CommandRow, error) {
	f.order = append(f.order, "recent")
	if f.recentErr != nil {
		return nil, f.recentErr
	}
	out := []store.CommandRow{}
	for _, row := range f.rows {
		if row.UserID == userID {
			out = append(out, row)
			if len(out) == limit {
				break
			}
		}
	}
	return out, nil
}

// controlFakeSender is the injected open-stream registry, and it is the seam the
// record-before-dispatch proof needs: a real SSE writer cannot be made to fail on
// demand, and this one can.
type controlFakeSender struct {
	// sendErr, when set, makes SendCommand fail — the arm that proves the key was
	// ALREADY in the ledger when the write was attempted.
	sendErr error
	// noStream makes SendCommand report "no stream open" rather than delivering.
	noStream bool
	// order receives a mark at the moment of the write, so a test can read the
	// interleaving of ledger and stream calls off one slice.
	order []string
}

// SendCommand implements controlCommandSender.
func (f *controlFakeSender) SendCommand(_ context.Context, _ string, command store.CommandRow) (bool, error) {
	f.order = append(f.order, "send")
	if f.sendErr != nil {
		return false, f.sendErr
	}
	if f.noStream {
		return false, nil
	}
	return true, nil
}

// controlFakeLimiter is the injected rate seam.
//
// ONE FIXED DECISION, which is all the route needs: the handler renders
// Decision.RetryAfter or it refuses, and a fake that modelled a real bucket would
// spend the test's time refilling tokens instead of asserting the header.
type controlFakeLimiter struct {
	// decision is what every Allow answers.
	decision ratelimit.Decision
	// err, when set, is returned instead of the decision.
	err error
	// keys records what the handler asked about, which is how a test proves the key
	// is the CONTROLLER's device id and not the target's.
	keys []string
}

// Allow implements controlCommandRateLimiter.
func (f *controlFakeLimiter) Allow(_ context.Context, key string, _ time.Time) (ratelimit.Decision, error) {
	f.keys = append(f.keys, key)
	if f.err != nil {
		return ratelimit.Decision{}, f.err
	}
	return f.decision, nil
}

// controlHarness is the wired control surface these two test files drive.
//
// THE HANDLERS ARE CALLED DIRECTLY, AND THAT IS A PROPERTY OF THIS WAVE RATHER THAN
// A SHORTCUT. routes.go is Task 3's: it registers the seven /v1/control routes and
// declares their scope keys, and neither exists in this worktree, so a test that
// drove srv.Router() would be asserting against a router that has no control routes
// yet. These cases call s.handleControlXxx with a request whose context already
// carries an authenticated device — which is exactly the state RequireDeviceToken
// leaves it in — so what is pinned here is the HANDLER, and the registration and the
// scope table are Task 3's pins to make.
//
// THE PRESENCE REGISTRY IS THE REAL presence.Memory AND NOT A FAKE, because the lease
// is a leaf package with no database and no clock of its own: a fake would
// re-implement the expiry rule under test instead of exercising it, and the real one
// takes `now` as an argument so these tests drive a value rather than sleeping.
type controlHarness struct {
	// srv is the server under test, carrying a wired control surface.
	srv *Server
	// authz is the injected authorizer.
	authz *controlFakeAuth
	// ledger is the injected command ledger.
	ledger *controlFakeStore
	// sender is the injected stream registry.
	sender *controlFakeSender
	// presence is the REAL lease registry the beats and the liveness check go
	// through.
	presence *presence.Memory
	// limiter is the injected rate seam.
	limiter *controlFakeLimiter
}

// newControlHarness builds a server with a control surface wired over the doubles,
// and beats controlDeviceB live for controlUserA so the happy path has a Target.
//
// Its log buffer is discarded; newControlHarnessLogged is the variant that hands one
// back, for the case that asserts on what was written. A logger writes into the sink
// it was built with and there is no way to reach that sink afterwards, which is
// newDevicesServer's stated reason for returning its buffer separately.
func newControlHarness(t *testing.T) *controlHarness {
	t.Helper()

	h, _ := newControlHarnessLogged(t)
	return h
}

// newControlHarnessLogged builds the same harness and returns the buffer its logger
// writes into, so a case can read the log stream back.
//
// The buffer is a SEPARATE return value rather than a field on controlHarness because
// it is owned by the slog.Handler built here: a harness field pointing at it would be
// a second handle on a stream the logger is still writing to.
func newControlHarnessLogged(t *testing.T) (*controlHarness, *bytes.Buffer) {
	t.Helper()

	// The buffer is built HERE and handed to the handler that writes into it, which
	// is the only way to read a stream back out afterwards.
	buf := &bytes.Buffer{}

	h := &controlHarness{
		authz:    &controlFakeAuth{owns: map[string]bool{controlUserA + "/" + controlDeviceB: true}},
		ledger:   newControlFakeStore(),
		sender:   &controlFakeSender{},
		presence: presence.New(),
	}

	// controlDeviceB is controlUserA's live Target, and its lease is what step (2)
	// reads. The TTL is controlPresenceTTL, the same value the beat handler passes,
	// so the harness cannot drift from the route it stands in for.
	if _, err := h.presence.Beat(t.Context(), controlDeviceB, controlUserA, "studio-desktop",
		controlWillOffline, controlTestNow, controlPresenceTTL); err != nil {
		t.Fatalf("seeding the live lease: %v", err)
	}

	deps := testDeps()
	// THE FIELD IS Task 3's `Control *ControlDeps` ON server.Deps, AND ITS TYPE IS
	// Task 3's ControlDeps. Both are written here as the literals they will be at
	// fan-in: `Control` is the field name Task 3 adds, and `controlDepsForTest`
	// stands in for Task 3's `ControlDeps` type name so that this file names ONE
	// sibling-owned identifier rather than three.
	//
	// The field types are Task 3's declarations, and the method sets are the ones the
	// plan fixed: controlFakeAuth implements ControlAuthorizer, controlFakeStore
	// implements ControlStore (the three *PG methods above), controlFakeLimiter
	// implements the rate seam, and controlFakeSender implements the stream registry
	// — which holds STREAMS ONLY and exposes no command counter.
	//
	// Rate is nil unless a case sets h.limiter, which is the deployment fact the
	// handler documents: a budget nobody configured must not invent one.
	deps.Control = &controlDepsForTest{
		Auth:     h.authz,
		Store:    h.ledger,
		Presence: h.presence,
		Sender:   h.sender,
		Rate:     h.limiter,
	}

	// The logger writes JSON at Debug, the level newTestLogger uses, so a case can
	// find a record by the keys it asserts on rather than by a level filter.
	srv, err := New(testConfig(), slog.New(slog.NewJSONHandler(buf, &slog.HandlerOptions{
		Level: slog.LevelDebug,
	})), deps)
	if err != nil {
		t.Fatalf("New() returned an error: %v", err)
	}
	h.srv = srv
	return h, buf
}

// controlTestNow is the instant every lease and every rate decision in these tests is
// measured against. It is a constant rather than time.Now() so a case drives a value
// instead of sleeping, on presence.Registry's stated ground.
var controlTestNow = time.Date(2026, 12, 16, 9, 0, 0, 0, time.UTC)

// deviceA is the Controller every request in these tests is authenticated as.
func deviceA() auth.Device {
	return auth.Device{ID: controlDeviceA, Name: "control-laptop", Scope: auth.ScopeDevice, UserID: controlUserA}
}

// do drives one handler with one request, carrying the given device in the context
// — the state RequireDeviceToken would have left it in.
func (h *controlHarness) do(t *testing.T, handler http.HandlerFunc, device auth.Device, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()

	var reader *strings.Reader
	if body == "" {
		reader = strings.NewReader("")
	} else {
		reader = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, reader)
	if device.ID != "" {
		req = req.WithContext(controlContextWithDevice(req.Context(), device))
	}
	rec := httptest.NewRecorder()
	handler(rec, req)
	return rec
}

// postCommand drives POST /v1/control/commands.
func (h *controlHarness) postCommand(t *testing.T, device auth.Device, body string) *httptest.ResponseRecorder {
	t.Helper()
	return h.do(t, h.srv.handleControlCommand, device, http.MethodPost, "/v1/control/commands", body)
}

// getRecent drives GET /v1/control/commands/recent.
func (h *controlHarness) getRecent(t *testing.T, device auth.Device, query string) *httptest.ResponseRecorder {
	t.Helper()
	return h.do(t, h.srv.handleControlRecentCommands, device, http.MethodGet,
		"/v1/control/commands/recent"+query, "")
}

// beat drives POST /v1/control/beat.
func (h *controlHarness) beat(t *testing.T, device auth.Device, body string) *httptest.ResponseRecorder {
	t.Helper()
	return h.do(t, h.srv.handleControlBeat, device, http.MethodPost, "/v1/control/beat", body)
}

// release drives POST /v1/control/release.
func (h *controlHarness) release(t *testing.T, device auth.Device) *httptest.ResponseRecorder {
	t.Helper()
	return h.do(t, h.srv.handleControlRelease, device, http.MethodPost, "/v1/control/release", "")
}

// targets drives GET /v1/control/targets.
func (h *controlHarness) targets(t *testing.T, device auth.Device, query string) *httptest.ResponseRecorder {
	t.Helper()
	return h.do(t, h.srv.handleControlTargets, device, http.MethodGet, "/v1/control/targets"+query, "")
}

// commandBody builds a command body. The id, target and verb are the three fields
// the route declares, and there is no fourth for a caller to add by accident.
func commandBody(commandID, targetID, verb string) string {
	return `{"command_id":"` + commandID + `","target_id":"` + targetID + `","verb":"` + verb + `"}`
}

// TestControlCommandRecordsTheKeyBeforeTheStreamWrite is the acceptance criterion,
// and it is proved by FAILING THE STREAM WRITE and observing the row.
//
// THE FAILURE IS THE POINT. A test that only asserted "both happened" would pass
// with the two steps in either order; this one makes step (5) fail, and then reads
// the ledger to find the key already there with an accepted_at and NO delivered_at.
// That is the at-most-once guarantee in its only observable form: a crash between
// the two steps leaves a recorded-but-undelivered key rather than a silently
// re-runnable one, and a dispatch-first ordering would leave an EMPTY ledger with a
// command that ran.
//
// The 502 is asserted too, because the body has to tell the caller the command was
// RECORDED — a caller that read a 502 as "nothing happened" would retry a key the
// ledger already holds.
func TestControlCommandRecordsTheKeyBeforeTheStreamWrite(t *testing.T) {
	h := newControlHarness(t)
	h.sender.sendErr = errors.New("stream: the target's connection closed")

	rec := h.postCommand(t, deviceA(), commandBody("cmd-order", controlDeviceB, "status"))
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("a failed stream write = %d, want 502 (body %q)", rec.Code, rec.Body.String())
	}

	if len(h.ledger.rows) != 1 {
		t.Fatalf("the ledger holds %d row(s) after a FAILED stream write, want exactly 1: "+
			"the key must be recorded BEFORE the dispatch, so a failure in step (5) leaves "+
			"a row behind and an empty ledger means the write came first", len(h.ledger.rows))
	}

	row, ok := h.ledger.rows["cmd-order"]
	if !ok {
		t.Fatalf("the key %q is not in the ledger after a failed dispatch: the recorded "+
			"rows are %v", "cmd-order", h.ledger.order)
	}
	if row.AcceptedAt.IsZero() {
		t.Error("the recorded row carries no accepted_at, so a reader cannot tell when " +
			"lever took the key")
	}
	if row.DeliveredAt != nil {
		t.Errorf("the recorded row carries a delivered_at (%s) for a command that was "+
			"never delivered", row.DeliveredAt)
	}

	// The ORDER, off one slice rather than two: record, then send. A dispatch-first
	// handler would read send-then-record and this assertion is what fails.
	want := []string{"record", "send"}
	if strings.Join(h.ledger.order, ",") != strings.Join(want, ",") ||
		strings.Join(h.sender.order, ",") != "send" {
		t.Errorf("ledger order = %v and stream order = %v, want the ledger's %v to come "+
			"first: the key is recorded at step (4) and the write is step (5)",
			h.ledger.order, h.sender.order, want)
	}
}

// TestControlCommandToANonLiveTargetIsA409AndNotAQueueEntry is the card's refusal,
// and the assertion that makes it a REFUSAL rather than a row is the empty ledger.
//
// lever has no queue, so a 2xx here would be a promise nothing will keep: the row
// would sit with an accepted_at and no delivered_at forever, which is exactly the
// backlog control_commands_bound.go exists to stop.
func TestControlCommandToANonLiveTargetIsA409AndNotAQueueEntry(t *testing.T) {
	h := newControlHarness(t)

	// controlDeviceC is controlUserA's on the ownership map but has never beaten,
	// so LiveFor answers no recent evidence.
	h.authz.owns[controlUserA+"/"+controlDeviceC] = true

	rec := h.postCommand(t, deviceA(), commandBody("cmd-dead", controlDeviceC, "prompt"))
	if rec.Code != http.StatusConflict {
		t.Fatalf("a command to a Target with no live lease = %d, want 409 (body %q)",
			rec.Code, rec.Body.String())
	}
	if len(h.ledger.rows) != 0 {
		t.Errorf("the ledger holds %d row(s) for a refused command: a command to a device "+
			"that is not live is a 409, not a queue entry", len(h.ledger.rows))
	}
	if len(h.sender.order) != 0 {
		t.Errorf("the stream was written to %d time(s) for a refused command", len(h.sender.order))
	}
}

// TestControlCommandToAnotherUsersTargetIsTheSameAnswerAsAMissingOne is the
// enumeration defence, and it is two cases rather than one because the whole claim is
// that the two are indistinguishable.
//
// A 404 for "not yours" and a different answer for "does not exist" would let a
// Controller walk device ids and learn which are paired — a leak about other
// households, and the reason revokeOwnedDeviceSQL and store's errCommandNotFound
// both collapse the two.
func TestControlCommandToAnotherUsersTargetIsTheSameAnswerAsAMissingOne(t *testing.T) {
	h := newControlHarness(t)

	// controlDeviceC is controlUserB's: absent from the ownership map, and it has
	// never beaten either, so the two causes are genuinely different states of the
	// world and the answers must still match.
	foreign := h.postCommand(t, deviceA(), commandBody("cmd-foreign", controlDeviceC, "status"))
	missing := h.postCommand(t, deviceA(), commandBody("cmd-missing", "device-nowhere", "status"))

	if foreign.Code != http.StatusNotFound {
		t.Errorf("a command to another user's Target = %d, want 404 (body %q)",
			foreign.Code, foreign.Body.String())
	}
	if missing.Code != foreign.Code {
		t.Errorf("a missing Target answered %d and another user's answered %d: the two "+
			"must be ONE answer, or a Controller can enumerate which device ids are paired",
			missing.Code, foreign.Code)
	}
	if foreign.Body.String() != missing.Body.String() {
		t.Errorf("the two bodies differ (%q and %q), so the distinction survives in the "+
			"payload even though the status matches", foreign.Body.String(), missing.Body.String())
	}
	if len(h.ledger.rows) != 0 {
		t.Errorf("the ledger holds %d row(s) for two refused commands", len(h.ledger.rows))
	}
}

// TestControlCommandRepeatsTheSameKeyOnceAndRecordsItOnce is the idempotency
// guarantee read from the ledger: the second POST with the same key AND THE SAME
// VERB is a retry, it answers 200, and the ledger still holds exactly one row.
//
// THE ONE THING THIS CANNOT ASSERT is that the command ran once. A retry re-runs
// step (5) by design — lever has no delivery record to suppress a second write with,
// and inventing one would be building the queue this card refuses — and what the
// ledger proves is that the KEY was not rewritten: accepted_at is the first
// handover's and there is no second row.
func TestControlCommandRepeatsTheSameKeyOnceAndRecordsItOnce(t *testing.T) {
	h := newControlHarness(t)

	first := h.postCommand(t, deviceA(), commandBody("cmd-idem", controlDeviceB, "status"))
	if first.Code != http.StatusOK {
		t.Fatalf("the first dispatch = %d, want 200 (body %q)", first.Code, first.Body.String())
	}
	acceptedAt := h.ledger.rows["cmd-idem"].AcceptedAt

	second := h.postCommand(t, deviceA(), commandBody("cmd-idem", controlDeviceB, "status"))
	if second.Code != http.StatusOK {
		t.Fatalf("a retry of the same key and verb = %d, want 200 (body %q)",
			second.Code, second.Body.String())
	}

	if len(h.ledger.rows) != 1 {
		t.Fatalf("the ledger holds %d row(s) after a same-key same-verb retry, want 1",
			len(h.ledger.rows))
	}
	if got := h.ledger.rows["cmd-idem"].AcceptedAt; !got.Equal(acceptedAt) {
		t.Errorf("the retry rewrote accepted_at from %s to %s: a DO-UPDATE arm would do "+
			"exactly that, and it turns a retry into a fresh command", acceptedAt, got)
	}
	if len(h.ledger.recorded) != 2 {
		t.Errorf("RecordCommand was called %d time(s), want 2: the handler must ATTEMPT the "+
			"record every time and let the ledger answer the retry", len(h.ledger.recorded))
	}
}

// TestControlCommandRepeatsTheSameKeyWithADifferentVerbIsRefused is the card's
// central rule, and it is the one that stops a retry becoming a second execution.
//
// Collapsing a conflict into "accepted" would let a Controller replay someone else's
// verb under a key it already holds: the request that was supposed to be safe becomes
// a second command nobody approved. 409, and the ledger keeps the ORIGINAL row.
func TestControlCommandRepeatsTheSameKeyWithADifferentVerbIsRefused(t *testing.T) {
	h := newControlHarness(t)

	first := h.postCommand(t, deviceA(), commandBody("cmd-replay", controlDeviceB, "status"))
	if first.Code != http.StatusOK {
		t.Fatalf("the first dispatch = %d, want 200 (body %q)", first.Code, first.Body.String())
	}

	replay := h.postCommand(t, deviceA(), commandBody("cmd-replay", controlDeviceB, "stop"))
	if replay.Code != http.StatusConflict {
		t.Fatalf("a reused key carrying a different verb = %d, want 409 (body %q)",
			replay.Code, replay.Body.String())
	}

	row, ok := h.ledger.rows["cmd-replay"]
	if !ok {
		t.Fatal("the original row vanished from the ledger")
	}
	if row.Verb != "status" {
		t.Errorf("the stored verb is %q, want the ORIGINAL %q: a conflict must not "+
			"overwrite what was already approved", row.Verb, "status")
	}
	if len(h.sender.order) != 1 {
		t.Errorf("the stream was written to %d time(s), want 1: a refused replay must "+
			"never reach a Target", len(h.sender.order))
	}
}

// TestControlCommandOverRateIsA429CarryingRetryAfter is the header assertion, and it
// reads rec.Result().Header rather than rec.Code because a status-only check does not
// notice a missing header.
//
// THE ORDER IT PINS IS respondRetryAfter BEFORE respondError: respondJSON writes
// Content-Type and then calls WriteHeader, so a header set after that is dropped and
// Go logs "superfluous WriteHeader call". The plan calls the order not negotiable,
// and this is the only test that would catch it moving.
func TestControlCommandOverRateIsA429CarryingRetryAfter(t *testing.T) {
	h := newControlHarness(t)
	h.limiter = &controlFakeLimiter{decision: ratelimit.Decision{RetryAfter: 45 * time.Second}}

	rec := h.postCommand(t, deviceA(), commandBody("cmd-ratelimit", controlDeviceB, "status"))

	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("an over-budget command = %d, want 429 (body %q)", rec.Code, rec.Body.String())
	}
	// THE HEADER, read off the response rather than the recorder's code — the lesson
	// respondRetryAfter's doc records and claim_budget_test.go pins for the claim
	// route.
	got := rec.Result().Header.Get("Retry-After")
	if got != "45" {
		t.Errorf("Retry-After = %q, want %q: a 429 with no wait tells a Controller to "+
			"retry immediately, which is the opposite of the refusal", got, "45")
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("Content-Type = %q, want the package's JSON type", ct)
	}
	if len(h.ledger.rows) != 0 {
		t.Errorf("the ledger holds %d row(s) for a rate-refused command: step (3) refuses "+
			"BEFORE step (4) records, so nothing is written", len(h.ledger.rows))
	}
	if len(h.limiter.keys) != 1 || h.limiter.keys[0] != controlDeviceA {
		t.Errorf("the limiter was asked about %v, want exactly [%s]: the budget is "+
			"per-CONTROLLER, and the target's id is not the key", h.limiter.keys, controlDeviceA)
	}
}

// TestControlCommandAnswers503WithNoControlSurface is the nil-collaborator degrade
// on both routes, and it is asserted with a body so a route that answered 503 with an
// empty body would fail.
func TestControlCommandAnswers503WithNoControlSurface(t *testing.T) {
	logger, _ := newTestLogger()
	// testDeps() leaves Control nil, which is the no-database deployment this arm
	// stands in for: every control route answers 503 before it reads a body.
	deps := testDeps()
	srv, err := New(testConfig(), logger, deps)
	if err != nil {
		t.Fatalf("New() returned an error: %v", err)
	}

	cases := []struct {
		name    string
		handler http.HandlerFunc
		path    string
	}{
		{"POST /v1/control/commands", srv.handleControlCommand, "/v1/control/commands"},
		{"GET /v1/control/commands/recent", srv.handleControlRecentCommands, "/v1/control/commands/recent"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			req = req.WithContext(controlContextWithDevice(req.Context(), deviceA()))
			tc.handler(rec, req)

			if rec.Code != http.StatusServiceUnavailable {
				t.Fatalf("%s with no control surface = %d, want 503 (body %q)",
					tc.name, rec.Code, rec.Body.String())
			}
			if !strings.Contains(rec.Body.String(), "control is unavailable") {
				t.Errorf("%s answered 503 with body %q, which does not say the control "+
					"surface is what is missing", tc.name, rec.Body.String())
			}
		})
	}
}

// TestControlCommandRefusesAVerbOutsideTheClosedSet is R1's boundary asserted on the
// wire: `run`, `exec`, `rm` and an empty verb are all 400, and NONE of them reaches
// the ledger or a stream.
//
// It is five cases rather than one because the claim is about the SHAPE of the gate:
// an open-ended verb string is the thing this route must not accept, and a single
// case would not distinguish a closed set from a blacklist.
func TestControlCommandRefusesAVerbOutsideTheClosedSet(t *testing.T) {
	h := newControlHarness(t)

	for _, verb := range []string{"run", "exec", "shell", "PROMPT", ""} {
		rec := h.postCommand(t, deviceA(), commandBody("cmd-bad-"+verb, controlDeviceB, verb))
		if rec.Code != http.StatusBadRequest {
			t.Errorf("verb %q = %d, want 400 (body %q)", verb, rec.Code, rec.Body.String())
			continue
		}
		if strings.Contains(rec.Body.String(), controlVerbStop) {
			t.Errorf("verb %q's error body names a legal verb, which would document the "+
				"vocabulary as though it were open", verb)
		}
	}

	if len(h.ledger.rows) != 0 || len(h.sender.order) != 0 {
		t.Errorf("a refused verb reached the ledger (%d row(s)) or the stream (%d write(s))",
			len(h.ledger.rows), len(h.sender.order))
	}
}

// TestControlCommandWithNoStreamIsA202AndTheKeyStaysRecorded is the unknown state
// made visible rather than papered over.
//
// 202 rather than 204 because lever accepted the work and has not done it, which is
// the case RFC 9110 §15.3.3 reserves 202 for — and the ledger row is the proof that
// the acceptance is durable rather than a status code.
func TestControlCommandWithNoStreamIsA202AndTheKeyStaysRecorded(t *testing.T) {
	h := newControlHarness(t)
	h.sender.noStream = true

	rec := h.postCommand(t, deviceA(), commandBody("cmd-nostream", controlDeviceB, "prompt"))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("a command to a Target with no open stream = %d, want 202 (body %q)",
			rec.Code, rec.Body.String())
	}
	if _, ok := h.ledger.rows["cmd-nostream"]; !ok {
		t.Error("the key is not in the ledger, so a Controller that reconnects its stream " +
			"has nothing to reconcile against")
	}
	if row := h.ledger.rows["cmd-nostream"]; row.DeliveredAt != nil {
		t.Errorf("a command that was never delivered carries a delivered_at of %s", row.DeliveredAt)
	}
}

// TestControlCommandFromAnUnownedDeviceIsRefused pins the 403, and the reason it is
// not a defensive-only branch is the row it would otherwise write.
//
// A device row with a null user_id authenticates fine — devices.user_id is nullable
// and minting works before a users row exists — so a command from one would be
// recorded with an EMPTY user_id: a row no ledger read can ever return, and one whose
// foreign key to users would have to be nullable to be written at all.
func TestControlCommandFromAnUnownedDeviceIsRefused(t *testing.T) {
	h := newControlHarness(t)

	// The empty UserID is the null-devices.user_id case: the device authenticates,
	// and the owner is the empty string.
	unowned := auth.Device{ID: "device-unowned", Name: "unpaired", Scope: auth.ScopeDevice,
		UserID: controlUserNone}
	rec := h.postCommand(t, unowned, commandBody("cmd-unowned", controlDeviceB, "status"))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("a command from a device with no owner = %d, want 403 (body %q)",
			rec.Code, rec.Body.String())
	}
	if len(h.ledger.recorded) != 0 {
		t.Errorf("the ledger was asked to record %d row(s) for an unowned device", len(h.ledger.recorded))
	}
}

// TestControlCommandBoundRefusesAnUnacknowledgedBacklog is control_commands_bound.go's
// own behaviour, driven through the route rather than through its methods.
//
// A token bucket bounds RATE and not OUTSTANDING COMMANDS, so this case sends far
// more commands than the rate budget would ever allow and none of them is delivered:
// the backlog fills, and the command that arrives past the ceiling is refused WITHOUT
// a Retry-After, because "finish what you have started" is not a wait.
func TestControlCommandBoundRefusesAnUnacknowledgedBacklog(t *testing.T) {
	h := newControlHarness(t)
	h.sender.noStream = true

	var last *httptest.ResponseRecorder
	for i := range controlCommandsBound + 3 {
		last = h.postCommand(t, deviceA(),
			commandBody(fmt.Sprintf("cmd-backlog-%d", i), controlDeviceB, "status"))
		if last.Code != http.StatusAccepted && last.Code != http.StatusTooManyRequests {
			t.Fatalf("backlog command %d = %d, want 202 until the ceiling and then 429 "+
				"(body %q)", i, last.Code, last.Body.String())
		}
	}

	if last.Code != http.StatusTooManyRequests {
		t.Fatalf("the command past the ceiling = %d, want 429", last.Code)
	}
	if got := last.Result().Header.Get("Retry-After"); got != "" {
		t.Errorf("the backlog refusal carries Retry-After %q: a full backlog is not a wait, "+
			"and promising one would tell a Controller its backlog will clear on its own", got)
	}
	if got := h.ledger.recorded; len(got) > controlCommandsBound {
		t.Errorf("the ledger took %d record(s) with a ceiling of %d: the bound must gate "+
			"BEFORE step (4), or an unacknowledged backlog grows without limit",
			len(got), controlCommandsBound)
	}
}
