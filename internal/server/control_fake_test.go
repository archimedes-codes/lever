// The test doubles, the fixtures and the ROUTER-DRIVEN harness behind the control-command and
// control-presence tests.
//
// WHY THIS FILE EXISTS AT ALL. Four things a control test has to choose are all statuses the
// handler answers, and none of them is reachable through store.NewDisabled(), which answers
// ErrDisabled for every statement:
//
//   - an AUTHORISER that answers a question about ONE target for ONE owner, and whose miss is
//     literally the same answer for "not yours" and "not found" — the enumeration defence is a
//     property of the double as much as of the handler;
//   - a LEDGER that mirrors store.RecordCommand's conflict rule, so "accepted once and recorded
//     once" and "refused as a replay" are two cases driven through one double, and so the ORDER
//     of the six steps is readable off one slice;
//   - a RATE seam that answers one fixed Decision, because a fake that modelled a real bucket
//     would spend the test's time refilling tokens instead of asserting the header;
//   - a VERIFIER that can put a device in the context WITH an owner, because the owner is what
//     the ownership check is keyed on.
//
// WHAT IS NOT HERE IS THE HARNESS, and the split is AGENTS.md's rule rather than a matter of
// taste: the doubles are ONE subject and the router-driven harness that wires them is another.
// control_fake_test.go holds the doubles and the fixtures; control_harness_test.go holds the
// harness; handlers_control_commands_test.go and handlers_control_presence_test.go hold the
// cases. A double is shared across all three, which is the reason the doubles live in a file of
// their own at all.
package server

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/archimedes-codes/lever/internal/auth"
	"github.com/archimedes-codes/lever/internal/ratelimit"
	"github.com/archimedes-codes/lever/internal/store"
)

// The control-command fixtures. Every token carries the "lever_dev_" prefix so none can be
// mistaken for a pairing code, and none is a real credential: they are accepted by a verifier
// that lives only in this package's tests.
const (
	// controlTestToken is the authenticated Controller.
	controlTestToken = "lever_dev_control-command"
	// controlUnownedToken is an authenticated device with NO owner, which is the
	// only state that constructs the 403 arm.
	controlUnownedToken = "lever_dev_control-command-unowned"

	// controlCommandsPath is the dispatch route.
	controlCommandsPath = "/v1/control/commands"
	// controlRecentCommandsPath is the audit route.
	controlRecentCommandsPath = "/v1/control/commands/recent"
	// controlBeatPath is the lease route the presence cases drive.
	controlBeatPath = "/v1/control/beat"
	// controlReleasePath is the goodbye route.
	controlReleasePath = "/v1/control/release"
	// controlTargetsPath is the relist route.
	controlTargetsPath = "/v1/control/targets"
)

// The three users the control tests drive.
//
// controlUserA is the owner every happy-path request acts as. controlUserB is a second owner
// whose devices must be unreachable from a controlUserA request, and controlUserNone is the
// empty owner the unowned-device arm is pinned with — a device row with a null user_id
// authenticates fine, and a command from it would otherwise be recorded with an empty user_id.
const (
	controlUserA    = "user-a"
	controlUserB    = "user-b"
	controlUserNone = ""
)

// The devices. controlDeviceA is the Controller every request is authenticated as;
// controlDeviceB is controlUserA's Target; controlDeviceC belongs to controlUserB and is the
// one a controlUserA request must never reach.
const (
	controlDeviceA = "device-a"
	controlDeviceB = "device-b"
	controlDeviceC = "device-c"
)

// controlDeviceLiveOwned is controlUserA's second Target, seeded with a lease that has already
// expired by the time the relist reads it.
const controlDeviceLiveOwned = "device-stale-tablet"

// The two fixture lease TTLs, and both are chosen against the WALL CLOCK rather than against
// any named instant.
//
// THE RULE, stated once here because it is the rule these tests broke on. A lease seeded
// against a NAMED INSTANT is expired by the time the handlers read it — they all read
// time.Now(), because presence.Registry takes `now` as an argument and the route has to supply
// one — so a named instant cannot be the clock a SEEDED LEASE is measured against. The
// harness's live lease and the relist case's expired one are therefore both beaten against
// time.Now(), and these two TTLs are what make the liveness true at whichever clock is read:
// an hour is unambiguously live and a second is unambiguously expired at any instant a test
// runs, so neither case depends on which of the two a handler read.
//
// WHY THERE IS NO NAMED-INSTANT FIXTURE BESIDE THEM. presence.Registry takes `now` as an
// argument precisely so a case CAN drive a value instead of sleeping, and a case whose subject
// is the registry's ARITHMETIC should still do that — a fixed instant drives exact arithmetic
// with no tolerance. A case whose subject is LIVE OR EXPIRED must not, because the read is a
// wall clock. This tree has a named-instant knob here and nothing read it, and a knob no case
// turns on is dead code with a doc comment — deleted_sweeper.go's rule — so the case that
// wants one should pass time.Now().Add(-ttl) or the instant Beat returned, the way
// TestControlTargetsReturnsOnlyLiveLeasesOwnedByTheCaller does.
const (
	// controlTestSeedTTL is the harness Target's lease: live by construction.
	controlTestSeedTTL = time.Hour
	// controlTestStaleTTL is the second Target's lease: gone by construction, which
	// is how the relist case proves an expired lease is not evidence without
	// sleeping for it.
	controlTestStaleTTL = time.Second
)

// controlFakeAuth is the injected ControlAuthorizer.
//
// IT RECORDS THE PAIRS IT WAS ASKED ABOUT, which is how a test proves the ownership check was
// scoped to the CONTEXT's owner rather than to a body field: a handler that passed the device id
// would still ask a real question and still get a miss, which is the trap
// TestNotificationLooksTheOwnerUpAndNotTheDevice names for the notification route's lookup.
type controlFakeAuth struct {
	// mu guards everything below it, and the reason is that the -race pin drives the
	// route from eight goroutines at once: a recording double is written by every
	// request that reaches it, and `asks` is read back by a case AFTER the requests
	// have finished. One mutex over a map and a slice is the cheap way to be certain
	// rather than the expensive way to be wrong.
	mu sync.Mutex
	// owns maps "userID/targetID" to the answer. An absent key is a miss, so "not
	// yours" and "not found" are literally the same answer and the double cannot
	// break the collapse the handler is asserting.
	owns map[string]bool
	// err, when set, is returned for every call, which is the fail-closed arm's
	// fixture: an authorizer that could not be asked must answer NO.
	err error
	// asks records every (userID, targetID) pair in order.
	asks []string
}

// OwnsTarget implements ControlAuthorizer.
func (f *controlFakeAuth) OwnsTarget(_ context.Context, userID, targetID string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.asks = append(f.asks, userID+"/"+targetID)
	if f.err != nil {
		return false, f.err
	}
	return f.owns[userID+"/"+targetID], nil
}

// ownTarget records that userID may claim targetID.
//
// IT IS A METHOD AND NOT A MAP WRITE FROM A CASE, because the map is guarded: a case that
// widened the ownership table while another goroutine was reading it would be a data race the
// -race gate is there to catch.
func (f *controlFakeAuth) ownTarget(userID, targetID string) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.owns[userID+"/"+targetID] = true
}

// askedAbout returns the (userID, targetID) pairs OwnsTarget was asked about, in order.
func (f *controlFakeAuth) askedAbout() []string {
	f.mu.Lock()
	defer f.mu.Unlock()

	return append([]string(nil), f.asks...)
}

// RecheckTarget implements ControlAuthorizer. It answers as OwnsTarget does: the re-check is
// the held-stream's timer's job and no handler on these routes calls it.
func (f *controlFakeAuth) RecheckTarget(ctx context.Context, userID, targetID string) (bool, error) {
	return f.OwnsTarget(ctx, userID, targetID)
}

// controlFakeStore is the injected ControlStore.
//
// IT MIRRORS store.RecordCommand's CONFLICT RULE, AND THE REASON IS THE TEST RATHER THAN A
// SHORTCUT. The handler maps store.ErrCommandConflict to a 409 and store.ErrDisabled to a 503,
// and neither arm is reachable through a poolless *store.PG in a way that also exercises the
// six-step ORDER.
//
// THE HANDLER DOES NOT REIMPLEMENT THAT RULE, and this fake existing is not evidence that it
// does: the handler calls RecordCommand and maps its error, which is the division the store's
// header states.
type controlFakeStore struct {
	// mu guards everything below it, on controlFakeAuth's stated ground: the -race pin
	// drives the route concurrently and a recording ledger is written by every request
	// that reaches it.
	mu sync.Mutex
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
	// asks is every limit RecentCommandsForUser was called with, in order.
	//
	// IT RECORDS THE ARGUMENT AND NOT ONLY THE CALL, because the clamp is the claim: a
	// handler that clamped the number it ECHOED and passed the raw one to the store would
	// answer every other assertion in the package correctly. The read's own result cannot
	// show it either — with one row in the ledger a limit of 99999 and of 500 return the
	// same list — so the argument is the only place the clamp is observable.
	asks []int
}

// newControlFakeStore builds an empty ledger.
func newControlFakeStore() *controlFakeStore {
	return &controlFakeStore{rows: map[string]store.CommandRow{}}
}

// recentAsks returns every limit RecentCommandsForUser was called with, in order.
func (f *controlFakeStore) recentAsks() []int {
	f.mu.Lock()
	defer f.mu.Unlock()

	return slices.Clone(f.asks)
}

// RecordCommand implements ControlStore.
func (f *controlFakeStore) RecordCommand(_ context.Context, in store.CommandIn) (store.CommandRow, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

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

// MarkCommandDelivered implements ControlStore.
func (f *controlFakeStore) MarkCommandDelivered(_ context.Context, userID, commandID string, _ time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.order = append(f.order, "mark-delivered")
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

// RecentCommandsForUser implements ControlStore.
func (f *controlFakeStore) RecentCommandsForUser(_ context.Context, userID string, limit int) ([]store.CommandRow, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.order = append(f.order, "recent")
	f.asks = append(f.asks, limit)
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

// controlFakeLimiter is the injected rate seam.
//
// ONE FIXED DECISION, which is all the route needs: the handler renders Decision.RetryAfter or
// it refuses, and a fake that modelled a real bucket would spend the test's time refilling
// tokens instead of asserting the header.
type controlFakeLimiter struct {
	// mu guards the two fields below it, on controlFakeAuth's stated ground.
	mu sync.Mutex
	// decision is what every Allow answers.
	decision ratelimit.Decision
	// err, when set, is returned instead of the decision.
	err error
	// keys records what the handler asked about, which is how a test proves the key
	// is the CONTROLLER's device id and not the target's.
	keys []string
}

// askedAbout returns the keys the limiter was asked about, in order.
func (f *controlFakeLimiter) askedAbout() []string {
	f.mu.Lock()
	defer f.mu.Unlock()

	return append([]string(nil), f.keys...)
}

// Allow implements controlCommandRateLimiter.
func (f *controlFakeLimiter) Allow(_ context.Context, key string, _ time.Time) (ratelimit.Decision, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.keys = append(f.keys, key)
	if f.err != nil {
		return ratelimit.Decision{}, f.err
	}
	return f.decision, nil
}

// controlVerifier authenticates the control fixtures.
//
// EVERY Device CARRIES A SCOPE, and that field is load-bearing: RequireDeviceToken compares the
// route's requirement against Device.Scope, so a Device with an empty Scope answers 403 and no
// handler in this package would ever run.
//
// IT IS A NEW VERIFIER AND NOT A REUSE of handlers_control_stream_test.go's controlVerifier,
// whose doc forbids widening it: that file's fixtures are one device wearing two hats
// (Controller AND Target), and this file needs the Controller and its Target to be two different
// devices, which is the only way the ownership check has something to say.
type controlVerifier struct{}

// VerifyDeviceToken implements auth.TokenVerifier for the control-command fixtures.
func (*controlVerifier) VerifyDeviceToken(_ context.Context, token string) (auth.Device, error) {
	switch token {
	case controlTestToken:
		return deviceA(), nil
	case controlUnownedToken:
		return auth.Device{ID: "device-unowned", Name: "unpaired", Scope: auth.ScopeDevice}, nil
	default:
		return auth.Device{}, auth.ErrInvalidToken
	}
}

// deviceA is the Controller every request in these tests is authenticated as.
func deviceA() auth.Device {
	return auth.Device{ID: controlDeviceA, Name: "control-laptop", Scope: auth.ScopeDevice, UserID: controlUserA}
}

// controlTargetDeviceID is the device the presence cases beat as, which is controlDeviceA — the
// same device the command cases authenticate as. One Controller per harness keeps the two files
// reading the same world, and a case that reads the registry directly cannot drift from the
// device the request authenticated as.
const controlTargetDeviceID = controlDeviceA
