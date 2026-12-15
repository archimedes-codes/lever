// Package server — the per-controller bound on commands recorded but not delivered.
//
// WHY THIS FILE EXISTS AT ALL, and it is a decision this card took rather than left
// to the executor: a token bucket bounds RATE, not OUTSTANDING COMMANDS. The two are
// different bounds and neither implies the other. A Controller that sends four
// commands a second against a burst of ten and an interval of two minutes spends its
// budget in two and a half seconds, and then every command it records for the next
// ninety seconds is a row in control_commands with an accepted_at and NO
// delivered_at — a backlog the rate limiter cannot see, because the limiter's whole
// subject is how often, not how many are still open.
//
// The research named both halves: "a token bucket bounds *rate*, not *outstanding
// commands* — that is an ack-tracking field, ~20 lines of stdlib". This is the
// ack-tracking field, and the ~20 lines are the count below plus the mutex.
//
// IT IS NOT THE RATE LIMITER'S JOB AND THE RATE LIMITER IS NOT ITS OWN BUDGET.
// ratelimit.Limiter (or whatever collaborator Task 7 wires) answers "may this
// controller spend another unit right now" and hands back a Decision; this counts
// "how many of this controller's commands are still open" and refuses when that is
// at the ceiling. The ceiling is a CONSTANT here rather than a LEVER_ variable
// because nothing branches on its value; a knob is only worth shipping when a
// decision reads it, which is the ground LEVER_PRESENCE_TTL does NOT have — that one
// reaches presence.Registry.Beat on every beat, so it is a key, while a bound nobody
// consults is a constant.
//
// IT IS NOT AN OUTBOX. Nothing here retries, queues or replays: the ledger is not a
// queue (internal/store/store_control.go's header, twice), and an unacknowledged
// command is UNKNOWN rather than pending. What this bound makes impossible is an
// unbounded backlog of unknowns, which is the failure mode where a Controller's
// crash loop leaves a table growing behind a Target that stopped reading its stream.
//
// WHERE IT IS GATED, and the order is the card's acceptance criterion: BEFORE
// ControlStore.RecordCommand. Step (4) of the six-step order records the key; this
// gates what is allowed to reach step (4), so a controller whose backlog is full
// cannot add a row to it. Gating after the record would mean the bound refused the
// dispatch and left the row behind — the exact shape this file exists to prevent,
// one step later.
//
// THE KEY IS THE CONTROLLER, NOT THE TARGET AND NOT THE USER. A Controller is a
// device and its authority is bounded by its connection; a Target that stops reading
// must not be able to stop its owner's other Controllers from dispatching, and one
// Controller must not be able to fill another's backlog. Per-controller is the only
// key under which the bound measures the thing it names.
package server

import "sync"

// controlCommandsBound is how many commands ONE controller may hold recorded but
// not delivered: 32.
//
// The derivation is the ledger's own shape rather than a tuned number. A row is
// released the moment the Target's stream takes the command, so a healthy backlog is
// ZERO and a busy one is a handful; 32 is therefore already more than a Controller
// can justify asking for at once, and it is small enough that a Controller in a
// crash loop cannot grow the table by more than 32 rows per controller before lever
// starts refusing it. A reader who wants it larger should want a reason tied to a
// measured stream latency, not to a rounder number.
const controlCommandsBound = 32

// controlCommandBound holds one outstanding count per controller device.
//
// A MAP BEHIND A MUTEX and nothing else — no sweeper, no eviction, no clock. The
// absence of eviction is the one property worth reading twice, because
// internal/ratelimit evicts idle keys and a reader will look for the same thing
// here. It is not needed, and the reason is the count's shape: an entry is released
// by the delivery that acknowledged its command, so the set is bounded by the
// number of CONTROLLERS that have ever dispatched rather than by the number of
// requests they have made, and an idle controller's entry is 0 rather than a
// bucket. An eviction pass would be a second place the count could be wrong, for a
// set that is already bounded by hardware — one paired device per human, which is
// the same argument ADR 0012 makes for a per-device re-check over a global epoch.
//
// THE ZERO VALUE IS USABLE, which is why no constructor is declared next to it: the
// map is created by controlAcquire on first touch, so a caller that never touches a
// controller never allocates. The same laziness the claim budget's per-address map
// gets from ratelimit.Memory's entry creation, arrived at independently.
type controlCommandBound struct {
	mu          sync.Mutex
	outstanding map[string]int
}

// controlAcquire claims one slot for controllerID and reports whether it got one.
//
// IT SPENDS THE SLOT AND DOES NOT RELEASE IT. The caller owns the release, and
// handleControlCommand's step (4) says exactly when the release is allowed — which is
// the whole hazard of this type, so the acquire and the release are two methods
// rather than one with a boolean, and the handler's `defer` is what makes the release
// unreachable to forget.
//
// The bool is false when the controller is already at controlCommandsBound, and
// that is the ONLY reason it is false: a cancelled context, a clock and a config are
// all absent from this method on purpose, because a bound that could fail for a
// reason other than "your backlog is full" would make the refusal ambiguous.
//
// IT RETURNS THE BOOL AND NOTHING ELSE. An earlier signature also returned the number
// of slots still free, and no caller ever read it: the refusal is a refusal, and a
// remaining count would have been a second answer to a question the route does not ask.
// Dropping it is what made the linter's unparam pass clean, and the count it computed
// was derivable from controlCommandsBound and this method's own map anyway.
func (b *controlCommandBound) controlAcquire(controllerID string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.outstanding == nil {
		b.outstanding = make(map[string]int)
	}
	if b.outstanding[controllerID] >= controlCommandsBound {
		return false
	}
	b.outstanding[controllerID]++
	return true
}

// controlDrain gives back every slot controllerID holds.
//
// IT EXISTS BECAUSE THE BOUND IS A PROCESS-WIDE VALUE AND A TEST THAT FILLS IT MUST BE
// ABLE TO EMPTY IT. The production release is the handler's own — one slot per request, on
// every path out — and a test that drove thirty requests through a wedged Target would leave
// the counter full for every test that ran after it. Draining is the direction that cannot
// fail open: releasing a controller that holds nothing decrements nothing, the same floor
// controlRelease has.
//
// IT IS NOT ON THE PRODUCTION PATH AND NOTHING IN internal/server calls it; the unexported
// name is the evidence, and the only caller is the test harness's reset.
func (b *controlCommandBound) controlDrain(controllerID string) {
	b.mu.Lock()
	defer b.mu.Unlock()

	delete(b.outstanding, controllerID)
}

// controlRelease gives back one slot for controllerID.
//
// IT REFUSES TO GO NEGATIVE, AND THAT IS DELIBERATE: releasing a controller that
// holds no slot decrements nothing, because a count that could go negative would let
// a double-release buy backlog room the controller never earned. A second release
// for a command that was already delivered is the double-release this guards, and
// the ledger's own first-wins stamp (`AND delivered_at IS NULL`, which
// MarkCommandDelivered's doc names) means the second call matches no row anyway —
// so the two guards agree rather than disagree.
func (b *controlCommandBound) controlRelease(controllerID string) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.outstanding[controllerID] <= 0 {
		return
	}
	b.outstanding[controllerID]--
}
