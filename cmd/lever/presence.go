// The presence subject: the ONE registry both control surfaces read, the sweeper
// that expires its leases, and the authorizer that answers the two questions a
// control session must re-ask rather than answer once.
//
// WHY THIS IS A FILE OF ITS OWN. It is the plan's composition-root file for
// remote control, and it holds three subjects that meet at one value: a *presence.
// Memory built once in buildApp, handed to server.Deps.Control.Presence (the API
// side) and wrapped for web.WebsiteConfig.Presence (the website side), so the two
// cannot disagree about which registry is live — the pattern buildApp already uses
// for settings and for notifyQueue. sweeper_claim.go and sweepers.go are the
// in-tree precedent for one subject per file at the composition root, and this is
// the same rule pointed at a new one.
//
// WHY cmd/lever AND NOT internal/server OR internal/web. ARCHITECTURE.md: the
// dependency rule is one way, `internal/server` does not import `internal/web`,
// and internal/web imports internal/config and internal/oidc only. A registry
// both a page and a handler can hold therefore has to live in internal/presence —
// and the goroutine that sweeps it, the authorizer that reads devices, and the
// translation between presence.Lease and the website's view type all live in the
// ONE package that may name both sides.

package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/archimedes-codes/lever/internal/presence"
	"github.com/archimedes-codes/lever/internal/server"
	"github.com/archimedes-codes/lever/internal/store"
	"github.com/archimedes-codes/lever/internal/web"
)

// presenceRegistryAdapter is a *presence.Memory seen as web.PresenceReader, mapping
// presence.Lease onto web.Presence.
//
// IT EXISTS FOR THE REASON deviceListAdapter DOES: same fields, different types.
// presence.Lease has DeviceID, UserID, Name, ExpiresAt and Will; web.Presence has
// four of those five and no owner. Go will not accept one for the other
// structurally, and internal/web may not import internal/presence to make the
// types line up — it imports internal/config and internal/oidc only, which is the
// rule that leaves the website no path to the registry's own package. cmd/lever is
// the only package that may name both, so the mapping can only live here.
//
// THE FOURTH FIELD IS THE ONE THAT IS DROPPED, AND DROPPING IT IS THE POINT rather
// than an economy. A lease carries the OWNER's id so a lookup can be scoped; the
// website has already resolved the human from the session before it asks, so an
// owner id in web.Presence would be a value a template could render or a log line
// could copy. The mapping takes the four the page can show and leaves the fifth
// where the registry keeps it.
type presenceRegistryAdapter struct {
	// registry is the SAME *presence.Memory value Deps.Control.Presence holds. It is
	// a concrete pointer for the reason minterAdapter's is: presence.New is the sole
	// constructor and buildApp hands this one value to both consumers.
	registry *presence.Memory
}

// LiveForUser returns the human's Targets that are live right now, oldest evidence
// first out of the registry's Name-sorted order.
//
// THE `now` IS THIS ADAPTER'S AND NOT THE REGISTRY'S, and that is the one piece of
// judgement in the mapping worth naming. presence.Registry.Live takes `now` as an
// argument — every method does, so a test can drive a value instead of sleeping —
// and web.PresenceReader takes no such parameter, so the instant has to come from
// somewhere. It comes from here: time.Now() at the seam, which is the same instant
// the registry's own writers use and the same reading every other collaborator on
// the website's side makes of the clock. A reader who wants a different instant has
// to change this line, which is the reason the call is visible rather than buried
// in an argument default.
//
// NO ERROR PATH IS INVENTED. The only error the registry can return is a cancelled
// context (its ctx check), and it is wrapped rather than swallowed: an empty list
// would read as "no Target is reachable", which is a claim about the fleet rather
// than about a dead request.
func (a presenceRegistryAdapter) LiveForUser(ctx context.Context, userID string) ([]web.Presence, error) {
	leases, err := a.registry.Live(ctx, userID, time.Now())
	if err != nil {
		return nil, fmt.Errorf("lever: read presence for user: %w", err)
	}
	out := make([]web.Presence, 0, len(leases))
	for _, lease := range leases {
		out = append(out, web.Presence{
			DeviceID:  lease.DeviceID,
			Name:      lease.Name,
			ExpiresAt: lease.ExpiresAt,
			Will:      lease.Will,
		})
	}
	return out, nil
}

// Compile-time pin: the adapter really is the seam internal/web declares. A rename
// on either side fails HERE, at the composition root, rather than at a seam.
var _ web.PresenceReader = presenceRegistryAdapter{}

// runPresenceSweeper owns the presence sweeper for as long as ctx lives, in exactly
// the shape runSweeper owns the claim budget's and runSessionSweeper owns the
// session one: a nil collaborator is one Info line naming the cause and a return, a
// collaborator that cannot be swept is an Error line, and the goroutine is JOINED
// before returning so nothing outlives the process.
//
// cmd/lever owns this goroutine and internal/server must never start one, for the
// reason sweepers.go's header gives: a sweeper started there would outlive the
// registry it sweeps. The registry is in memory and holds no pool slot, so the
// cost of getting this wrong is not a use-after-close — it is a registry that
// reports Targets as reachable for as long as the process lives, which is the
// fail-stale answer internal/presence's header names as the one shape a presence
// registry must never have: a registry that stops sweeping does not fail closed, it
// fails STALE, so "sweep never" is not a configuration anyone may choose.
//
// A NIL REGISTRY IS THE UNCONFIGURED ANSWER AND NOT A WIRING BUG, and it is
// reachable: run() builds the registry from a Config a test may hand-build, and
// buildApp may hand back an app whose Control surface has no database behind it.
// The line names the cause, because "not started" on its own is the fact an
// operator has to go looking for.
//
// IT RETURNS THE LOOP'S OWN ERROR, and the return value is what
// runBackgroundSweepers' sixth goroutine sends on the channel its join reads. THE
// FUNCTION USED TO RETURN NOTHING and its caller sent `sweepCtx.Err()` instead, which is
// the same value by construction and a second place to get it wrong: the loop returns
// ctx.Err() on every path, so sending the loop's own return says what actually happened
// rather than re-reading the context after the fact. One report, one source.
func runPresenceSweeper(ctx context.Context, registry presence.Registry, interval time.Duration,
	logger *slog.Logger) error {
	if registry == nil {
		logger.Info("presence sweeper: not started (no presence registry is configured)")
		return nil
	}

	// Buffered by one so no goroutine can ever block on its send, which would defeat
	// the join this function exists to perform.
	done := make(chan error, 1)
	go func() { done <- runPresenceSweepLoop(ctx, logger, registry, interval) }()

	err := <-done
	if err != nil && !errors.Is(err, context.Canceled) {
		// Anything else means the sweeper stopped while the process was still up, so
		// expired leases now accumulate until the next restart.
		logger.Error("presence sweeper: stopped before shutdown", "error", err)
	}
	return err
}

// runPresenceSweepLoop is the ticker runPresenceSweeper's goroutine runs. It is
// runSessionSweepLoop's shape exactly, including the zero-interval branch's reason
// for existing: time.NewTicker PANICS on a non-positive interval, so a hand-built
// Config with a zero interval waits on ctx and still sweeps once on the way out
// rather than constructing a ticker.
//
// THE PERIOD IS THE CONFIGURED ONE AND NOT A TTL HALVED. internal/presence used to
// offer Memory.Run(ctx, ttl), which derived its own period as ttl/2 capped and
// refused a non-positive ttl — and that derivation is precisely what made
// LEVER_PRESENCE_SWEEP_INTERVAL a dead config key: the value was parsed, validated
// and rendered by Safe() and read by nothing, so with the 45s TTL default the
// registry ticked at 22.5s while the configuration said 15s. This loop takes the
// interval from LEVER_PRESENCE_SWEEP_INTERVAL and drives the EXPORTED
// (*Memory).Sweep directly, which is what makes the key live and what the plan's
// runPresenceSweeper was written to do; Run and Start are gone from the package now,
// so the derivation cannot come back through a call nobody reads. The TTL stays a
// Beat argument, carried in on server.ControlDeps.PresenceTTL, as internal/presence's
// header requires; the two knobs are independent, exactly as config's own tests pin
// them.
//
// IT RETURNS ctx.Err(), which is how the caller tells a clean shutdown from a stop
// it should report: context.Canceled is the expected value on the shutdown path and
// joinSweeper tolerates it.
func runPresenceSweepLoop(ctx context.Context, logger *slog.Logger, registry presence.Registry, interval time.Duration) error {
	if interval <= 0 {
		<-ctx.Done()
		sweepPresenceLeases(logger, registry, time.Now())
		// THE ERROR IS ctx.Err() OF THE ctx THIS FUNCTION WAS GIVEN, AND run() derives that
		// ctx from the caller's rather than taking it bare: the sweepers stop when run()
		// stops, on every return path, and a caller's context that outlives run() would
		// leave six goroutines waiting on a signal meant for the process.
		return ctx.Err()
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			sweepPresenceLeases(logger, registry, time.Now())
			return ctx.Err()
		case tick := <-ticker.C:
			sweepPresenceLeases(logger, registry, tick)
		}
	}
}

// sweepPresenceLeases performs one sweep and logs the count.
//
// NO CONTEXT IS PASSED AND THAT IS THE REGISTRY'S OWN CONTRACT rather than an
// omission: presence.Registry.Sweep takes no context because it writes nothing and
// decides nothing, and a caller whose context is already done should not turn that
// into "the expired leases stayed". So there is no WithoutCancel here and no
// deliberate context expression to justify — the sweep is a map pass, and it is the
// one sweeper in this package that cannot be interrupted by the shutdown it is
// finishing.
//
// THE COUNT IS THE ONLY VALUE IN THE RECORD. A lease names a device and its owner,
// and neither is needed to answer "did anything expire"; internal/presence logs
// nothing at all for the same reason. The `> 0` guard is the tree's convention
// (sweepSessions, sweepPairingCodes) and it keeps an idle deployment silent.
func sweepPresenceLeases(logger *slog.Logger, registry presence.Registry, now time.Time) {
	evicted := registry.Sweep(now)
	if evicted > 0 {
		logger.Debug("presence sweeper: evicted expired leases", "evicted", evicted)
	}
}

// controlAuthorizerAdapter is *store.PG seen as server.ControlAuthorizer.
//
// IT IS AN ADAPTER BECAUSE THE STORE HAS NO METHOD TO FORWARD TO, which is a
// different reason from every adapter above it and worth stating so the next reader
// does not go looking for a store method this one should have wrapped. The two
// methods a control session re-asks are "does this Controller own that Target" and
// "is that Target still allowed to be driven", and internal/store has no statement
// that answers either: store_devices.go reads a device BY ID for its owner
// (CurrentDevice) and store_users.go lists a human's devices WITHOUT one
// (DevicesForUser). Neither is the question, and a control handler that guessed at
// one would be re-deriving an ownership rule in Go rather than in SQL.
//
// WHY THE STATEMENT IS HERE RATHER THAN IN internal/store. ARCHITECTURE.md gives
// cmd/lever two jobs and refuses it a third: it owns no handler and NO SQL STATE-
// MENT. The seam exists so the composition root can name both sides, and the
// alternative to this adapter was a new exported store method plus an integration
// test for it — a card of its own, not a line in a wiring card. pgx is already a
// direct dependency of this package (pairing.go imports it for the device-miss
// sentinel), *store.PG already exposes Pool() for exactly this kind of feature
// query, and one point read is the smallest shape the seam can take. The cost is
// named rather than hidden: this is the one statement in the program that no
// internal/store test guards, so TestControlAuthorizerReadsAreOwnerScopedBelow is
// the pin that stands in for one.
type controlAuthorizerAdapter struct {
	// pg is the store the row is read from. A concrete *store.PG for the reason
	// minterAdapter's is: buildApp asserts the store down to *store.PG before it
	// builds a control surface at all, and a poolless *PG is unreachable.
	pg *store.PG
}

// controlDeviceOwnerSQL answers "may userID drive the device with this id", and the
// `user_id` predicate LEADS because the owner-scoping rule is a statement property
// rather than a Go check: the two parameters bind in the order the reader scans
// them, and an authorizer that filtered in Go would answer yes for any device whose
// id it was handed.
//
// `AND revoked_at IS NULL` is here because a revoked device is not a Target, and
// it is the same clause deviceSQLCurrent and revokeOwnedDeviceSQL already carry:
// "not yours", "not found" and "revoked" are ONE answer (server.ControlAuthorizer's
// own doc), and telling them apart would let a Controller probe which device ids
// exist. `SELECT true` rather than `SELECT 1` so the column is a boolean and scans
// into the bool below without a conversion.
const controlDeviceOwnerSQL = `SELECT true FROM devices
     WHERE user_id = $1
       AND id = $2
       AND revoked_at IS NULL`

// OwnsTarget reports whether targetID belongs to userID and is not revoked.
//
// A miss is (false, nil) and NOT an error, per ControlAuthorizer's owner-scoping
// rule: the handler answers the same 403 either way, and an error would put the
// distinction on the wire.
func (a controlAuthorizerAdapter) OwnsTarget(ctx context.Context, userID, targetID string) (bool, error) {
	return a.deviceIsDrivable(ctx, userID, targetID)
}

// RecheckTarget is the revocation re-check on a held stream: the same fresh read by
// device id, on the timer ControlDeps.RecheckInterval sets, for the life of the
// session.
//
// IT IS THE SAME STATEMENT AND NOT A COPY OF IT, and the two methods are not one
// method because the seam asks for two questions rather than because they read
// different rows. A stream that re-checks and finds the device revoked closes with
// the same answer a stream that never owned it got at open, which is the property
// ADR 0012's re-check exists for: a revoked credential keeps a held stream open for
// at most one re-check interval after RevokeDevice commits.
func (a controlAuthorizerAdapter) RecheckTarget(ctx context.Context, userID, targetID string) (bool, error) {
	return a.deviceIsDrivable(ctx, userID, targetID)
}

// deviceIsDrivable is the one read both methods forward to.
//
// THE THREE ANSWERS AND WHY THERE ARE THREE. A row means yes. No row means no —
// which arrives as pgx.ErrNoRows, and it covers "not yours", "never existed" and
// "revoked" in one value, deliberately: distinguishing them is the enumeration
// probe the statement's shape refuses. store.ErrDisabled means no pool, which is
// the no-database deployment, and it is answered as "no" rather than as a failure
// for the reason sweepPairingCodes gives for the same sentinel — a configuration is
// not a fault, and an Error per stream per re-check interval is an alert that says
// nothing actionable.
//
// ANYTHING ELSE IS AN ERROR and is wrapped with %w, so a driver failure is visible
// as one rather than reported as "not yours": a handler that read that as a refusal
// would close a live session over a blip, and one that read a refusal as a failure
// would let a revoked device keep its stream.
func (a controlAuthorizerAdapter) deviceIsDrivable(ctx context.Context, userID, targetID string) (bool, error) {
	// THE POOL GUARD IS internal/store's OWN IDIOM APPLIED AT THE SEAM, and every method
	// on *PG carries it ("every method short-circuits on pool == nil before it can reach
	// the field", store.go). Pool() hands back the pool itself, so a nil one is reachable
	// from here and a QueryRow on it would panic in a request goroutine — which is the one
	// failure mode internal/server has no answer for. The answer is "no", the same one a
	// miss gets, because a poolless store is the no-database deployment rather than a
	// refusal about this device.
	if a.pg == nil || a.pg.Pool() == nil {
		return false, nil
	}

	var drivable bool
	err := a.pg.Pool().QueryRow(ctx, controlDeviceOwnerSQL, userID, targetID).Scan(&drivable)
	switch {
	case err == nil:
		return drivable, nil
	case errors.Is(err, pgx.ErrNoRows):
		return false, nil
	case errors.Is(err, store.ErrDisabled):
		return false, nil
	default:
		return false, fmt.Errorf("lever: read device ownership: %w", err)
	}
}

// Compile-time pin: the adapter really is the seam internal/server declares.
var _ server.ControlAuthorizer = controlAuthorizerAdapter{}

// THE ONE GAP LEFT HERE IS ControlDeps.Rate — the control command budget — and the
// paragraph exists because an unwired field in a composition root is invisible until
// something answers 503 for it.
//
// ControlDeps.Rate — the control command budget. It needs a period as well as
// LEVER_CONTROL_COMMAND_BURST, and internal/config has NO variable for the period:
// config.AttemptBudget.Interval is "the minimum gap between attempts once Burst is
// spent" and internal/config's own doc on ControlCommandBurst records that "nothing
// in this package sets it for the control limiter … the pair that makes it a rate is
// Task 7's to compose". Composing it means inventing a constant, which is the one
// thing an acceptance criterion of this card forbids, and inventing an env var means
// editing internal/config outside this card's file set. So the field is left NIL,
// which server's own doc says means NO BOUND IS APPLIED and which agrees with the
// reading LEVER_CONTROL_COMMAND_BURST=0 already has. ratelimit.Limiter would satisfy
// internal/server's unexported controlCommandRateLimiter with NO adapter, and
// building one is a one-line change the day the period exists.
//
// THE TWO THAT USED TO BE LISTED HERE ARE CLOSED, and they are named rather than
// dropped so a reader of this paragraph's history can see what happened to them:
//
//   - ControlDeps.Streams now has an exported face — server.ControlStreams and
//     server.NewControlStreams — so buildControlDeps fills it with the SAME registry
//     internal/web's decision relay writes through, and the shutdown count and the
//     stream route stopped disagreeing.
//   - ControlDeps.PresenceTTL now exists, so cfg.PresenceTTL is filled rather than
//     left to a package constant.
//
// What is left to close the one above is a period for the burst, and it belongs to
// internal/config: a new LEVER_ variable, which is a board decision rather than a
// wiring one.
