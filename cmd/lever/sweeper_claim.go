// THE CLAIM BUDGET'S sweeper: the capability interface that names the method
// cmd/lever needs, and the function that owns the goroutine and JOINS it.
//
// SPLIT OUT OF main.go, which was one line over AGENTS.md's breakpoint at the time
// ("A file you are about to grow past ~600 lines is split in the same commit that
// grows it"). The previous move — buildSyncService out to sync_service.go — left
// main.go over the line with no seam left in the feature's own wiring to take, so
// the seam taken here was the one already sitting in main.go: this subject predates
// the total-sync branch, belongs to the claim budget rather than to any one feature
// card, and sweepers.go's header already names runSweeper as "the precedent for a
// sweeper owner in its own file". No line count is quoted for main.go: a number in a
// header is stale the first time the file is edited, and "the rule this file crossed"
// is the part that ages better.
//
// WHY THIS IS ONE SUBJECT AND NOT THE WIRING. The two declarations below reach
// nothing in main.go: no package state, no app field, no call back into the
// composition root. runSweeper takes its limiter and its logger as arguments and
// returns nothing, and the only thing main.go contributes is the decision to own
// the goroutine at all — which lives in run's comment and in sweepers.go's
// runBackgroundSweepers, not here. login_budget.go and sweepers.go are the
// in-tree precedent for a rate-limit subject in a file named for it.
//
// THE FILE WAS sweeper.go AND IT IS NAMED sweeper_claim.go, AND THE RENAME IS THE
// POINT RATHER THAN A TIDY-UP. Two files one letter apart — sweeper.go and
// sweepers.go — claimed the same subject in navigation, which is a tax paid by
// every reader who has to open both to find out which one holds what they came for.
// The subjects are NOT the same and the plural file's name was the misleading half:
//
//   - sweepers.go owns the BACKGROUND SWEEPER SET — the session sweeper, the
//     pairing-code sweeper and runBackgroundSweepers, which starts and JOINS every
//     goroutine cmd/lever starts before the store is closed. Its subject is the set
//     and the joins, which is how AGENTS.md's own file map reads it. The pairing-code
//     sweeper's four declarations moved out to sweeper_pairing.go when this file's
//     neighbour grew past the breakpoint; the SET and the joins stayed.
//   - this file owns ONE limiter's eviction: the `sweeper` capability interface and
//     runSweeper, which is the precedent the other file's header cites rather than
//     part of the set. It is the claim budget's subject the way login_budget.go is
//     the login budget's — and unlike the other SEVEN sweepers of the set it is NOT a
//     field on backgroundSweepers that runSweeper feeds; runBackgroundSweepers starts
//     the claim, login and control limiters ITSELF, from the three ratelimit.Limiter
//     fields, so this file's goroutine and joins are a shape runBackgroundSweepers never calls.
//
// So the merge was refused on the evidence rather than on the letter count: a merged
// file would have held two subjects and a reader would still have had to work out
// which half a symbol was in, and AGENTS.md's own rule for the opposite case is
// "One subject per file, NAMED FOR ITS SUBJECT … Adding a channel should mean adding
// a file". sweeper_claim.go is that rule applied to a name that had already been
// taken.
//
// runSweeper IS CALLED FROM PRODUCTION — main.go's run starts the claim, login and
// control command limiters itself, through the three ratelimit.Limiter fields on
// backgroundSweepers, and never routes through this function — which is the fact above
// stated where a reader checking it will look. Its tests moved WITH the rename, the way the
// production file did: sweeper_claim_join_test.go is the join's own test, and the
// OTHER sweeper test files (sweeper_background_test.go, sweeper_pairing_test.go,
// sweeper_session_test.go, sweeper_storage_test.go, sweeper_storage_loop_test.go,
// sweeper_storage_fake_test.go) test the SET's loops, conversions
// and sweeps and keep their names. SEVEN sweeper test files exist in the package in
// total, and the count is checkable: `ls cmd/lever/sweeper_*_test.go | wc -l` prints 7,
// this file's own test among them. The storage tripwire's tests are split across
// sweeper_storage_test.go (the sweep/record pins), sweeper_storage_loop_test.go (the
// loop and LIE pins) and sweeper_storage_fake_test.go (the shared double), added with the
// storage tripwire; the figure and the prose moved together, because a count that has
// stopped being true is the failure this repo's ADR culture exists to prevent.
//
// WHAT IS NOT HERE. The other SEVEN members of the set — the session sweeper, the
// pairing-code sweeper, the notification queue's worker, the login budget, the control
// command budget, the presence registry and the storage tripwire — and
// runBackgroundSweepers, which owns and JOINS all EIGHT: those are sweepers.go's, with
// the pairing-code sweeper's four declarations in sweeper_pairing.go and the storage
// tripwire's four in sweeper_storage.go (the split that file's header argues for). The typed-nil guard,
// pairingSweeperFor, went with the pairing sweeper rather than staying behind, and
// syncStorageSweeperFor went with the storage one. This
// file is the ONE that came first, and its two declarations are unchanged apart from
// the move and the name.
//
// THE FOUR COUNTS IN THIS HEADER ARE CHECKED AGAINST THE TREE rather than against the
// sentence they replace, because a count that has stopped being true is the failure this
// repo's ADR culture exists to prevent. They are TWO greps and not one, because the one
// this header used to publish — the join count alone — could not check the equivalence it
// was printed beside it. The first grep is FIXED HERE as well: it published
// `grep -c '^	joinSweeper(' cmd/lever/sweepers.go`, which prints 0 on this tree because
// the joins are not bare joinSweeper calls at one tab any more — they are `join(…)`
// closure calls, the shape the announce+join refactor produced. A published grep that
// returns 0 is worse than no grep, because a reader running it concludes the tree changed
// rather than the sentence rotting.
//
// AND THE FIRST GREP HAS MOVED FILE AND INDENT SINCE, which is the same lesson arriving a
// second time: the eight join lines are inside the closure joinBackgroundSweepers in
// cmd/lever/sweepers_join.go now, at TWO tabs rather than the three they had as statements
// inside a nested func literal. That is why the command below is a PCRE and not a literal
// run of tabs — a literal one would have kept printing 0 across the move. The struct did
// not move, so the second grep still names sweepers.go: the two point at different files,
// and that is the split rather than a mistake in either command.
//
//	grep -cP '^\t\tjoin\("' cmd/lever/sweepers_join.go                   # 8
//	grep -cE '^	(sessions|pairing|claim|login|control|queue|presence|storage) [a-zA-Z*]' \
//	    cmd/lever/sweepers.go                                              # 8
//
// The first counts the eight JOIN LINES and the second counts the eight COLLABORATOR
// FIELDS on backgroundSweepers — the ones whose names the joins wait for. `storage` and
// `control` were added to the second's alternation by the cards that added their
// sweepers, and without them the grep would have kept printing 6 against an
// eighteen-field struct while looking like it was working. Both print 8 on this tree,
// and the equivalence they support is that each join waits for one collaborator:
// queueDone←queue, claimDone←claim, loginDone←login, controlDone←control,
// sessionDone←sessions, pairingDone←pairing, presenceDone←presence, storageDone←storage.
//
// THE FIELD COUNT, and it was WRONG BEFORE THIS CARD RATHER THAN MADE WRONG BY IT: the
// sentence used to say FOURTEEN, and the struct had FIFTEEN — `started` is a THIRD test
// seam the enumeration omitted, beside `joined` and `sessionsEntered`. Counting the fields
// rather than incrementing the stale figure is the whole of the correction, and the
// checkable form is `awk '/^type backgroundSweepers struct \{/,/^\}/' cmd/lever/sweepers.go
// | grep -cE '^	[a-zA-Z][a-zA-Z0-9]* '`, which prints EIGHTEEN. They are those eight
// collaborators, SIX interval/timeout fields (sessionInterval, pairingInterval,
// queueInterval, queueShutdownTimeout, presenceInterval, storageInterval), a logger and
// the THREE test seams (started, joined, sessionsEntered).
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/archimedes-codes/lever/internal/ratelimit"
)

// sweeper is the capability cmd/lever needs in order to own a limiter's
// eviction. ratelimit.Limiter does not declare Run, and adding it there would
// have meant editing internal/ratelimit/limiter.go, which this change did not
// own — so the composition root names the method it needs instead of asserting
// on a concrete type.
type sweeper interface {
	ratelimit.Limiter
	Run(ctx context.Context) error
}

// runSweeper owns the claim budget's sweeper for as long as ctx lives: it
// starts ratelimit.Memory.Run in a goroutine and JOINs it before returning, so
// nothing outlives the process.
//
// cmd/lever owns this goroutine for the same reason it owns the store: the
// server cannot close what it did not open ("whoever opened the store closes
// it", internal/server/server.go), and internal/server must not start a
// goroutine on the hot path of a collaborator it merely holds a nil-able
// reference to. Sweep is O(live addresses), so the alternative — sweeping once
// per claim — would put that cost on the one route in /v1 an unauthenticated
// client can reach with no session and no device token, which is the opposite
// of what an abuse budget is for.
//
// Run is NOT a member of ratelimit.Limiter, so the method is reached through a
// local capability interface rather than a type assertion on ratelimit.Memory.
// That keeps the dependency on the METHOD, not on Memory's concrete shape, lets
// a test double stand in, and matches this package's existing habit of an
// adapter type at the composition root (tokenVerifier, cmd/lever/pairing.go).
//
// A nil limiter is the "no budget" answer; a limiter without Run is a wiring bug
// worth an Error line rather than a silent no-op.
func runSweeper(ctx context.Context, limiter ratelimit.Limiter, logger *slog.Logger) {
	if limiter == nil {
		// No budget, so no entries and nothing to evict. Log it once: an
		// operator who expects eviction to be happening should be able to see
		// that it is not, and the reason is a config value.
		logger.Info("claim budget: sweeper not started (LEVER_CLAIM_BURST or LEVER_CLAIM_INTERVAL is zero)")
		return
	}

	sw, ok := limiter.(sweeper)
	if !ok {
		// Fail loudly rather than silently: the budget is enforcing, the
		// eviction is not, and an operator cannot see that from a health check.
		// Do NOT invent a per-request sweep here to compensate.
		logger.Error("claim budget: sweeper not started, limiter has no Run",
			"type", fmt.Sprintf("%T", limiter))
		return
	}

	// Buffered by one so the goroutine can never block on its send, which would
	// defeat the join this function exists to perform.
	done := make(chan error, 1)
	go func() { done <- sw.Run(ctx) }()

	// The join. Run returns ctx.Err(), so context.Canceled is the expected value
	// on the shutdown path.
	err := <-done
	if err != nil && !errors.Is(err, context.Canceled) {
		// Anything else means the sweeper stopped while the process was still
		// up, so the budget's memory is now unbounded until the next restart.
		logger.Error("claim budget: sweeper stopped before shutdown", "error", err)
	}
}
