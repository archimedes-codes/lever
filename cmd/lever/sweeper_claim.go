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
//     the login budget's — and unlike the other FIVE sweepers of the set it is NOT a
//     field on backgroundSweepers that runSweeper feeds; runBackgroundSweepers starts
//     the claim and login limiters ITSELF, from the two ratelimit.Limiter fields, so
//     this file's goroutine and joins are a shape runBackgroundSweepers never calls.
//
// So the merge was refused on the evidence rather than on the letter count: a merged
// file would have held two subjects and a reader would still have had to work out
// which half a symbol was in, and AGENTS.md's own rule for the opposite case is
// "One subject per file, NAMED FOR ITS SUBJECT … Adding a channel should mean adding
// a file". sweeper_claim.go is that rule applied to a name that had already been
// taken.
//
// runSweeper IS CALLED FROM PRODUCTION — main.go's run starts the claim and login
// limiters itself, through the two ratelimit.Limiter fields on backgroundSweepers,
// and never routes through this function — which is the fact above stated where a
// reader checking it will look. Its tests moved WITH the rename, the way the
// production file did: sweeper_claim_join_test.go is the join's own test, and the
// THREE other sweeper test files (sweeper_background_test.go, sweeper_pairing_test.go,
// sweeper_session_test.go) test the SET's loops, conversions and sweeps and keep
// their names. FOUR sweeper test files exist in the package in total, and the count
// is checkable: `ls cmd/lever/sweeper_*_test.go | wc -l` prints 4, this file's own
// test among them.
//
// WHAT IS NOT HERE. The other FIVE members of the set — the session sweeper, the
// pairing-code sweeper, the notification queue's worker, the login budget and the
// presence registry — and runBackgroundSweepers, which owns and JOINS all SIX: those
// are sweepers.go's, with the pairing-code sweeper's four declarations in
// sweeper_pairing.go (the split that file's header argues for). The typed-nil guard,
// pairingSweeperFor, went with the pairing sweeper rather than staying behind. This
// file is the ONE that came first, and its two declarations are unchanged apart from
// the move and the name.
//
// THE TWO COUNTS IN THIS HEADER ARE CHECKED AGAINST THE TREE rather than against the
// sentence they replace, because a count that has stopped being true is the failure this
// repo's ADR culture exists to prevent. They are TWO greps and not one, because the one
// this header used to publish — the join count alone — could not check the equivalence it
// was printed beside it:
//
//	grep -c '^	joinSweeper(' cmd/lever/sweepers.go                        # 6
//	grep -cE '^	(sessions|pairing|claim|login|queue|presence) [a-zA-Z*]' \
//	    cmd/lever/sweepers.go                                              # 6
//
// The first counts the six JOIN LINES and the second counts the six COLLABORATOR FIELDS
// on backgroundSweepers — the ones whose names the joins wait for. Both print 6 on this
// tree, and the equivalence they support is that each join waits for one collaborator:
// queueDone←queue, claimDone←claim, loginDone←login, sessionDone←sessions,
// pairingDone←pairing, presenceDone←presence. The struct has FOURTEEN fields in all —
// those six collaborators plus four interval/timeout fields, a logger and the two test
// seams (joined, sessionsEntered) — which is why the join count on its own could not have
// confirmed the sentence it was printed next to.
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
