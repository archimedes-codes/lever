// The claim attempt budget: the ONE rate limit internal/server's claim route reads,
// and the builder that turns LEVER_CLAIM_BURST/LEVER_CLAIM_INTERVAL into it.
//
// WHY THIS IS A FILE OF ITS OWN, AND IT IS THE THIRD SPLIT main.go NEEDED. The
// remote-control card had to widen buildApp (one registry, two consumers, the control
// collaborator set) and run's sweeper block (a sixth goroutine), and main.go crossed
// AGENTS.md's 600-line tripwire at 625 lines with the control wiring still to add.
// The rule for a file about to be grown is a split in the SAME commit rather than a
// follow-up card, and the seam taken is the one this file's subject already is: the
// claim budget. server_deps.go is the in-tree precedent — it was split out of main.go
// on the card that landed the notification queue, for the same reason, along the seam
// of a builder named for the collaborator set it produces.
//
// WHAT MOVED AND WHAT DID NOT. Only buildLimiter and its doc, with no line reworded.
// buildLoginLimiter is NOT here and stays in login_budget.go: the two budgets are two
// subjects that happen to share a type, and login_budget.go's header already says why
// they are separate files ("the second budget", the leaf it is mounted on, and the
// middleware that renders it). web_test.go and login_budget_test.go both call this
// function by name and neither cares which file it is in.
package main

import (
	"log/slog"

	"github.com/archimedes-codes/lever/internal/config"
	"github.com/archimedes-codes/lever/internal/ratelimit"
)

// buildLimiter builds the claim attempt budget from configuration, or returns
// nil when there is none.
//
// nil is a configuration answer, not a failure: ratelimit.New disables the
// budget on a zero Burst or a zero Interval, exactly as an unset
// LEVER_DATABASE_URL means "no store", and buildApp must not fail on it. The
// check here is deliberately kept even though New handles the disabled case,
// because what Deps carries must be visibly nil rather than a limiter that
// happens to permit everything.
//
// It does NOT depend on the database, so unlike buildPairing it is not tied to
// a *store.PG — tying it there would drop the budget precisely when there is no
// database, which is backwards: "no budget" is a stated configuration, not a
// side effect.
//
// What the budget bounds is the resource cost of a claim, not the odds of
// guessing one: pairing codes are 256 bits (internal/auth randomBytes = 32), so
// guessing is dead at every constructible rate. Do not describe this as
// anti-brute-force.
//
// The key is the client address the server resolved: the TCP peer, unless
// LEVER_TRUSTED_PROXIES names a proxy whose X-Forwarded-For lever believes. With
// no allowlist configured — the default — that value cannot be renamed by a
// header, so this is a bound on an address the connection actually arrived from
// rather than one a client chose. See internal/server/clientip.go.
func buildLimiter(cfg *config.Config, logger *slog.Logger) ratelimit.Limiter {
	budget := config.AttemptBudget{Burst: cfg.ClaimBurst, Interval: cfg.ClaimInterval}
	if budget.Burst == 0 || budget.Interval == 0 {
		logger.Info("claim budget: disabled (LEVER_CLAIM_BURST or LEVER_CLAIM_INTERVAL is zero)")
		return nil
	}
	logger.Info("claim budget: enabled", "burst", budget.Burst, "interval", budget.Interval.String())
	return ratelimit.New(budget)
}
