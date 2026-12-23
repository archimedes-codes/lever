// The remote-control collaborator set and its rate limiter: the one place the
// config keys become the values internal/server's control surface reads.
//
// WHY THIS IS A FILE OF ITS OWN AND NOT AN APPEND TO server_deps.go. main.go had
// 36 lines of headroom against AGENTS.md's 600-line tripwire before this card,
// and the control surface needs several consumers wired in buildApp plus the run()
// sweep block widened. The plan's own instruction is "if this does not fit,
// extract rather than append", and server_deps.go is the in-tree precedent for
// exactly that: it was split out of main.go on the card that landed the
// notification queue, for the same reason, along the seam of a builder named for
// the collaborator set it produces.
//
// WHAT IS HERE. buildControlDeps (the collaborator set) and
// buildControlCommandLimiter (the control command rate limiter). The limiter is a
// separate function because it is needed in TWO places: buildControlDeps assigns
// it to ControlDeps.Rate, and run() hands the same value to the background
// sweepers for eviction. Building it in one place and passing the value to both
// is what keeps the route's bound and the sweeper's eviction on one limiter
// rather than two.
//
// WHAT IS NOT HERE, and the absence is a decision rather than an omission: no
// SQL, no handler and no goroutine. The sweeper that expires leases is
// runPresenceSweeper in presence.go and runBackgroundSweepers in sweepers.go
// owns it, because internal/server must never start one.

package main

import (
	"log/slog"
	"time"

	"github.com/archimedes-codes/lever/internal/config"
	"github.com/archimedes-codes/lever/internal/presence"
	"github.com/archimedes-codes/lever/internal/ratelimit"
	"github.com/archimedes-codes/lever/internal/server"
	"github.com/archimedes-codes/lever/internal/store"
)

// buildControlCommandLimiter builds the control command rate limiter from
// configuration, or returns nil when the burst is non-positive (disabled).
//
// IT IS A THIRD ratelimit.New INSTANCE, NOT THE CLAIM OR LOGIN BUDGET'S, and the
// reason is the same as login_budget.go's: each budget is keyed on a different
// principal (client address for claim/login, controller device id for control),
// and sharing one would let one principal's traffic spend another's tokens.
//
// THE PAIR IS THE WHOLE BUDGET: Burst (LEVER_CONTROL_COMMAND_BURST) is how many
// commands one Controller may dispatch at once, and Window
// (LEVER_CONTROL_COMMAND_WINDOW) is the refill period once that burst is spent.
// A zero burst means the budget is disabled, matching a zero ClaimBurst or
// LoginBurst. A zero window is refused by config.Load; a hand-built Config with
// a zero window gets the one-minute default here rather than a disabled budget.
func buildControlCommandLimiter(cfg *config.Config, logger *slog.Logger) ratelimit.Limiter {
	window := cfg.ControlCommandWindow
	if window <= 0 {
		window = time.Minute
	}
	budget := config.AttemptBudget{Burst: cfg.ControlCommandBurst, Interval: window}
	if budget.Burst <= 0 {
		logger.Info("control command budget: disabled (LEVER_CONTROL_COMMAND_BURST is not positive)")
		return nil
	}
	logger.Info("control command budget: enabled", "burst", budget.Burst, "interval", budget.Interval.String())
	return ratelimit.New(budget)
}

// buildControlDeps assembles the collaborator set the /v1/control routes serve with,
// or a ZERO set when there is no database to back it.
//
// ONE FUNCTION RATHER THAN A LITERAL IN buildApp, for the two reasons this file's
// header gives and a third of its own: server.ControlDeps is a struct whose own doc
// refuses to represent a partially wired control surface, so the whole set has to be
// decided in one place — and a zero value is the honest answer for the no-database
// deployment, because controlReady() then reports false and every route answers 503
// rather than half-serving.
//
// THE COLLABORATORS THAT MUST BE PRESENT ARE PRESENT TOGETHER OR NOT AT ALL:
//
//   - Auth is controlAuthorizerAdapter over the SAME *store.PG the device lister and
//     the ledger were built from, so "who may drive which Target" is answered from
//     the same rows the rest of the surface reads.
//   - Store is the *store.PG itself with NO adapter, on the NotifierAddress
//     precedent: server.ControlStore's three signatures are *store.PG's three method
//     signatures spelled out exactly, so the store satisfies it structurally and an
//     adapter here would be a second policy for one fact.
//   - Presence is the SAME *presence.Memory the website's Presence seam is built
//     over. It is the value buildApp built once, and this is the line that makes the
//     two consumers unable to disagree about which registry is live.
//
// THE CONFIG KEYS AND WHERE EACH ONE LANDS:
//
//   - cfg.ControlRecheckInterval → ControlDeps.RecheckInterval, a field on the set.
//     internal/server resolves a zero to 30 s for a hand-built Config; load()
//     refuses a zero, so the fallback is never what an operator's environment gets.
//   - cfg.PresenceTTL → ControlDeps.PresenceTTL, a field on the set and for the same
//     reason: internal/presence takes the TTL as a Beat ARGUMENT so the package stays
//     a leaf, so the value has to be CARRIED IN from here, and internal/server's beat
//     handler reads it off the set. A zero resolves to 45 s there for a hand-built
//     Config; load() refuses a zero, so the fallback is never what an operator's
//     environment gets.
//   - cfg.ControlCommandBurst and cfg.ControlCommandWindow → the control command
//     rate limiter, built by buildControlCommandLimiter and assigned to
//     ControlDeps.Rate. The pair (Burst, Window) is the AttemptBudget: Burst is how
//     many commands one Controller may dispatch at once, Window is the refill period
//     once that burst is spent. A zero burst means the limiter is disabled, which
//     agrees with the reading ControlDeps.Rate's own doc gives for a nil field.
//
// IT TAKES NO LOGGER, and that is a decision rather than an omission: every failure
// mode of this function is a nil field, a nil field is a 503 a handler reports
// rather than a line a boot should print, and an argument with no reader is a
// question the next reader has to go and ask.
func buildControlDeps(st store.Store, registry *presence.Memory, streams server.ControlStreams,
	cfg *config.Config, commandLimiter ratelimit.Limiter) server.ControlDeps {
	pg, ok := st.(*store.PG)
	if !ok || registry == nil {
		// No database means no ledger, no lease registry to authorise against and no
		// row to re-read, so the set is ZERO and controlReady() answers false. The
		// typed-nil hazard cannot arise: this returns a struct VALUE with nil fields
		// rather than a non-nil interface holding a nil pointer.
		return server.ControlDeps{}
	}

	return server.ControlDeps{
		Auth:     controlAuthorizerAdapter{pg: pg},
		Store:    pg,
		Presence: registry,
		// Streams is the SAME registry main.go built with server.NewControlStreams and
		// handed to buildWeb for the website's decision relay, which is what makes the
		// count the shutdown log reports and the stream a recorded command rides in on
		// one registry rather than two.
		Streams: streams,
		// The re-check interval, from configuration and not from a constant: a held
		// stream re-reads its Target's row this often, and the number an operator set
		// is the number that applies.
		RecheckInterval: cfg.ControlRecheckInterval,
		// THE LEASE TTL, and this line is the one that makes LEVER_PRESENCE_TTL live.
		// internal/presence takes the TTL as a Beat argument rather than reading the
		// environment — it is a leaf, and it stays one — so the value rides in on the
		// collaborator set and internal/server's beat handler hands it to
		// presence.Registry.Beat.
		PresenceTTL: cfg.PresenceTTL,
		// Rate is the control command budget, built once by
		// buildControlCommandLimiter and handed in so the SAME value the route
		// enforces is the value the background sweepers evict. A nil limiter means
		// no bound is applied, which agrees with the reading a zero burst already
		// has (ratelimit.New answers "disabled" for a zero burst).
		Rate: commandLimiter,
		// CommandWindow is carried on the set too, so a reader of ControlDeps can
		// see the period without re-deriving it from the limiter.
		CommandWindow: cfg.ControlCommandWindow,
	}
}
