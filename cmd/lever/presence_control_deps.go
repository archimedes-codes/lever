// The remote-control collaborator set: the one place the four config keys Task 5
// shipped become the values internal/server's control surface reads.
//
// WHY THIS IS A FILE OF ITS OWN AND NOT AN APPEND TO server_deps.go. main.go had 36
// lines of headroom against AGENTS.md's 600-line tripwire before this card, and the
// control surface needs four consumers wired in buildApp plus the run() sweep block
// widened to six. The plan's own instruction is "if this does not fit, extract rather
// than append", and server_deps.go is the in-tree precedent for exactly that: it was
// split out of main.go on the card that landed the notification queue, for the same
// reason, along the seam of a builder named for the collaborator set it produces.
//
// WHAT IS HERE. buildControlDeps, and the three collaborators it cannot build
// without naming a type from both sides: controlAuthorizerAdapter lives in
// presence.go beside the registry it authorises against, and the two fields this
// builder CANNOT fill are named in presence.go's closing paragraph rather than
// quietly left nil.
//
// WHAT IS NOT HERE, and the absence is a decision rather than an omission: no
// SQL, no handler and no goroutine. The sweeper that expires leases is
// runPresenceSweeper in presence.go and runBackgroundSweepers in sweepers.go owns
// it, because internal/server must never start one.

package main

import (
	"github.com/archimedes-codes/lever/internal/config"
	"github.com/archimedes-codes/lever/internal/presence"
	"github.com/archimedes-codes/lever/internal/server"
	"github.com/archimedes-codes/lever/internal/store"
)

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
// THE THREE COLLABORATORS THAT MUST BE PRESENT ARE PRESENT TOGETHER OR NOT AT ALL:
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
// THE FOUR CONFIG KEYS AND WHERE EACH ONE LANDS, which is the acceptance criterion
// this file exists to satisfy:
//
//   - cfg.ControlRecheckInterval → ControlDeps.RecheckInterval, a field on the set.
//     internal/server resolves a zero to 30 s for a hand-built Config; load()
//     refuses a zero, so the fallback is never what an operator's environment gets.
//   - cfg.PresenceTTL → ControlDeps.PresenceTTL, a field on the set and for the same
//     reason: internal/presence takes the TTL as a Beat ARGUMENT so the package stays
//     a leaf, so the value has to be CARRIED IN from here, and internal/server's beat
//     handler reads it off the set. A zero resolves to 45 s there for a hand-built
//     Config; load() refuses a zero, so the fallback is never what an operator's
//     environment gets. Filling this field is what made LEVER_PRESENCE_TTL a live key.
//   - cfg.PresenceSweepInterval → the sweeper's period, and it does NOT pass through
//     this function: it reaches runBackgroundSweepers' presenceInterval field from
//     run(), which is where every other sweep interval is read. internal/presence used
//     to carry a Memory.Run that derived ttl/2 instead, and that is what left the key
//     dead; the method is gone now and runPresenceSweepLoop drives the exported Sweep
//     at the configured interval.
//   - cfg.ControlCommandBurst → nothing today, and the reason is recorded rather
//     than guessed at: ControlDeps.Rate needs a PERIOD as well as a burst, and no
//     config key supplies one. presence.go's closing paragraph names the gap and
//     what would close it. A nil Rate means no bound is applied, which agrees with
//     the reading a zero burst already has.
//
// IT TAKES NO LOGGER, and that is a decision rather than an omission — the paragraph
// this file used to carry about an unused parameter went with the parameter. Every
// failure mode of this function is a nil field, a nil field is a 503 a handler reports
// rather than a line a boot should print, and an argument with no reader is a question
// the next reader has to go and ask. run() logs the sweeper's start, which is the only
// part of this set an operator can see from outside.
func buildControlDeps(st store.Store, registry *presence.Memory, streams server.ControlStreams,
	cfg *config.Config) server.ControlDeps {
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
		// count the shutdown line reports and the stream a recorded command rides in on
		// one registry rather than two. It was unfillable before internal/server grew an
		// exported face for it, and the two consequences that gap had — the stream route
		// answering 503 while its five siblings worked, and a shutdown count that read
		// zero for a process holding sessions — are the reason the field is filled here.
		Streams: streams,
		// The re-check interval, from configuration and not from a constant: a held
		// stream re-reads its Target's row this often, and the number an operator set
		// is the number that applies.
		RecheckInterval: cfg.ControlRecheckInterval,
		// THE LEASE TTL, and this line is the one that makes LEVER_PRESENCE_TTL live.
		// internal/presence takes the TTL as a Beat argument rather than reading the
		// environment — it is a leaf, and it stays one — so the value rides in on the
		// collaborator set and internal/server's beat handler hands it to
		// presence.Registry.Beat. The alternative, which is what shipped before this
		// field existed, was a 45 s package constant: a lease an operator could not
		// change, a startup line that printed their value anyway, and a key parsed,
		// validated and read by nothing.
		PresenceTTL: cfg.PresenceTTL,
		// Rate is LEFT NIL AND THE ABSENCE IS NAMED rather than papered over: it needs a
		// period as well as LEVER_CONTROL_COMMAND_BURST, and no config key supplies one.
		// presence.go's closing paragraph is the record, including what would close it.
	}
}
