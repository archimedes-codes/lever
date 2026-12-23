// sweepers_join.go is the JOIN half of the background sweeper set: the handle
// startBackgroundSweepers hands back, the joins themselves, and the prose that argues the
// ORDER of those joins. It is the second half of the seam sweepers.go's own header already
// named, and sweeper_pairing.go and sweeper_storage.go are the pattern it follows: one
// SUBJECT per file, with the file named for it.
//
// WHY THE SEAM FALLS HERE AND NOT SOMEWHERE ELSE. What is in this file is what happens
// AFTER every goroutine exists: the group that owns the cancellation, Join's stop-then-
// wait, the eight joins themselves (joinBackgroundSweepers), joinSweeper's one-channel
// read, and the test-side pair that performs both in the order a test has to perform them
// in. What stays in sweepers.go is what happens BEFORE them: the collaborator set
// (backgroundSweepers, seventeen fields, eight of them collaborators), the function that
// STARTS the goroutines and declares their channels (startBackgroundSweepers), the join
// ORDER's argument, and the session sweeper's own three functions. The split is not by
// length — both halves are mostly comment — it is that "which collaborators exist", "in
// what order are they stopped" and "how is one of them waited for" are subjects, and the
// last two are the ones whose argument keeps moving.
//
// THE ORDER'S ARGUMENT IS IN sweepers.go AND THE LIST IT ARGUES FOR IS HERE, and the
// division is deliberate rather than a leftover: the sequence is a fact about the
// collaborators startBackgroundSweepers starts, so the paragraph that defends it lives with
// them, while the eight `join(…)` lines and the announce-and-join closure that make it
// observable live where a reader checking "are the eight joins the eight documented ones"
// would look. Both cite each other BY NAME, and neither cites a line number: the argument
// in this package has been rewritten three times as measurements replaced assumptions (the
// declaration order was wrong, the announce+join pair was only a proxy, a timing pin was
// built and then deleted as unbuildable), and each rewrite moved the lines BELOW the
// paragraphs citing them — which is how four of those citations went stale in one commit
// and had to be corrected in the same card. Every cross-reference in both files therefore
// names a symbol or publishes a grep, because a coordinate into a file this package is
// about to grow again is a number with an expiry date.
//
// WHAT IS NOT HERE: no sweeper's own work. The session sweeper is sweepers.go's, the
// pairing-code sweeper's four declarations are sweeper_pairing.go's, the storage
// tripwire's are sweeper_storage.go's, the claim and login limiters' eviction is
// sweeper_claim.go's, and the notification worker's is notify_worker_loop.go's. This file
// knows them only as `chan error` values and the names it prints when one of them stops.
package main

import (
	"context"
	"errors"
	"log/slog"
)

// backgroundSweeperGroup is what startBackgroundSweepers hands back. Calling its Join
// cancels every sweeper and then waits for every goroutine it started, in the order the
// group was built.
//
// IT IS A STRUCT WITH TWO FIELDS AND NOT A BARE FUNC, so the operation is named at the
// call site the way it is: `defer group.Join()` reads as "stop and join on the way out"
// rather than as a function value invoked by parentheses. `stop` is the context's cancel
// function and it lives HERE rather than in a defer inside startBackgroundSweepers for
// the reason that function's WithCancel states.
//
// THE ZERO VALUE WAITS FOR NOTHING, which is the shape a caller that started nothing
// keeps: nil fields are the "no goroutine was started" answer rather than a panic, and it
// is the same nil-is-an-answer habit the eight `chan error` declarations take.
type backgroundSweeperGroup struct {
	// stop cancels every sweeper. Join performs it unless a caller has REPLACED it — which is
	// how run() hands its own cancel function to the group rather than deferring one
	// beside it, and how a test can let the workers tick before the join stops them.
	// One canceller, one place that performs it: that is what keeps a goroutine from being
	// cancelled and then waited for, which is the use-after-cancel this split exists to
	// prevent.
	stop func()
	// joinFn waits for each started goroutine, in the order the group was built.
	joinFn func()
}

// Join stops every started sweeper and waits for each one, in the order the group was
// built.
//
// IT IS MEANT TO BE CALLED ONCE, and the reason is mechanical rather than a rule for its
// own sake: each joinSweeper reads its own channel exactly once, so a second Join on the
// same group blocks on a channel nobody will ever write again. run() defers it once and
// every test that needs it calls it once; a caller that wants to join twice wants a second
// group, not a second pass over these channels.
func (g backgroundSweeperGroup) Join() {
	if g.stop != nil {
		g.stop()
	}
	if g.joinFn != nil {
		g.joinFn()
	}
}

// startAndJoinSweepers is the test-side pair of the two production calls, and it exists so
// the call sites in this package perform them in ONE order rather than several.
//
// WHAT IT REPLICATES IS run()'s OWN SHAPE: start in a goroutine of its own, and join before
// that goroutine announces it is done. The join has to be INSIDE the goroutine and ahead of
// `close(returned)`, because a test that waited on `returned` and then joined would be
// waiting on a signal that the join has not yet performed — and a test that joined in the
// parent would race the goroutine that starts them.
//
// THE CANCELLATION IS THE TEST'S OWN ctx AND NOT THE GROUP'S, and the reason is the order
// the two have to happen in. The group's Join stops and then waits, which is right for a
// process going away; a test that wants a worker to DO something first — a ticker to fire,
// a claim to be made — cancels through the ctx it was given and lets the join wait. A
// cancel performed before the join has cancelled every goroutine that was then waited for,
// and one whose first act is to take the ctx.Done() arm of its loop never ticks at all.
func startAndJoinSweepers(ctx context.Context, sweepers backgroundSweepers,
	returned chan<- struct{},
) {
	go func() {
		defer close(returned)
		group := startBackgroundSweepers(ctx, sweepers)
		// The group's stop is left NIL on purpose: the test cancels through ctx, so the
		// join's job here is the WAIT and not the signal.
		group.stop = nil
		group.Join()
	}()
}

// joinSweeper waits for one sweeper's goroutine and reports anything other than a
// clean cancellation. A nil channel means "never started", which is the
// no-configuration case rather than a failure.
//
// IT WAITS WITH NO TIMEOUT, which is the fact the join-order argument in
// startBackgroundSweepers' comment turns on: a join is either answered or waited for
// forever, so the eighth sweeper's probe carries a deadline of its own
// (storageStatTimeout, in sweeper_storage.go) and every OTHER sweeper in the set is safe
// here only because its work is a bounded statement. Cited by symbol rather than by line
// for the reason this file's header gives.
//
// THE EIGHT CALLS THAT REACH IT ARE joinBackgroundSweepers BELOW, and they are in this
// file rather than in the function that starts the goroutines for the reason that
// function's "WHAT NOW CLOSES THE GROUP" paragraph gives: an observer of the ORDER has to
// be called from where the joins happen, and the observation point belongs beside the
// joins it observes.
func joinSweeper(done <-chan error, what string, logger *slog.Logger) {
	if done == nil {
		return
	}
	err := <-done
	if err != nil && !errors.Is(err, context.Canceled) {
		logger.Error(what+": sweeper stopped before shutdown", "error", err)
	}
}

// joinBackgroundSweepers is the join half of startBackgroundSweepers' return: it hands
// back the closure that performs the eight joins, in the documented order, and each one is
// announced into `joined` at the same moment it begins.
//
// IT TAKES THE CHANNELS AND THE LOGGER AS ARGUMENTS AND THAT IS THE ONE COST OF THE SEAM:
// the eight `chan error` values are declared in the function that STARTS the goroutines, so
// the thing that joins them has to be handed them. Eight parameters against one struct
// field would be a struct for its own sake, and the alternative — moving the declarations
// out to meet this function — would put the starts and their channels in two files instead
// of one, which is the opposite of the seam this split is for. The channels are never nil
// here for a started sweeper: a nil one is the "never started" answer joinSweeper already
// gives, and it is why the list below can name all eight unconditionally.
//
// THE ANNOUNCEMENT AND THE JOIN ARE ONE CALL AND NOT TWO STATEMENTS, which is the shape
// TestRunBackgroundSweepersJoinsEverySweeperInTheDocumentedOrder depends on: an earlier
// revision had an `if joined != nil { joined <- name }` guard followed by its joinSweeper,
// and that PAIR was only a proxy for the sequence — a joinSweeper moved above its
// announcement, the announcements batched ahead of the joins, or the pairs factored into a
// helper taking the name once, all left the pin GREEN while the documented join no longer
// happened at that point. The measurement is in sweepers.go's "THE NAME IS ARGUMENTS OF
// ONE CALL" paragraph and the mutations it was re-measured against are recorded there.
//
// THE SEND IS NIL-GUARDED AND THAT IS NOT OPTIONAL: a send to a nil channel blocks
// FOREVER, and every production caller leaves `joined` nil, so an unguarded send would
// hang the process rather than go unobserved.
//
// THE ORDER IS queue, claim, login, control command budget, SYNC STORAGE, session, pairing,
// presence, and the
// argument for it — whoever can still be blocked on something outside this process or on
// a lock joins first, the registry last, the probe third because it carries a deadline —
// is in startBackgroundSweepers' comment in sweepers.go, cited there by paragraph name
// rather than by line for the reason this file's header gives.
func joinBackgroundSweepers(logger *slog.Logger,
	claimDone, loginDone, controlDone, sessionDone, pairingDone, queueDone, presenceDone, storageDone chan error,
	joined chan<- string,
) func() {
	join := func(name string, done chan error) {
		if joined != nil {
			joined <- name
		}
		joinSweeper(done, name, logger)
	}
	return func() {
		join("notify queue", queueDone)
		join("claim budget", claimDone)
		join("login budget", loginDone)
		join("control command budget", controlDone)
		// THIRD, AND NOT LAST, which is the position sweepers.go's join-order argument
		// argues for: this entry's statement can still be waiting on a lock when the join
		// begins, so it joins with the entries whose work is still in flight rather than
		// with the registry that is a map read. It is safe there only because sweepStorageStat
		// bounds its own query at storageStatTimeout — without that deadline a probe
		// blocked behind ACCESS EXCLUSIVE would stall every join behind it, and the joins
		// are serial.
		join("sync storage sweeper", storageDone)
		join("session sweeper", sessionDone)
		join("pairing sweeper", pairingDone)
		join("presence sweeper", presenceDone)
	}
}
