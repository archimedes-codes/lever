// The fifth background goroutine: the notification queue's worker, and the wiring
// that decides whether one exists.
//
// WHY THIS FILE IS A FILE OF ITS OWN. main.go is the composition root and it is
// close to AGENTS.md's 600-line breakpoint, so the rule this file follows is the one
// notifications.go's header states: buildNotifier gains ONE call and every other new
// line lands here. notify_worker.go is that file — the conversion, the capability
// shape, the goroutine's body, and the two boot-time facts about the queue.
//
// WHAT IS NOT HERE, AND IT IS THE INTERESTING ABSENCE. NO SECOND LOOP, AND THERE IS
// NO notify.Queue.Run TO CALL. cmd/lever's runNotifyQueue owns the TICK — the
// goroutine, the interval from LEVER_NOTIFY_QUEUE_INTERVAL, the join and the bounded
// final drain on the way out — and it calls notify.Queue.DrainOne once per tick.
// DrainOne IS the one pass: it claims a batch, delivers each row through the fan-out
// and records the outcome, and it is the only loop in the tree. An earlier draft of
// this file said "notify.Queue.Run owns the claiming and the idle tick", and Run was
// deleted rather than wired: a second loop that nothing starts is a second loop that
// ships nowhere, and the property Run's missing-table arm proved is proved here, on
// the loop that actually runs (TestRunNotifyQueueTreatsAMissingTableAsDisabled, over
// runBackgroundSweepers).
//
// THE STATEMENTS DrainOne REACHES THROUGH ARE NOT HERE EITHER. The claim, the
// reschedule, the lease refresh, the send authorization and the infrastructure
// reschedule live in internal/store/store_notify_queue.go; the complete, the park
// and the purge live in store_notify_queue_rows.go, split along that seam when the
// first file crossed AGENTS.md's 600-line tripwire.
//
// NO notifyQueue INTERFACE IS RE-DECLARED HERE EITHER. An earlier draft of this card
// did, and it duplicated notify.QueueStore — two interfaces for one seam. The seam is
// notify.QueueStore and notify.QueueAddress, *store.PG satisfies both structurally,
// and the compiler checks it at the one call to notify.NewQueue below.
//
// THE GOROUTINE'S BODY IS IN notify_worker_loop.go, and the split is AGENTS.md's
// file-size rule applied on the card that added the remote-control wiring: this file
// crossed the tripwire and the seam taken is the one its own header already named —
// the WIRING stays here (the typed-nil conversion, the queue builder, the channel-set
// selection, the boot dead-letter count) and the TICK, the bounded final drain and the
// drain budget's fallback go with the file named for them. Every symbol's signature is
// unchanged and no caller moved.
package main

import (
	"context"
	"log/slog"

	"github.com/archimedes-codes/lever/internal/config"
	"github.com/archimedes-codes/lever/internal/notify"
	"github.com/archimedes-codes/lever/internal/store"
)

// THE SEAM IS `any` ON BOTH SIDES, AND THE CHECK THAT THE TWO ROW SHAPES AGREE IS A
// TEST RATHER THAN A LITERAL — notifications_row_seam_test.go, in this package, the
// one that may name both. It reflects over store.NotificationRow and notify.QueueRow
// and pins the field NAME, the ORDER and the TYPE of each, and it fails when either
// side moves.
//
// WHAT WAS HERE INSTEAD, AND WHY IT IS GONE: a `var _ = func() store.NotificationRow
// { return store.NotificationRow{…} }`, whose own comment conceded the only thing it
// proved — "a struct is assignable to itself". It could not fail on any edit, so it
// was a comment wearing a declaration, and the review that found it was right that a
// check that cannot fail is worse than no check: it reads as coverage. The reflection
// loop above it is the real seam check and it has always been the real one.

// notifyQueueFor converts a store.Store into the *store.PG the notify.Queue needs, or
// nil when there is no database.
//
// WHY A FUNCTION AND NOT AN INLINED ASSERTION is pairingSweeperFor's argument verbatim
// (sweeper_pairing.go), and both halves of it apply unchanged:
//
//   - It is TESTABLE. The assertion this replaces was unreachable by every test in
//     cmd/lever, and neutralising it left the suite green. As a named function with a
//     type in its signature, both halves of the conversion are one call away from a
//     test: TestNotifyQueueForPinsTheTypedNilConversion asserts a *store.Disabled
//     yields nil and a *store.PG does not.
//   - run() already does the identical thing for the pairing sweeper one line away,
//     and a second inlined assertion would be a second place to get it wrong.
//
// WHAT THE NIL MEANS, and why it is not defensive noise: the conversion IS the
// no-database case. store.Open returns a *store.Disabled exactly when
// LEVER_DATABASE_URL is unset, and a Disabled has no queue at all — the methods
// are on *PG and not on the Store interface. Assigning that nil *store.PG straight
// into an interface field would make the field NON-nil while holding a nil pointer,
// and runBackgroundSweepers would start a goroutine to drain a store that has no
// table.
//
// The guard is DEFENSIVE rather than load-bearing today, for the reason run's own
// comment gives about pairingSweeperFor: store.Open is the only constructor of a
// Store in the tree. It exists so the conversion is checkable now.
func notifyQueueFor(st store.Store) *store.PG {
	if st == nil {
		return nil
	}
	pg, ok := st.(*store.PG)
	if !ok {
		return nil
	}
	return pg
}

// buildNotifyQueue is the ONE call main.go's buildApp makes into this file, and it
// returns nil for the one cause that makes a queue impossible: no database.
//
// THE FOURTH ARGUMENT IS THE PER-USER CHANNEL RESOLVER. buildApp passes the value
// newNotifyCredentialResolver returns — a real nil when there is no database, no
// master key, or no configured cipher. A real nil means the queue delivers over
// the deployment channels alone; a typed-nil interface would make the queue call
// ChannelsForUser on a nil pointer, which is why the resolver builder returns a
// real nil rather than a nil *notifyCredentialResolver wrapped in the interface.
//
// THE TWO ARGUMENTS GO THROUGH TWO DIFFERENT SEAMS, and the row-type difference
// between them is why one needs an adapter. QueueAddress is NotifyAddress, which
// resolves a row's recipient AT DELIVERY rather than at submission (0009's section
// 2 — a `to` column would void the at-rest property for one column), and *store.PG
// satisfies it with the identical signature, so pg goes in as-is. QueueStore is
// different: its ClaimNotifications returns []any of store.NotificationRow, and Go
// matches signatures by type identity, so the queue's []any of notify.QueueRow
// cannot be produced by *store.PG without internal/notify importing
// internal/store — which the dependency rule forbids. The adapter in
// notify_queue_adapter.go is where the two packages meet: it converts each row
// field for field and delegates every outcome and purge method.
//
// THE PROSE IS notify.Prose{}, the empty struct that holds the only two fixed
// subject/body pairs in the tree, and inner is the fan-out over every configured
// channel — which on a deployment with no channel configured is a fan-out whose Send
// parks the row rather than pretending it was delivered.
//
// THE CLAIM COMMITS BEFORE THE SEND AND THAT IS NOT THIS FILE'S PROPERTY TO ENFORCE.
// ClaimNotifications is its own committed transaction, so DrainOne sends with NO
// transaction open; store.go's MaxConns of 10 against notify's 10 s send bound would
// otherwise make a held claim a pinned connection per notification. store_notify_queue.go
// (the claim) and queue_loop.go (DrainOne, which sends after the claim has committed)
// are the two files that enforce it, and the comment is recorded here because this is
// the file that wires them together.
func buildNotifyQueue(pg *store.PG, logger *slog.Logger, channels []notify.Notifier, resolver notify.QueueChannelResolver) *notify.Queue {
	if pg == nil {
		// The no-database case, and it is NOT logged here: store.Open has already
		// warned at Warn level that LEVER_DATABASE_URL is unset, and a second line
		// would be the same fact twice — the reason buildPairing's and
		// buildNotifierAddress's nil is silent too.
		return nil
	}
	return notify.NewQueueWithResolver(newQueueStoreAdapter(pg), pg, notify.Prose{}, channels, resolver, logger)
}

// buildNotifyChannels is the fan-out's channel set, and it is ONE call into
// internal/notify rather than a second spelling of the credential check.
//
// The order and the omission rule live in ChannelConfig.Channels; what this function
// adds is the log line an operator needs at boot — WHICH channels are on — and
// nothing else. It is called from buildNotifier rather than from buildApp so that the
// probe and the queue are built from the same configuration in the same pass, and so
// main.go's edit is one line rather than two.
func buildNotifyChannels(cfg *config.Config, logger *slog.Logger) []notify.Notifier {
	channels := notify.ChannelChannels(*cfg, logger)
	if len(channels) == 0 {
		// The no-channel deployment is NOT LOGGED HERE, and the silence is load-bearing:
		// buildNotifier's empty-set branch writes the same fact one layer up, at Warn —
		// "you configured nothing and notifications will not be sent" is a Warn's worth of
		// severity, and TWO lines for ONE fact at two levels is the class of defect
		// notify_worker.go's missing-table arm argues against at length ("an operator in
		// front of TWO lines for one fact"). So this function logs only the positive case
		// it exists for, and the empty-set fact is buildNotifier's alone.
		return nil
	}
	logger.Info("notifications: channels configured", "count", len(channels))
	return channels
}

// deadLetterCountSQL is logDeadLetters' query, named because it is the ONE place this
// file's prose makes a claim that a compiler cannot check: 'dead' is
// 0009_notification_queue.sql's CHECK vocabulary, and a rename THERE is a compile-clean
// change HERE that silently reports zero. The const gives the predicate a name a test
// can point at (TestLogDeadLettersQueryPinsTheDeadPredicate in notify_worker_test.go);
// without it the string lives inline in a method body and no test can see it.
const deadLetterCountSQL = `SELECT count(*) FROM notification_queue WHERE status = 'dead'`

// logDeadLetters reads the parked-row count ONCE at boot and prints it beside
// logStartup's line.
//
// IT IS THE OPERATOR'S ONLY SIGNAL AND IT NEEDS NO METRICS. lever has none today (board
// card #15 is open), and the research's answer to "how does an operator see the dead
// letters" is two greppable lines rather than a UI: one ERROR line per parked row, which
// notify.Queue.park writes, and a fixed `dead_letters: N` in the boot line, which is
// this function. A second restart therefore tells an operator whether anything is
// waiting without a query and without a dashboard.
//
// THE QUERY IS cmd/lever's AND NOT internal/store's, and the reason is that a
// dead-letter INSPECTOR is a new statement on the store seam for a number one log line
// reads — 0009's section 6 names the absence deliberately ("a dead-letter INSPECTOR
// would be the reader for WHERE status = 'dead'"), and this is not that. The SQLSTATE
// arm is the same missing-table fact as the worker's: a deployment that has not run the
// migration gets a zero and a hint rather than a boot failure, because run() never
// applies migrations itself.
//
// IT IS ALSO THE ONE PLACE THIS FILE NAMES THE TABLE'S STATUS VOCABULARY, and that is
// recorded rather than hidden: 'dead' is 0009_notification_queue.sql's CHECK, and a
// rename there is a compile-clean change here that silently reports zero.
func logDeadLetters(ctx context.Context, logger *slog.Logger, pg *store.PG) {
	if pg == nil {
		// No database, no queue, no dead letters — and no line either, for the reason
		// buildNotifyQueue's nil is silent.
		return
	}
	if pg.Pool() == nil {
		// A *PG with no pool is not a state production reaches — store.Open is the only
		// constructor and pgxpool.NewWithConfig would already have failed on an unusable
		// config — but Pool() hands back the nil pointer rather than refusing, so the
		// guard is here rather than in a caller that cannot see it. Ping answers
		// store.ErrDisabled for exactly this case, and this is the same answer.
		logger.Info("notify queue: the dead-letter count is unavailable (no pool)")
		return
	}

	var count int
	err := pg.Pool().QueryRow(ctx, deadLetterCountSQL).Scan(&count)
	if err != nil {
		// The error can name a table and nothing else, and it is logged rather than
		// returned: a boot line missing a number is not a reason to refuse to serve.
		logger.Info("notify queue: the dead-letter count is unavailable", "error", err)
		return
	}

	logger.Info("notify queue: dead letters parked", "dead_letters", count)
}

// THERE IS NO SENTINEL IN THIS FILE FOR "THE QUEUE IS OFF", AND THE ABSENCE IS A
// DECISION rather than an omission: AGENTS.md wants a sentinel for a failure a caller
// branches on, and nothing branches on "the queue is switched off", because that state
// is represented by a nil *notify.Queue rather than by an error. The one sentinel this
// file branches on is notify.ErrQueueTableMissing, declared in the package that detects
// it — and the arm that branches on it returns NIL, because joinSweeper would turn any
// other return into a second ERROR line for a fact the INFO line above already told
// the operator once.
