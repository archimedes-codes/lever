// THE STORAGE TRIPWIRE: the capability interface that names the one catalog read the
// background sweeper set needs, the typed-nil guard that converts a Store into it, and
// the loop that drives one probe per interval.
//
// SPLIT OUT FOR THE SEAM sweeper_pairing.go IS ALREADY NAMED FOR, which is the same one:
// that file is ONE sweeper of the SET in a file named for it, and so is this. What stays
// in sweepers.go is the SET (backgroundSweepers), the function that starts it
// (startBackgroundSweepers) and the session sweeper, whose shape this file's loop copies
// line for line; the JOINS moved out with the group they belong to, into sweepers_join.go,
// which is the half of the seam that owns backgroundSweeperGroup, joinSweeper and
// startAndJoinSweepers. The store's own statement and row type are in internal/store/
// store_sync_storage.go, and the split there is the statement-audit one rather than this
// one: this file owns what cmd/lever DOES with a sample, that file owns where it comes from.
//
// WHAT THIS SWEEPER IS AND WHAT IT IS NOT, stated first because the card it comes from
// asked for a detector and what ships is a log line. THE TRIGGER CANNOT BE AUTHORITATIVE:
// there is no published threshold with a stated denominator, so the deliverable is a line
// labelled LOCAL POLICY that says whether this table is above autovacuum's own trigger.
// It is not a bloat detector, it does not gate anything, and nothing in lever reads its
// output. The value of it is that an operator can see the number BEFORE it becomes urgent
// rather than after — which is the whole of what the card asked for.
//
// AND THAT MAKES THE KNOB'S READ SITE THE SUBJECT OF THIS FILE'S TESTS. A log line is a
// metric's read site only if someone samples it, and the defect this repo has already
// shipped once is a knob that was "parsed, validated, rendered in the startup line and
// read by nothing" (internal/config/config.go's note on LEVER_PRESENCE_SWEEP_INTERVAL).
// So the config field's doc says plainly that nothing scrapes it, and
// cmd/lever/sweeper_storage_loop_test.go's LIE pin proves a non-default period reaches the
// ticker.
//
// WHAT IT DELIBERATELY DOES NOT DO. No pgstattuple: it always full-scans and it does not
// walk TOAST, and it is not in postgres:16-alpine anyway, so a probe that called one would
// fail on every deployment it was meant to measure. No /metrics endpoint and no registry:
// prometheus/client_golang would be a FIFTH direct dependency against the settled four, and
// AGENTS.md routes a fifth direct dependency to the board. No mutable per-sweeper state,
// for the reason
// sweeper_pairing.go records against a latch: a latched record goes stale on a restart, so
// the one time an operator looks at a freshly booted process the line is missing.
package main

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/archimedes-codes/lever/internal/store"
)

// syncStorageSweeper is the one capability the storage tripwire needs. It is a
// method on *store.PG alone, never on store.Store: the Store interface is four
// methods and has not grown since 0002, so Disabled gains no stub and "the server
// boots with no Postgres" holds by construction.
type syncStorageSweeper interface {
	// SyncStorageStat samples sync_records' storage and autovacuum state, and
	// reports found == false when the table is absent — which is a fact about the
	// deployment and not a failure to read it.
	SyncStorageStat(ctx context.Context) (store.SyncStorageStat, bool, error)
}

// syncStorageSweeperFor converts a store.Store into the syncStorageSweeper capability
// run()'s background sweepers need, or nil when the store has no probe.
//
// IT IS A FUNCTION AND NOT AN INLINED ASSERTION, on pairingSweeperFor's reasoning
// (sweeper_pairing.go): the assertion it replaces is unreachable by every test in this
// package, and neutralising it once left the whole suite green. As a named function with
// a type in its signature, both arms of the conversion are one call away from a test, and
// TestTheStorageSweeperTypedNilGuardKeepsADisabledStoreOutOfTheInterface is that test.
//
// WHAT THE NIL MEANS: this is the no-database case. store.Open returns a
// *store.Disabled exactly when LEVER_DATABASE_URL is unset, and a Disabled has no probe
// at all — SyncStorageStat is on *PG and not on the Store interface, so there is nothing
// to adapt. Assigning that nil *store.PG straight into an interface field would make the
// field NON-nil while holding a nil pointer, and runBackgroundSweepers would start a
// goroutine to probe it.
//
// The guard is DEFENSIVE rather than load-bearing today, for the reason pairingSweeperFor's
// comment gives: store.Open is the only constructor of a Store in the tree, and a *PG it
// returns always has a pool. This exists so the conversion is checkable now, before a
// second Store implementation makes it matter.
func syncStorageSweeperFor(st store.Store) syncStorageSweeper {
	if st == nil {
		// A nil Store has no probe. Reachable only from a caller that skipped
		// store.Open, which main never does — but the alternative is handing
		// runBackgroundSweepers an interface holding a nil pointer, which is the
		// exact shape this conversion exists to prevent.
		return nil
	}
	pg, ok := st.(*store.PG)
	if !ok {
		return nil
	}
	return pg
}

// storageStatTimeout bounds the probe. The query is a catalog read, but
// pg_relation_size takes ACCESS SHARE on the relation, so it BLOCKS behind any
// ACCESS EXCLUSIVE holder — a `VACUUM FULL sync_records`, a `REINDEX TABLE`, an
// `ALTER TABLE`, or a future card's repack swap. joinSweeper waits with no timeout
// and run() holds `defer a.store.Close()` behind every join, so an unbounded probe
// does not delay one sweep: it hangs the WHOLE background set at shutdown, because
// all seven joins are serial. Every other sweeper here is safe without a deadline
// because its work is a bounded statement; a probe blocked on a lock is not.
//
// Both halves are needed. WithoutCancel keeps the in-flight probe from being
// aborted by the cancellation that ends the loop (sweepPairingCodes' "Without cancel,
// deliberately" comment is the reasoning, which holds for a probe exactly as it holds for
// a DELETE); the timeout is what makes a blocked probe finish at all.
//
// TWO SECONDS, WHICH IS /readyz's readyTimeout (internal/server/
// handlers_readiness.go) AND NOT A ROUND NUMBER PICKED HERE: the same reasoning applies
// to both, and it is the reason both are bounded at all — a probe that polls must
// answer, and a database that will not answer inside the window is not answerable.
//
// TestSweepStorageStatDoesNotOutliveItsDeadline drives this constant rather than
// commenting on it: a sweeper whose SyncStorageStat blocks until its context is done has
// to come back inside the bound, and without that test the number is a sentence.
const storageStatTimeout = 2 * time.Second

// autovacuumVacuumScaleFactor and autovacuumVacuumThreshold are autovacuum's OWN trigger
// at PostgreSQL's documented default autovacuum_vacuum_scale_factor of 0.2, with
// autovacuum_vacuum_threshold defaulting to 50. The tripwire below is that expression
// evaluated against the observed estimate rather than a threshold picked by eye.
//
// IT SCALES WITH TABLE SIZE BY DESIGN, which is why an absolute dead-tuple PERCENTAGE is
// the wrong shape for this table: a 4,000-row table at 43% dead is fine and a 50M-row
// table at 4% is fine, and a percentage calls the first an emergency while calling the
// second nothing at all.
//
// THE NUMBER IS LOCAL POLICY AND NOT A COMMUNITY STANDARD: the PostgreSQL documentation
// contains no bloat threshold of any kind, published figures span 10% to "above 100%", and
// they disagree because they use different denominators — three of which can differ by
// 2-3x on one table (reltuples against n_live_tup against a heap-only dead count that
// cannot see TOAST). What makes the expression worth printing is that it is the trigger
// the DATABASE already acts on, so an operator reading a tripwire of 1 knows autovacuum has
// not kept up rather than that some vendor drew a line at 20%. The constants themselves are
// NOT a local choice and are not to be tuned here: they are autovacuum's documented
// defaults, and the only local decision is to stop evaluating them against a sentinel.
const (
	autovacuumVacuumScaleFactor = 0.2
	autovacuumVacuumThreshold   = 50
)

// sweepStorageStat performs one probe and logs the outcome. It is sweepPairingCodes' shape
// with four arms instead of two, and the ladder is the property rather than the mechanics:
//
//   - a disabled store is a CONFIGURATION at Info and reports no count.
//   - any other error is a FAULT at Error, and carries the store's text.
//   - an absent table is a FACT about the deployment at Info, and reports no sizes. The
//     precedent is TestRunBackgroundSweepersTreatsAMissingTableAsDisabled (in
//     notify_worker_missing_table_test.go), whose reason is that joinSweeper logs Error
//     for anything that is not context.Canceled, so a non-disabled path would double-log on
//     top of whatever the Info line said.
//   - success is ALWAYS at Info, never Debug: a metric that is never sampled is the LIE
//     defect this sweeper exists not to repeat, and a Debug-level line on a deployment
//     logging at the default level is exactly that.
//
// THE SECRET RULE IS THE ONE sweepPairingCodes states and it is stricter here only in
// that nothing is logged from the sample's provenance: the record carries SIZES and
// COUNTERS. The probe's projection has no payload column, and a future edit adding a
// `length(payload)` column or a content hash must not reach this line — AGENTS.md's rule
// that secrets are never logged, pointed at a sweeper that never sees a row.
//
// See sweepSessions and sweepPairingCodes for what the context parameter is and why the
// probe does not run under it directly.
func sweepStorageStat(ctx context.Context, logger *slog.Logger, sweeper syncStorageSweeper, now time.Time) {
	qctx, cancelQuery := context.WithTimeout(context.WithoutCancel(ctx), storageStatTimeout)
	defer cancelQuery()

	stat, found, err := sweeper.SyncStorageStat(qctx)
	if err != nil {
		// ErrDisabled is a CONFIGURATION, not a fault, and telling the two apart is the
		// whole reason this arm exists — sweeper_pairing.go's ErrDisabled paragraph is the
		// argument, and the reason it is logged PER PROBE rather than once per process is
		// there too: a once-per-process latch needs mutable state, and a latched record
		// goes stale on a restart.
		//
		// UNREACHABLE FROM PRODUCTION TODAY, stated so nobody reads this as a live path:
		// syncStorageSweeperFor only ever yields a *store.PG that store.Open built from a
		// configured URL, and that pool is non-nil by construction. It becomes reachable the
		// day a second Store implementation or a pool-less *PG appears.
		if errors.Is(err, store.ErrDisabled) {
			logger.Info("sync storage: not sweeping (no database is configured)")
			return
		}
		// The error carries the store's text, which names a catalog relation. It is
		// logged, never rendered, and no row content is anywhere near it.
		logger.Error("sync storage: stat failed", "error", err)
		return
	}
	if !found {
		// to_regclass found nothing: migration 0007 is not applied. Info and no sizes,
		// and the migration is named because that is what the operator has to do about it.
		logger.Info("sync storage: sync_records is absent (migration 0007 not applied)")
		return
	}

	// THE SIZES FIRST AND SPLIT, because the split IS the signal: pg_relation_size is the
	// main fork only and cannot see TOAST by definition, while a dead payload costs a whole
	// sealed record in roughly two TOAST chunk rows. A heap-only reading of this table is
	// blind on the order of 40x, which is internal/store's arithmetic and the reason
	// total_bytes sits beside heap_bytes rather than replacing it.
	logger.Info("sync storage: sync_records",
		"heap_bytes", stat.HeapBytes,
		"toast_bytes", stat.ToastBytes,
		"total_bytes", stat.TotalBytes,
		"live_est", stat.LiveEst,
		"dead_tup", stat.StatDeadTup,
		// DIAGNOSTIC ONLY, AND IT DOES NOT FEED tripwire — the comment has to say why,
		// because a ratio beside a threshold reads as an input to it. A 0% HOT rate is a
		// STRUCTURAL property of this schema rather than a measurement of load: an upsert
		// on PRIMARY KEY (user_id, record_id) fails HOT's indexed-column condition (a HOT
		// update may not change any indexed column, and record_id is one), and 0007 §7
		// adds no second index for the planner to exploit. So the number does not vary and
		// cannot be a signal that changes. It is logged because an operator reading the line
		// wants to CONFIRM that finding on their own table rather than take this comment's
		// word for it.
		//
		// THE DIVISION IS GUARDED AND THAT IS NOT OPTIONAL: n_tup_upd is 0 on a fresh
		// table, and a ratio is undefined when its denominator is zero — so the zero case
		// is answered with 0 explicitly, and it must come out FINITE. A NaN or an Inf here
		// would not survive the JSON record an operator's log shipper parses.
		"hot_upd_ratio", hotUpdateRatio(stat.NTupHotUpd, stat.NTupUpd),
		"autovacuum_age_s", autovacuumAgeSeconds(stat.LastAutovacuum, now),
		"autovacuum_count", stat.AutovacuumCount,
		// THE TRIPWIRE, DERIVED RATHER THAN PICKED: autovacuum's own trigger at its
		// default scale factor, evaluated against the observed estimate. A NUMBER AND NOT
		// A BOOL, and not a ratio either: 1 = above the trigger, 0 = below it, -1 = UNKNOWN
		// because reltuples is the sentinel. deadTupleTripwire carries the argument for the
		// third value, and the short of it is that a bool printed beside a -1 denominator
		// reads as a verdict rather than as arithmetic on something that is not a row count.
		// A ratio is refused for a second reason: n_dead_tup excludes TOAST, so a
		// dead/total fraction of this table would carry two or three decimal places of a
		// number whose denominator is missing the bytes that actually grew.
		"tripwire", deadTupleTripwire(stat),
		// THE DERIVATION ON THE LINE AND NOT ONLY IN THE COMMENT, so the reader can tell a
		// measured threshold from an unavailable one. On the sentinel path it says so in
		// words, which is the whole point of the tri-state: the number alone cannot carry
		// "there is no denominator".
		"tripwire_reason", tripwireReason(stat),
	)
}

// hotUpdateRatio is n_tup_hot_upd over n_tup_upd, and it is 0 rather than undefined when
// no update has been seen.
//
// The guard exists for the fresh table: n_tup_upd is 0 until the first update lands, and
// a Go division by zero on integers PANICS — which would take the sweeper's goroutine, and
// therefore the join behind it, down with it. The zero answer is the honest one: nothing
// has landed HOT because nothing has been updated.
func hotUpdateRatio(hotUpd, totalUpd int64) float64 {
	if totalUpd == 0 {
		return 0
	}
	return float64(hotUpd) / float64(totalUpd)
}

// autovacuumAgeSeconds is how long ago autovacuum last ran on the relation, in whole
// seconds, and -1 when it has never run.
//
// MINUS ONE RATHER THAN ZERO, and the pointer is what makes the distinction possible:
// last_autovacuum is NULL until the first run, which is also the most likely time an
// operator runs the probe. An age of 0 would read as "vacuumed moments ago", which on a
// table autovacuum has never touched is the opposite of the truth.
func autovacuumAgeSeconds(last *time.Time, now time.Time) int64 {
	if last == nil {
		return -1
	}
	// FLOOR DIVISION WOULD ROUND A NEGATIVE AGE UP, and a clock skew between the
	// database and this process can make last_autovacuum marginally in the future.
	// Truncating toward zero reports that as 0, which reads as "just now" — close enough
	// to the truth to be right, and not the misleading -1.
	if age := now.Sub(*last); age > 0 {
		return int64(age / time.Second)
	}
	return 0
}

// deadTupleTripwire reports whether the table is materially above autovacuum's own
// trigger: dead_tup > threshold + scale_factor * reltuples.
//
// It is derived from the constants above rather than from a percentage, and the constants
// carry the argument for why a percentage is the wrong shape here. reltuples is an
// ANALYZE-maintained ESTIMATE and can lag the table by any number of writes, which is why
// the comparison is against the same estimate autovacuum itself would use rather than
// against a count: the question is "has the system kept up", and the system's own answer
// to that question is this expression.
//
// IT IS AN INT AND NOT A BOOL, and the third value is the reason: 1 = above the trigger,
// 0 = below it, -1 = UNKNOWN. A bool cannot express the third case, and the third case is
// the one a fresh deployment lands in: pg_class.reltuples is -1 until the first ANALYZE,
// so the threshold below evaluates to 49.8 and the comparison becomes "dead_tup > 49.8" on
// a table of ANY size. This tree has measured that state rather than imagined it —
// internal/store/store_sync_storage_harness_test.go labels live_est = -1 as the sentinel
// and records observing it post-seed — so a bool printed beside those numbers would be
// arithmetic on a value that is not a row count, wearing the shape of a verdict.
//
// -1 IS THE SAME SENTINEL autovacuumAgeSeconds already reports for a NULL last_autovacuum,
// which is what makes the pair readable on one line: both fields answer "never measured".
// The reason travels with the value in the record's tripwire_reason rather than only in
// this comment, because a reader of the log line has neither this comment nor the runbook.
func deadTupleTripwire(stat store.SyncStorageStat) int {
	if stat.LiveEst < 0 {
		return -1
	}
	threshold := float64(autovacuumVacuumThreshold) +
		autovacuumVacuumScaleFactor*float64(stat.LiveEst)
	if float64(stat.StatDeadTup) > threshold {
		return 1
	}
	return 0
}

// tripwireReason is the derivation the tripwire number was computed from, spelled out on
// the record rather than left in a comment: the two arms are not the same question, and one
// of them is not an answer at all. It is what keeps a reader of the line from reading
// "tripwire": -1 as a verdict about a table rather than as arithmetic on a denominator that
// does not exist.
func tripwireReason(stat store.SyncStorageStat) string {
	if stat.LiveEst < 0 {
		return "reltuples is -1: no ANALYZE has run, so there is no denominator"
	}
	return "autovacuum_vacuum_threshold + scale_factor x reltuples"
}

// runStorageStatLoop is the ticker runBackgroundSweepers' storage goroutine runs. It is
// runPairingSweeperLoop copied line for line, INCLUDING THE ZERO-INTERVAL BRANCH:
// time.NewTicker(0) PANICS, and config.Load refusing zero does not protect a hand-built
// Config, so a zero interval has to wait on ctx instead of constructing a ticker. That
// branch probes once on the way out and returns ctx.Err(), which is the same contract
// ratelimit.Memory.Run holds and the session and pairing loops hold.
func runStorageStatLoop(ctx context.Context, logger *slog.Logger, sweeper syncStorageSweeper,
	interval time.Duration,
) error {
	if interval <= 0 {
		<-ctx.Done()
		sweepStorageStat(ctx, logger, sweeper, time.Now())
		return ctx.Err()
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			sweepStorageStat(ctx, logger, sweeper, time.Now())
			return ctx.Err()
		case tick := <-ticker.C:
			sweepStorageStat(ctx, logger, sweeper, tick)
		}
	}
}
