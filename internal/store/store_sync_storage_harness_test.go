//go:build integration

package store

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// THE BLOAT HARNESS: a corpus shaped like the real one, rewrites through the
// real upsert, one `VACUUM`, and the three sizes read before and after through
// Task 1's probe (store_sync_storage.go).
//
// WHY THIS IS A TEST AND NOT A SHELL SCRIPT. The tree has no `scripts/` or
// `hack/` directory and zero `.sh` files, so a measurement delivered as a shell
// command would have no runner in it — and "no runner" is precisely how the
// measurement this card exists to replace became unreproducible. Every bloat
// number in docs/research/total-sync-no-gc-reclaim.md is inference from
// documented constants, and that report's own Gaps section opens by saying so:
// "No Postgres is available on this machine … every number in this report that
// concerns actual bloat is inference from documented constants, not a
// measurement." A harness that ships as `go test -tags integration` skips when
// LEVER_DATABASE_URL is unset (store_integration_test.go's three-line pattern),
// runs against whatever the operator points it at, and prints its numbers
// through the runner that runs everything else. Adding a scripts/ directory for
// one measurement would be a convention change and that belongs on the board.
//
// ONE EXCEPTION TO THAT PATTERN, AND IT IS THE LAST TEST IN THIS FILE: the on-demand
// measurement pass, TestSyncStorageMeasurementQueries, is gated on
// LEVER_STORAGE_MEASURE_URL rather than on LEVER_DATABASE_URL. The harness above is
// safe to point at whatever the environment holds because it creates a private
// schema and migrates it; the measurement pass connects to the database as given
// and reads the DEPLOYMENT's own tables, so it takes a name no make target sets.
//
// WHAT IT IS AND WHAT IT IS NOT. It MEASURES; it does not GATE. Nothing here
// asserts a bloat percentage: the point is to find out what the number is, and a
// test that asserted 40% dead would be inventing the thing it exists to measure.
// Nothing here fails on a MEASUREMENT OUTCOME either — not a ratio, not a verdict
// band, and not a HOT rate that disagrees with a prior finding. A result that
// contradicts what the design believed is the most valuable line this harness
// prints, and reddening CI over it would train readers to ignore red.
//
// THE RULE, so the next reader does not have to re-derive it: VALIDITY GUARDS
// FAIL; RESULTS REPORT. A guard fires only when the run itself is invalid — a
// corpus of the wrong shape, rewrites that did not land, a statistic the rule
// cannot be computed from — because past that point every number describes
// nothing. A result reports, in every direction, including when it contradicts
// the design.
//
// So the assertion this file is most often read for — the corpus's SHAPE — is a
// guard, not a result:
//
//   - ToastBytes > 0 on the seeded corpus. Below the 2,032-byte crossover
//     (heaptoast.h at 8 kB pages; the tree's own figure is
//     docs/research/total-sync-design.md:75-76) the table gets NO TOAST RELATION
//     AT ALL, and the design measured exactly that shape — "86,000 × 1.5 KB gives
//     a 134 MB heap, 139 MB total, no TOAST" (total-sync-design.md:80-82).
//     pg_relation_size(0) answers 0 rather than erroring, so nothing downstream
//     would flag it: the harness would read ToastBytes = 0, conclude "no TOAST,
//     therefore no bloat", and print a FALSE NEGATIVE that looks like a clean
//     result. That is the failure this assertion exists to prevent.
//
// The HOT finding is the other thing a reader expects to be an assertion, and it
// is not one. n_tup_upd == 0 after the rewrites IS a guard — the rewrites did not
// land, so every number after that point describes nothing, and the finding is
// UNTESTED rather than confirmed. But n_tup_hot_upd being NON-zero is a RESULT:
// it reports that the structural-non-HOT finding is contradicted as stated, which
// is exactly the kind of output this harness exists to produce. Every run so
// far has measured a non-zero HOT rate, and logStorageHarnessHOTVerdict is the
// canonical record of the rates — each one carried with the corpus and the
// pass count it was measured at, because a bare percentage is not comparable
// across the two — and of the mechanism: HOT is a property of free page space
// on this table, not of the schema's indexed-column condition. See
// docs/runbooks/sync-records-storage.md, "Two findings that the run corrected
// rather than confirmed".
//
// Nothing else here fails on a result either. A corpus with no bloat prints a
// verdict saying the card's premise is unproven and the run is green; a HOT rate
// that disagrees with the design prints a contradiction and the run is green.
//
// THE RUNBOOK THIS MEASUREMENT FEEDS is
// docs/runbooks/sync-records-storage.md, which is the operator-facing half: what
// the sweeper's log line means, why n_dead_tup alone is not the answer, and what
// to do when the tripwire fires.

// THE CORPUS SHAPE. `sessions | 4,387` and `messages | 85,816` is the measured
// rows/MB table at docs/research/total-sync-design.md:41-49, and 85,816 rows is
// the count every scratch measurement in that file was taken at. This harness
// writes ONE user's corpus at that row count rather than 4,387 users' worth, and
// that is deliberate: a per-user corpus is what keeps the numbers comparable with
// the ones being checked, because all of them were taken on one corpus of 86,000
// rows.
const (
	// storageHarnessRows is the corpus's row count. 85,816 rows × 2.4 kB is
	// ~206 MB of payload and a few minutes of writing, which a machine that
	// cannot spare can reduce through storageHarnessRowsOverride — and a reduced
	// count is reported loudly, because quoting the sizes without the count is
	// how a measurement turns into a fiction.
	storageHarnessRows = 85_816
	// storageHarnessRowsFloor is what the override may not go below: a corpus
	// too small for its rewrite count produces no measurable dead tuples, and
	// the run would then report "no bloat" for a reason that has nothing to do
	// with this table's behaviour. 20,000 is the floor a 12-pass × 25% rewrite
	// schedule still produces measurable churn on — measured, at that count.
	storageHarnessRowsFloor = 20_000
	// storageHarnessPayloadBytes is ~2.4 kB: above the 2,032-byte crossover with
	// ~370 bytes of margin, so no row can land underneath it by accident. See
	// DEVIATION TWO below.
	storageHarnessPayloadBytes = 2_400
	// storageHarnessRewrites is how many times a fraction of the corpus is
	// re-pushed. 32 passes over 25% is ~686,000 in-place updates, which is the
	// churn that produces the dead tuples, and the number is NOT arbitrary:
	// HOT needs free space on the SAME PAGE as the row it updates, a freshly
	// written heap has none, so the measured rate is a function of how much
	// churn has already gone through the file and rises as free pages appear.
	// No rate is restated here on purpose: logStorageHarnessHOTVerdict
	// computes it from the live SyncStorageStat at run time and logs it, and
	// that is the canonical record — a figure quoted here goes stale the next
	// run.
	storageHarnessRewrites = 32
	// storageHarnessRewritePercent is the fraction of the corpus re-pushed per
	// pass.
	storageHarnessRewritePercent = 25
	// storageHarnessBatch is the records-per-push size, and therefore also the
	// transaction size: UpsertSyncRecords runs ONE INSERT per record inside one
	// transaction, so a batch of 500 is 500 statements and one commit.
	storageHarnessBatch = 500
	// toastCrossoverBytes is the 2,032 raw bytes at which a value goes
	// out-of-line, from heaptoast.h at 8 kB pages. A constant rather than prose
	// restated at each use, because the harness's whole shape argument turns on
	// it.
	toastCrossoverBytes = 2_032
	// storageHarnessTimeout bounds the whole run — seed, rewrites, VACUUM and
	// both samples. A run that outlives its deadline leaves the pool with a
	// backend still writing, and an unbounded test hangs the integration suite
	// for whoever runs it next. An hour is the honest budget, not a round one.
	storageHarnessTimeout = time.Hour
)

// THE TWO DEVIATIONS FROM THE MEASURED CORPUS. Both are stated here rather than
// left for a reader to discover, because a reader who compares this file against
// docs/research/total-sync-design.md:60 and finds no resemblance will otherwise
// conclude the corpus was faked. BOTH move the harness toward a TOAST-bearing
// table, which is the whole point, and BOTH are recorded with what they cost.
//
// DEVIATION ONE — THE PAYLOADS ARE INCOMPRESSIBLE, drawn from crypto/rand. The
// real corpus is sealed AES-GCM output (ADR 0007 §10, the blob layout
// nonce(12) ‖ ciphertext ‖ tag(16)), and sealed data is what the design measured
// TOAST compression failing on: "TOAST compression buys nothing for sealed
// payloads: 16 MB stored for 16 MB of input, pglz and lz4 identically"
// (total-sync-design.md:77-79). Random bytes reproduce that measurement. REPEATED
// bytes would not: PostgreSQL's TOAST tries pglz FIRST, so a compressible payload
// collapses into a handful of chunk rows and the harness would report a
// toast_bytes far below the real corpus's — a bloat number that does not
// reproduce. The deviation runs in the direction that makes the number WORSE,
// which is the safe direction for a measurement.
//
// DEVIATION TWO — THE LENGTH IS FIXED AT ~2.4 kB AND NOT DRAWN FROM THE MEASURED
// DISTRIBUTION. The measured distribution is "median 1,479 B, p90 10,614, p99
// 49,853, max 129,491" (total-sync-design.md:60); the same range appears as
// "records range from 1.5 kB to 129 kB" at
// internal/store/store_sync_records_sql.go:71 and at ADR 0007 §9. THE MEASURED
// MEDIAN, 1,479 B, IS BELOW THE 2,032-BYTE CROSSOVER, so a distribution-faithful
// corpus puts its bulk in the heap and its TOAST relation is small — and the
// design measured that extreme directly: "86,000 × 1.5 KB gives a 134 MB heap,
// 139 MB total, no TOAST" (total-sync-design.md:80-82). Flooring every payload
// just above the crossover is a DEPARTURE from :60, and it is the departure that
// lets this harness see the payload at all.
//
// WHAT THE SECOND ONE COSTS, so the number can be weighed rather than trusted:
// the real corpus's 85,816 rows carry 408 MB, about 4.9 kB a row, against this
// harness's fixed 2.4 kB — so the harness's ABSOLUTE sizes are NOT comparable
// with the design's 408 MB figure. Its RATIOS are, because both deviations move
// where the bytes sit rather than how many rows are rewritten. Note also that a
// fixed 2.4 kB is NOT the distribution's p99: the p99 is 49,853 B and 129,491 B
// is the MAX, a 2.6× gap the two are easy to conflate.

// storageHarnessRowsOverride reduces the corpus on a machine that cannot spare
// the disk or the minutes. Named for what it does rather than for a letter.
const storageHarnessRowsOverride = "LEVER_SYNC_STORAGE_HARNESS_ROWS"

// TestSyncStorageHarnessMeasuresBloat seeds the corpus, rewrites a fraction of
// it, vacuums, and prints the sizes before and after along with the decision
// rule's verdict.
//
// IT NEVER FAILS ON A RESULT. Its few failures are all VALIDITY GUARDS — a corpus
// of the wrong shape, rewrites that did not land, or an error on the way — and a
// measurement that contradicts a prior belief is logged loudly and the run stays
// green. The rule is stated in full in the file header and at the one place a
// future reader is most likely to "restore" it: logStorageHarnessHOTVerdict.
func TestSyncStorageHarnessMeasuresBloat(t *testing.T) {
	pg := openLivePG(t)
	ctx := t.Context()
	runCtx, cancel := context.WithTimeout(ctx, storageHarnessTimeout)
	defer cancel()

	// AUTOVACUUM OFF FOR THE DURATION OF THE RUN, as a TABLE storage parameter
	// rather than a session GUC: `SET autovacuum = off` suppresses only this
	// session's own actions, and autovacuum is a background worker that never
	// sees this session's GUCs. reltuples is ANALYZE-maintained and the tripwire
	// the sweeper prints is derived from it, so a table re-estimated and
	// compacted underneath the measurement would produce a "before" that
	// describes a different table from the "after". RESET in the cleanup, so a
	// later run against this schema is not silently left unvacuumed.
	if _, err := pg.Pool().Exec(runCtx, `ALTER TABLE sync_records SET (autovacuum_enabled = off)`); err != nil {
		t.Fatalf("disabling autovacuum on sync_records for the run returned an error: %v", err)
	}
	t.Cleanup(func() {
		_, _ = pg.Pool().Exec(context.WithoutCancel(runCtx),
			`ALTER TABLE sync_records RESET (autovacuum_enabled)`)
	})

	rows := storageHarnessRows
	if raw := os.Getenv(storageHarnessRowsOverride); raw != "" {
		var n int
		if _, err := fmt.Sscanf(raw, "%d", &n); err != nil {
			t.Fatalf("%s = %q is not an integer: %v", storageHarnessRowsOverride, raw, err)
		}
		if n > storageHarnessRows {
			t.Fatalf("%s = %d is above the measured corpus's %d rows: the design "+
				"measured every figure it is being compared against at that count, "+
				"so a larger corpus would not be comparable with them",
				storageHarnessRowsOverride, n, storageHarnessRows)
		}
		if n < storageHarnessRowsFloor {
			t.Fatalf("%s = %d is below %d: a corpus that small produces no measurable "+
				"dead tuples under %d rewrite passes, and the run would then report "+
				"'no bloat' for a reason that has nothing to do with this table's "+
				"behaviour", storageHarnessRowsOverride, n, storageHarnessRowsFloor,
				storageHarnessRewrites)
		}
		if n < storageHarnessRows {
			t.Logf("WARNING: %s = %d, BELOW the measured corpus's %d rows. Every number "+
				"this run reports is about a smaller corpus than the real one; quote the "+
				"count beside the sizes or the run means nothing. Set it to %d for the "+
				"measured corpus.", storageHarnessRowsOverride, n, storageHarnessRows,
				storageHarnessRows)
		}
		rows = n
	}

	user := syncTestUser(runCtx, t, pg, "sync-storage-harness").ID
	before, seeded, err := seedSyncStorageHarnessCorpus(runCtx, pg, user, rows)
	if err != nil {
		t.Fatalf("seeding the corpus returned an error: %v", err)
	}
	if seeded != rows {
		t.Fatalf("the seed wrote %d records and asked for %d: the corpus is incomplete, "+
			"so every number below is about a partial corpus", seeded, rows)
	}

	// THE SHAPE ASSERTION, and the one in this file that is not about bloat. Had
	// the payloads landed under the crossover the table would have NO TOAST
	// RELATION, every number below would describe a heap holding whole rows, and
	// the run would print a false "no bloat" nothing downstream flags — because
	// pg_relation_size(0) answers 0 instead of erroring.
	if before.ToastBytes <= 0 {
		t.Fatalf("ToastBytes = %d on a seeded corpus whose every payload is %d bytes, "+
			"above the %d-byte TOAST crossover: the corpus is the WRONG SHAPE and every "+
			"number this harness would now report is about the wrong table. heap_bytes = "+
			"%d, total_bytes = %d, live_est = %d, rows = %d. A table with no TOAST "+
			"relation reports 0 rather than an error, so this would otherwise read as "+
			"'no TOAST, therefore no bloat'.",
			before.ToastBytes, storageHarnessPayloadBytes, toastCrossoverBytes,
			before.HeapBytes, before.TotalBytes, before.LiveEst, rows)
	}

	// AND THE CORPUS IS ACTUALLY IN THE TABLE, which ToastBytes > 0 does not
	// prove: a TOAST relation left over from an earlier run in this schema would
	// satisfy it. n_live_tup is eventually consistent and heap-only, so the floor
	// is 5% and not an exact count — and the 5% is not a guess, it is the gap
	// OBSERVED on this harness's first run, where the post-seed sample reported
	// n_live_tup = 80,500 for a corpus of 85,816 with no error anywhere. An exact
	// assertion would have failed on a statistic lagging rather than on a corpus
	// missing, which is the difference between a measurement and a flake.
	if before.StatLiveTup < int64(rows)/20 {
		t.Fatalf("n_live_tup = %d against %d rows seeded: the corpus is not in the "+
			"table, so every number below describes something else.",
			before.StatLiveTup, rows)
	}

	// AND live_est IS NAMED AS THE SENTINEL WHEN IT IS ONE, because pg_class.reltuples
	// is -1 until the first ANALYZE and -1 read as a size is worse than -1 read
	// as nothing. Observed on this harness's first run: the seed leaves reltuples
	// at -1 and relpages at the sentinel too, and the probe reports both without
	// complaint, so a reader of a log line would see "live_est = -1" and have to
	// know why. It is the same estimate the sweeper's tripwire is derived from,
	// which makes it worth saying out loud rather than leaving to a reader who
	// has read store_sync_storage.go.
	liveEst := fmt.Sprintf("%d", before.LiveEst)
	if before.LiveEst < 0 {
		liveEst = fmt.Sprintf("%d (THE SENTINEL: reltuples is -1 until the first "+
			"ANALYZE, and a freshly created table has never been analyzed — this is "+
			"what the tripwire's denominator reads on a table nobody has analyzed)",
			before.LiveEst)
	}
	t.Logf("corpus seeded: rows written = %d (the probe's n_live_tup reads %d and its "+
		"live_est reads %s — BOTH ARE EVENTUALLY-CONSISTENT STATISTICS, so the row "+
		"count the decision rule uses is the one written, not the one observed)\n"+
		"    payload = %d B each = %s of payload, incompressible and every payload "+
		"above the %d-byte crossover\n"+
		"    heap_bytes = %d (%s)   toast_bytes = %d (%s)   total_bytes = %d (%s)",
		seeded, before.StatLiveTup, liveEst,
		storageHarnessPayloadBytes,
		humanBytes(int64(seeded)*storageHarnessPayloadBytes), toastCrossoverBytes,
		before.HeapBytes, humanBytes(before.HeapBytes),
		before.ToastBytes, humanBytes(before.ToastBytes),
		before.TotalBytes, humanBytes(before.TotalBytes))

	// THE REWRITES. UpsertSyncRecords is the in-place update — upsertSyncRecordSQL
	// is `ON CONFLICT (user_id, record_id) DO UPDATE` — so a re-push is the
	// ordinary churn path (0007 §3) and not an append, which is what makes the
	// dead tuples it produces dead HEAP VERSIONS rather than new rows.
	rewritten, err := rewriteSyncStorageHarnessCorpus(runCtx, pg, user,
		rows, storageHarnessRewrites, storageHarnessRewritePercent)
	if err != nil {
		t.Fatalf("the rewrite passes returned an error after %d in-place upserts: %v",
			rewritten, err)
	}
	t.Logf("rewrote %d passes over %d%% of the corpus = %d in-place upserts, %d "+
		"records per push", storageHarnessRewrites, storageHarnessRewritePercent,
		rewritten, storageHarnessBatch)

	// THE VACUUM, OUTSIDE A TRANSACTION. An explicit `VACUUM` cannot run inside
	// one, and pgx's pool is fine with that PROVIDED no transaction is open on
	// the connection it picks — which is why this is p.Pool().Exec and not a tx.
	// It is the operation the runbook tells an operator to reach for, and it
	// does NOT shrink the file: it makes the space reusable inside it. Sizing
	// that gap is what this whole run is for.
	vacuumStart := time.Now()
	if _, err := pg.Pool().Exec(runCtx, `VACUUM sync_records`); err != nil {
		t.Fatalf("VACUUM sync_records returned an error: %v", err)
	}
	t.Logf("VACUUM sync_records took %s", time.Since(vacuumStart).Round(time.Millisecond))

	after, found, err := pg.SyncStorageStat(runCtx)
	if err != nil {
		t.Fatalf("SyncStorageStat() after the rewrite and vacuum returned an error: %v", err)
	}
	if !found {
		t.Fatalf("SyncStorageStat() reported found == false against a database this " +
			"harness just seeded: the unqualified to_regclass('sync_records') stopped " +
			"resolving through the search path")
	}

	logSyncStorageHarnessSample(t, "BEFORE the rewrites, after the seed:", before)
	logSyncStorageHarnessSample(t, "AFTER  the rewrites and the VACUUM:", after)

	// THE DECISION RULE, run as docs/research/total-sync-no-gc-reclaim.md's Gaps
	// section states it: `heap + toast` ≫ live payload bytes ⇒ real bloat and
	// this card has evidence; ≈ live bytes ⇒ no bloat and the card's premise is
	// unproven. TOAST-INCLUSIVE ON BOTH SIDES, because a heap-only comparison is
	// blind by construction — the payload lives in pg_toast. The denominator is
	// the payload the harness WROTE (seeded rows × 2,400 B) and not the bytes on
	// disk, because the bytes on disk are what is being measured — and not
	// n_live_tup either, because that is a lagging statistic and this harness
	// measured it reading 80,500 for a corpus of 85,816.
	livePayload := int64(seeded) * storageHarnessPayloadBytes
	logStorageHarnessVerdict(t, livePayload, after.HeapBytes+after.ToastBytes, after)

	logStorageHarnessHOTVerdict(t, after)

	// WHAT THIS HARNESS DELIBERATELY DOES NOT DO, so a future reader does not add
	// it: no bloat percentage is asserted (the point is to find the number); no
	// "good" result fails the run (it reports); and no pgstattuple extension is
	// created — no migration in this tree creates one, and the on-demand pass is
	// TestSyncStorageMeasurementQueries' job, not this corpus's.
}

// TestSyncStorageMeasurementQueries is the measurement pass the research named
// three queries for. It runs against whatever LEVER_STORAGE_MEASURE_URL points at and
// ASSERTS NOTHING: it logs what it reads.
//
// IT IS SEPARATE FROM THE HARNESS ABOVE ON PURPOSE, and the difference is who it
// is for. The harness seeds a corpus it owns, in a private schema, on a database
// this package created. These queries are for an OPERATOR to run against a real
// deployment and get a real answer — the deployment's own autovacuum state, its
// own steady state, and its own missing extension.
//
// AND THAT IS ALSO WHY IT HAS ITS OWN VARIABLE AND NOT LEVER_DATABASE_URL. Every other
// integration test in this package is gated on LEVER_DATABASE_URL, which `make
// verify-integration` sets from the Makefile's DATABASE_URL — a DEV/CI value pointing
// at the throwaway container — and which an operator's shell may equally well hold
// pointing at production. Reading that variable here meant `make verify-integration`
// on a machine whose environment carried a production URL connected to production,
// with the only other guard being "some database is configured". So the pass is
// OPT-IN BY A SECOND NAME: it skips unless LEVER_STORAGE_MEASURE_URL is set, which no
// make target sets, and reads the pool from that variable.
//
// THE OPERATOR'S COMMAND IS THEREFORE
//
//	LEVER_STORAGE_MEASURE_URL='postgres://…' go test -tags integration -count=1 \
//	    -run TestSyncStorageMeasurementQueries -v ./internal/store/
//
// which is deliberate friction: the pass is read-only, but it is aimed at a live
// deployment and the name has to be typed by someone who means it. A SKIP IS NOT A
// PASS — `make verify-integration` counts skips separately, and this test is the one
// skip that is EXPECTED to appear there.
func TestSyncStorageMeasurementQueries(t *testing.T) {
	url := os.Getenv("LEVER_STORAGE_MEASURE_URL")
	if url == "" {
		t.Skip("LEVER_STORAGE_MEASURE_URL is unset: the measurement pass runs only against an " +
			"explicitly nominated database, never whatever LEVER_DATABASE_URL points at")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()

	// NOT openLivePG, and the reason is destructive rather than stylistic:
	// openLivePG recreates a private schema and applies every migration into it.
	// Pointed at a real deployment that would be the most destructive thing in
	// this package's integration suite. This test connects to the URL exactly as
	// given — which for a deployment means `public` — and reads.
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		t.Fatalf("pgxpool.New() returned an error for %s: %v", redactURL(url), err)
	}
	defer pool.Close()
	if err := pool.Ping(ctx); err != nil {
		t.Fatalf("the database at LEVER_STORAGE_MEASURE_URL did not answer a Ping: %v", err)
	}

	logStorageHarnessQuery(ctx, t, pool,
		"QUERY 1 — is there bloat, and is HOT happening at all?", `
SELECT n_live_tup, n_dead_tup, n_tup_upd, n_tup_hot_upd, n_tup_newpage_upd,
       last_autovacuum, autovacuum_count
  FROM pg_stat_user_tables WHERE relname = 'sync_records'`)

	// THE TOAST COLUMN IS `pg_size_pretty(pg_relation_size(reltoastrelid))`. The
	// research report's Gaps section carries a doubled `pg_size_pretty(` there,
	// which does not parse; the corrected form is what runs, and the correction
	// is recorded here so nobody copies the broken one back.
	logStorageHarnessQuery(ctx, t, pool,
		"QUERY 2 — THE NUMBER THAT MATTERS: physical vs live, TOAST split out", `
SELECT pg_size_pretty(pg_relation_size(oid))          AS heap,
       pg_size_pretty(pg_relation_size(reltoastrelid)) AS toast,
       pg_size_pretty(pg_total_relation_size(oid))    AS total
  FROM pg_class WHERE relname = 'sync_records'`)

	// QUERY 3 — EXACT DEAD BYTES, ON DEMAND ONLY, NEVER ON A TIMER. ITS ABSENCE
	// IS THE EXPECTED RESULT AND IS REPORTED AS SUCH rather than failed on.
	// pgstattuple is a contrib extension, NO lever migration creates one, and
	// postgres:16-alpine does not ship it, so on a stock server this reports the
	// extension as absent (the SQLSTATE depends on how the argument is spelled —
	// see below). That answer is itself part of the evidence for why pgstattuple
	// cannot be the sweeper's metric, so it is logged as "extension absent" and
	// the run stays green.
	//
	// TWO MORE REASONS IT IS ON DEMAND ONLY, both from the research: it always
	// performs a full-table scan, and it does not walk TOAST —
	// calculate_toast_table_size is reached only from the pg_table_size /
	// pg_total_relation_size path — so pgstattuple('sync_records') measures the
	// HEAP and misses the payload. 3b names the TOAST relation explicitly, which
	// is the only way to see the bytes that matter.
	//
	// THE ARGUMENT IS CAST, AND THE CAST IS WHAT MAKES THE ABSENT-EXTENSION
	// ANSWER READABLE. An extension that is not installed makes the CALL itself
	// unresolvable, so `pgstattuple('sync_records')` answers 42883 "function
	// pgstattuple(unknown) does not exist" — the server has to infer a type for
	// the untyped literal before it can say anything at all. `'sync_records'::regclass`
	// is a known type, so the same absence answers the one an operator will
	// recognise. 3b passes an oid, which is already known, and answers 42883
	// either way. Both SQLSTATEs are treated as "extension absent" and both were
	// observed on postgres:16-alpine (PG 16.16).
	//
	// AND THE ORDER OF THE ERRORS IS ITSELF A LESSON, observed on a database
	// where 0007 has NOT been applied: query 3 answers "relation sync_records does
	// not exist" (42P01) because the ::regclass cast resolves BEFORE the function
	// lookup, while 3b answers "extension not present" because its argument is an
	// oid and no cast is involved. Which absence you are told about depends on
	// the spelling, and neither is a failure.
	logStorageHarnessQuery(ctx, t, pool,
		"QUERY 3 — exact dead bytes, ON DEMAND ONLY (extension absent is the "+
			"expected result on a stock server)", `
SELECT * FROM pgstattuple('sync_records'::regclass)`)
	logStorageHarnessQuery(ctx, t, pool,
		"QUERY 3b — the same over the TOAST relation, which is where the payload is", `
SELECT * FROM pgstattuple((SELECT reltoastrelid FROM pg_class
                            WHERE oid = to_regclass('sync_records')))`)
}

// logStorageHarnessQuery runs one of the research's queries and logs its rows as
// `column = value` pairs, or logs why it could not run. IT ASSERTS NOTHING: a
// query that fails is REPORTED with its own error text rather than failed on,
// because the interesting failures here are the expected ones — an absent
// extension, and a relname matching no row on a database that has not applied
// 0007.
func logStorageHarnessQuery(ctx context.Context, t *testing.T, pool *pgxpool.Pool,
	label, query string,
) {
	t.Helper()

	rows, err := pool.Query(ctx, strings.TrimSpace(query))
	if err != nil {
		// THE EXTENSION CASE, and the only expected failure. 42704 is "does not
		// exist" and on a stock postgres:16-alpine that is the correct answer
		// for query 3.
		if isMissingExtension(err) {
			t.Logf("%s\n    EXTENSION ABSENT — expected on a stock server, and itself "+
				"evidence that pgstattuple cannot be the sweeper's metric: %v", label, err)
			return
		}
		t.Logf("%s\n    COULD NOT RUN: %v", label, err)
		return
	}
	defer rows.Close()

	fields := rows.FieldDescriptions()
	shown := 0
	for rows.Next() {
		vals, err := rows.Values()
		if err != nil {
			t.Logf("%s\n    SCAN FAILED: %v", label, err)
			return
		}
		for i, v := range vals {
			t.Logf("    %s = %v", fields[i].Name, v)
		}
		shown++
		if shown >= 4 {
			// pgstattuple returns one row of a dozen columns, and the TOAST
			// relation's variant returns one row per chunk; neither is worth a
			// thousand lines of log.
			t.Logf("    … further rows suppressed")
			break
		}
	}
	if err := rows.Err(); err != nil {
		t.Logf("%s\n    ROW ITERATION FAILED: %v", label, err)
		return
	}
	if shown == 0 {
		// No row is a fact too: pg_stat_user_tables has no row for a relation
		// that does not exist, and relname = 'sync_records' matches nothing on a
		// database that has not applied 0007.
		t.Logf("%s\n    NO ROWS: the relation named is absent, or carries no stats row",
			label)
	}
}

// isMissingExtension reports whether an error is PostgreSQL's "this does not
// exist" — what a missing contrib extension answers with, and what a missing
// function or operator answers with when the extension defining it is absent.
//
// MATCHED ON THE SQLSTATE AND NOT ON THE TEXT ALONE, because the text of a 42704
// also covers a missing RELATION and the two are different findings for an
// operator. The error's own text is logged beside this verdict, so a reader sees
// which of the two it was.
//
// BOTH CODES ARE HERE BECAUSE BOTH WERE OBSERVED, on postgres:16-alpine
// (PG 16.16) at this query. An extension that is not installed makes the CALL
// ITSELF unresolvable, so the server answers 42883 "function pgstattuple(unknown)
// does not exist" — and it is the SQL literal `'sync_records'::regclass`, which
// makes the argument a known type, that turns the same absence into a 42704
// "extension \"pgstattuple\" is not present". A test that matched only one of the
// two would report the other as an unexpected failure, and an unexpected failure
// is the case that makes an operator distrust the whole run.
func isMissingExtension(err error) bool {
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) {
		return false
	}
	return pgErr.SQLState() == "42704" || pgErr.SQLState() == "42883"
}

// redactURL removes the credential from a URL before it reaches a log line. The
// error text from pgxpool.New can quote the connection string back, and
// LEVER_DATABASE_URL is a full Postgres credential.
func redactURL(raw string) string {
	at := strings.LastIndex(raw, "@")
	if at < 0 {
		return raw
	}
	scheme := ""
	if i := strings.Index(raw, "://"); i >= 0 {
		scheme = raw[:i+3]
	}
	return scheme + ":***@REDACTED"
}

// seedSyncStorageHarnessCorpus writes `rows` records of a fixed, incompressible,
// above-the-crossover length through the REAL store method, in batches, and
// samples the table once they are all in.
func seedSyncStorageHarnessCorpus(ctx context.Context, pg *PG, user string,
	rows int,
) (SyncStorageStat, int, error) {
	blob, err := incompressiblePayload(storageHarnessPayloadBytes)
	if err != nil {
		return SyncStorageStat{}, 0, err
	}

	written := 0
	for start := 0; start < rows; start += storageHarnessBatch {
		n := min(storageHarnessBatch, rows-start)
		batch := make([]SyncRecordIn, 0, n)
		for i := range n {
			batch = append(batch, SyncRecordIn{
				RecordID: fmt.Sprintf("rec-%06d", start+i),
				Payload:  blob,
			})
		}
		if _, err := pg.UpsertSyncRecords(ctx, user, batch); err != nil {
			return SyncStorageStat{}, written, fmt.Errorf(
				"store: harness seed batch at %d: %w", start, err)
		}
		written += n
	}

	stat, found, err := pg.SyncStorageStat(ctx)
	if err != nil {
		return SyncStorageStat{}, written, fmt.Errorf(
			"store: harness sample after the seed: %w", err)
	}
	if !found {
		return SyncStorageStat{}, written, errors.New(
			"store: harness sample after the seed: sync_records is not reachable " +
				"through the search path")
	}
	// THE COUNT IS RETURNED AND NOT TRUSTED FROM THE PROBE, and the reason is a
	// measurement this harness took rather than a guess: n_live_tup and reltuples
	// are eventually-consistent statistics, and on the first run of this harness
	// the post-seed sample reported n_live_tup = 80,500 for a corpus of 85,816 —
	// 6% short, with no error anywhere. The decision rule's denominator has to be
	// the number of rows the harness ASKED FOR, because a denominator read from a
	// lagging statistic would silently change the ratio the verdict is printed
	// with. So the caller logs both and uses this one.
	return stat, written, nil
}

// rewriteSyncStorageHarnessCorpus re-pushes a rotating fraction of the corpus N
// times through the real upsert and returns how many records were rewritten.
//
// THE ROTATION IS THE POINT: each pass takes a DIFFERENT contiguous slice of
// record ids, wrapping through the corpus, so the dead versions spread across
// the heap instead of piling onto the pages the last pass touched. A harness
// that rewrote the same first quarter twelve times would measure a table whose
// bloat is concentrated in 25% of its pages, which is not the shape an
// append-heavy corpus produces.
func rewriteSyncStorageHarnessCorpus(ctx context.Context, pg *PG, user string,
	rows, passes, percent int,
) (int, error) {
	blob, err := incompressiblePayload(storageHarnessPayloadBytes)
	if err != nil {
		return 0, err
	}

	perPass := max(1, rows*percent/100)
	rewritten := 0
	for pass := range passes {
		offset := (pass * perPass) % rows
		written := 0
		for written < perPass {
			n := min(storageHarnessBatch, perPass-written)
			batch := make([]SyncRecordIn, 0, n)
			for i := range n {
				idx := (offset + written + i) % rows
				batch = append(batch, SyncRecordIn{
					RecordID: fmt.Sprintf("rec-%06d", idx),
					Payload:  blob,
				})
			}
			if _, err := pg.UpsertSyncRecords(ctx, user, batch); err != nil {
				return rewritten, fmt.Errorf(
					"store: harness rewrite pass %d at offset %d: %w",
					pass, offset+written, err)
			}
			written += n
		}
		rewritten += written
	}
	return rewritten, nil
}

// incompressiblePayload draws `n` bytes of randomness, and refuses a length at
// or below the crossover.
//
// THE REFUSAL IS IN THE GENERATOR AND NOT ONLY IN THE CALLER'S ASSERTION, because
// a payload at or below 2,032 raw bytes is not stored out-of-line at all: the
// corpus would have no TOAST relation, and the caller's ToastBytes > 0 assertion
// would be about a relation that was never created.
func incompressiblePayload(n int) ([]byte, error) {
	if n <= toastCrossoverBytes {
		return nil, fmt.Errorf("store: harness payload length %d is at or below the "+
			"%d-byte TOAST crossover, so it would not be stored out-of-line",
			n, toastCrossoverBytes)
	}
	blob := make([]byte, n)
	if _, err := rand.Read(blob); err != nil {
		return nil, fmt.Errorf("store: harness payload: crypto/rand: %w", err)
	}
	return blob, nil
}

// logSyncStorageHarnessSample prints one probe sample under the attribute names
// cmd/lever's sweeper log uses (sweeper_storage.go), so a reader comparing this
// output against a journal line sees the same words in the same order.
func logSyncStorageHarnessSample(t *testing.T, label string, stat SyncStorageStat) {
	t.Helper()

	lastVacuum := "never (NULL)"
	if stat.LastAutovacuum != nil {
		lastVacuum = stat.LastAutovacuum.Format(time.RFC3339)
	}
	// reltuples is -1 until the first ANALYZE, and -1 read as a size is worse
	// than -1 read as nothing — so the sentinel is labelled rather than printed
	// bare. It is the same estimate the sweeper's tripwire is derived from,
	// which makes it worth naming where it appears.
	liveEst := fmt.Sprintf("%d (pg_class.reltuples — an estimate, not a count)",
		stat.LiveEst)
	if stat.LiveEst < 0 {
		liveEst = fmt.Sprintf("%d (THE SENTINEL: reltuples is -1 until the first "+
			"ANALYZE, so this is the tripwire's denominator on a table nobody has "+
			"analyzed)", stat.LiveEst)
	}
	pages := fmt.Sprintf("%d (8 kB main-fork pages)", stat.Pages)
	if stat.Pages < 0 {
		pages = fmt.Sprintf("%d (THE SENTINEL: relpages is -1 until the first ANALYZE)",
			stat.Pages)
	}
	t.Logf("%s\n"+
		"    heap_bytes       = %d (%s)\n"+
		"    toast_bytes      = %d (%s)\n"+
		"    total_bytes      = %d (%s)\n"+
		"    live_est         = %s\n"+
		"    n_live_tup       = %d\n"+
		"    n_dead_tup       = %d (HEAP ONLY — excludes TOAST by construction)\n"+
		"    n_tup_upd        = %d\n"+
		"    n_tup_hot_upd    = %d\n"+
		"    pages            = %s\n"+
		"    last_autovacuum  = %s\n"+
		"    autovacuum_count = %d",
		label,
		stat.HeapBytes, humanBytes(stat.HeapBytes),
		stat.ToastBytes, humanBytes(stat.ToastBytes),
		stat.TotalBytes, humanBytes(stat.TotalBytes),
		liveEst,
		stat.StatLiveTup,
		stat.StatDeadTup,
		stat.NTupUpd,
		stat.NTupHotUpd,
		pages,
		lastVacuum,
		stat.AutovacuumCount)
}

// logStorageHarnessVerdict runs the research's decision rule and prints the
// verdict in words, because the rule's own wording is what a reader has to check
// it against.
//
// VALIDITY GUARDS FAIL; RESULTS REPORT — the rule stated in the file header and in
// logStorageHarnessHOTVerdict. Which puts the two exits here on opposite sides of
// it: a denominator that cannot be divided by is the run being invalid, so it
// fails; a ratio landing in "NO BLOAT" is a RESULT, so it reports and the run is
// green.
func logStorageHarnessVerdict(t *testing.T, livePayload, physical int64, stat SyncStorageStat) {
	t.Helper()

	if livePayload <= 0 {
		// A VALIDITY GUARD, deliberately fatal: with no live-payload bytes there
		// is no denominator, the rule cannot be computed, and every verdict below
		// would be arithmetic on nothing.
		t.Errorf("the live-payload denominator is %d, so the decision rule cannot run",
			livePayload)
		return
	}
	ratio := float64(physical) / float64(livePayload)
	excess := physical - livePayload

	verdict := "NO BLOAT — physical (heap + toast) is ≈ the live payload bytes, so the " +
		"card's premise is unproven on this corpus"
	switch {
	case ratio >= 2.0:
		verdict = "REAL BLOAT — physical (heap + toast) is ≫ the live payload bytes, so " +
			"the corpus carries dead bytes and this card has evidence"
	case ratio > 1.2:
		verdict = "MILD — physical (heap + toast) is above the live payload bytes but " +
			"not by a multiple; read the two samples together rather than this ratio alone"
	}
	t.Logf("DECISION RULE — (heap + toast) against the live payload bytes\n"+
		"    physical = heap_bytes + toast_bytes = %d (%s)\n"+
		"    live     = rows × payload length     = %d (%s)\n"+
		"    ratio                              = %.3f×\n"+
		"    excess   = physical − live          = %d (%s)\n"+
		"    VERDICT: %s\n"+
		"    … and n_dead_tup reads %d in this same sample, which is %s — see "+
		"docs/runbooks/sync-records-storage.md for the three ways it can read ~0 "+
		"on a bloated table",
		physical, humanBytes(physical),
		livePayload, humanBytes(livePayload),
		ratio,
		excess, humanBytes(excess),
		verdict,
		stat.StatDeadTup,
		whyDeadTupIsNotTheAnswer(stat))
}

// whyDeadTupIsNotTheAnswer names the specific reason this sample's n_dead_tup is
// not the number the verdict used, as the CONTINUATION of the caller's
// "n_dead_tup reads %d in this same sample, which is …" frame — so it carries no
// figure and no leading "which is", because the frame has already said both, and
// repeating either here printed the count twice and the clause twice. The three
// independent ways it can read ~0 on a bloated table are in
// docs/runbooks/sync-records-storage.md.
func whyDeadTupIsNotTheAnswer(stat SyncStorageStat) string {
	if stat.StatDeadTup == 0 {
		return "EXPECTED immediately after a VACUUM while the file sits at " +
			"its bloated steady-state size, and it is a heap-only count that excludes TOAST"
	}
	return "a heap-only tuple count and not a byte count, so it is not the number the verdict used"
}

// logStorageHarnessHOTVerdict reports whether n_tup_hot_upd CONFIRMED or
// CONTRADICTED the structural-non-HOT finding. IT REPORTS EITHER WAY AND NEVER
// FAILS ON EITHER.
//
// THE FINDING: HOT is 0% for narrow indexed rows in every configuration the design
// tried, including fillfactor=70
// (docs/research/total-sync-design.md:83-84), and an upsert on PRIMARY KEY
// (user_id, record_id) fails HOT's indexed-column condition structurally — a HOT
// update may not change any indexed column, and record_id is one.
//
// THE RULE THIS FUNCTION IS BOUND BY: VALIDITY GUARDS FAIL; RESULTS REPORT.
// n_tup_upd == 0 is a GUARD — the rewrites did not land, so every number after
// that point describes nothing and the finding is untested, which is a broken run
// and not a measurement. n_tup_hot_upd != 0 is a RESULT — the finding is
// contradicted as stated, which is worth saying loudly and in every log line, but
// a measurement that contradicts a prior belief is precisely the output this
// harness exists to produce. It does not redden CI. If you are reading this
// because a non-zero HOT rate turned the suite red: that is a bug in the harness,
// not a finding to be restored, and the contradiction belongs in the log.
//
// WHAT THE CONTRADICTION MEANT, recorded from four runs of this harness rather
// than reasoned about, because the mechanism is the finding and it is not
// obvious from the number. THIS DOC COMMENT IS THE CANONICAL RECORD, and every
// figure in it carries the corpus and the pass count it was measured at,
// because the rates below are not comparable across those two axes: a rate
// quoted bare is the mistake that left this file stating 6.8% and ~2.6% for a
// 32-pass run whose measured rate is in the mid-teens. The four historical
// runs, each with its corpus and pass count: a run at 12 rewrite passes over
// 25% of an 80,000-row corpus reported 6.9% HOT; runs at 32 passes
// over the full 85,816 reported 15.0% and 15.4%; and a run at the 20,000-row
// floor reported 15.6%. Every rate is recomputed from the live SyncStorageStat
// and logged below, so a later run needs no edit here: the log line is the
// record, and these figures are the history.
//
// The cause is NOT that the schema permits HOT: it is that HOT needs free space ON THE SAME
// PAGE, and a heap that has just been written is full. On a fresh corpus every
// insert goes to the end of a growing file, so an update lands on a page with no
// room for the new version and CANNOT be HOT no matter which columns changed —
// HOT is 0 on a fresh table for the page-space reason rather than the
// indexed-column one. As churn accumulates the file fills with reusable space and
// the HOT rate rises with it.
//
// So the structural claim survives and the number does not: "an upsert on
// PRIMARY KEY (user_id, record_id) can never be HOT" is too strong, because a HOT
// update has to satisfy the page-space condition too and that one is not
// structural. What the schema DOES make structural is the indexed-column
// condition, and what makes it unexploitable is that no indexed column is ever
// updated — record_id and user_id are immutable here. The runbook says this in
// operator terms; the measurement is here so the claim is checkable rather than
// quoted.
func logStorageHarnessHOTVerdict(t *testing.T, stat SyncStorageStat) {
	t.Helper()

	if stat.NTupUpd == 0 {
		// A VALIDITY GUARD, deliberately still fatal: with no updates counted,
		// every number below describes nothing and the finding is UNTESTED rather
		// than confirmed.
		t.Fatalf("n_tup_upd = %d after %d rewrite passes: the rewrites did not land, so "+
			"the HOT finding is UNTESTED rather than confirmed",
			stat.NTupUpd, storageHarnessRewrites)
	}
	if stat.NTupHotUpd != 0 {
		// A RESULT, deliberately NOT fatal: see the rule at the top of this
		// function's doc comment.
		t.Logf("HOT FINDING CONTRADICTED AS STATED — n_tup_hot_upd = %d against "+
			"n_tup_upd = %d (%.1f%% HOT, not 0%%). This is the finding being "+
			"corrected by the measurement, which is what the harness is for, so the "+
			"run is GREEN and this line is the deliverable. The finding as stated is "+
			"that an upsert on PRIMARY KEY (user_id, record_id) can never be HOT, "+
			"because a HOT update may not change an indexed column and record_id is "+
			"one, so HOT should be 0 in every configuration including fillfactor=70. "+
			"It is not 0 here. The mechanism, which the doc comment above records "+
			"from four runs of this harness: HOT ALSO needs free space on the same "+
			"page, and a freshly written heap is full, so on a fresh corpus every "+
			"update misses on page space and HOT is 0 for the page-space reason "+
			"rather than the indexed-column one; as churn accumulates the rate rises "+
			"(6.9%% at 12 passes over a quarter of an 80,000-row corpus, 15.0%% and "+
			"15.4%% at 32 passes over the full 85,816, 15.6%% at the 20,000-row "+
			"floor — each figure is the rate of a DIFFERENT corpus at a DIFFERENT "+
			"pass count, which is why none of them may be quoted bare). The schema's "+
			"indexed-column condition is untouched by that — "+
			"what it means is that HOT on this table is a property of page space "+
			"rather than of the schema, and a runbook must not tell an operator it "+
			"can never happen. See "+
			"docs/runbooks/sync-records-storage.md, 'Two findings that the run "+
			"corrected rather than confirmed'.",
			stat.NTupHotUpd, stat.NTupUpd,
			100*float64(stat.NTupHotUpd)/float64(stat.NTupUpd))
		return
	}
	t.Logf("HOT FINDING CONFIRMED: n_tup_hot_upd = %d with n_tup_upd = %d — 0%% HOT, as "+
		"docs/research/total-sync-design.md:83-84 measured for narrow indexed rows and as "+
		"this schema's PRIMARY KEY (user_id, record_id) requires structurally (a HOT "+
		"update may not change an indexed column, and record_id is one)",
		stat.NTupHotUpd, stat.NTupUpd)
}

// humanBytes renders a byte count the way psql's pg_size_pretty does, because a
// log line reading "206374400" and one reading "196.8 MB" are read as different
// quantities by different people, and a measurement should not depend on which
// reader it has.
func humanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	units := []string{"kB", "MB", "GB", "TB", "PB"}
	value := float64(n)
	i := -1
	for value >= unit && i < len(units)-1 {
		value /= unit
		i++
	}
	return fmt.Sprintf("%.1f %s", value, units[i])
}
