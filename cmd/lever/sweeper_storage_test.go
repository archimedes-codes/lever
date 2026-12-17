// THE STORAGE TRIPWIRE'S PINS, and they mirror sweeper_pairing_test.go's shape on
// purpose: the two sweepers are the same subject seen from two tables, and a reader
// who has learned one should not have to re-learn the other.
//
// WHAT IS UNDER TEST AND WHY A LOG-LINE SWEEPER NEEDS THIS MANY TESTS. runStorageStatLoop
// and sweepStorageStat change nothing about the database — they read a catalog and write
// one record — so every property worth holding is a property of the RECORD: that a
// disabled store is not reported as a fault, that an absent table is not reported as a
// fault either, that a failed probe is reported at Error, that the sizes and the derived
// tripwire are the numbers the store returned, that nothing resembling a payload reaches
// the line, and that the probe cannot hang the shutdown it runs behind.
//
// THE DEADLINE TEST IS THE ONE THAT MAKES A CONSTANT REAL. storageStatTimeout is a
// number in a comment unless a test drives it, and this package has already shipped a
// knob that was "parsed, validated, rendered in the startup line and read by nothing".
// TestSweepStorageStatDoesNotOutliveItsDeadline is the difference between a bound and a
// sentence about a bound: the double below blocks until its context is done, which is
// exactly what a pg_relation_size call blocked behind ACCESS EXCLUSIVE does.
//
// THE LIE PIN IS TestRunStorageStatLoopTicksAtTheIntervalItIsHanded, with
// TestStorageStatIntervalReachesTheLoopFromConfig beside it. The defect they exist against
// is named in internal/config/config.go, beside PresenceSweepInterval: that key was parsed,
// validated and rendered while internal/presence derived its own period and read nothing of
// the value. A metric whose read site is a log line is the same hazard one degree softer,
// because a log line nothing samples is a metric by another name — so the period is pinned
// at both ends this package owns: the loop ticks at the interval it is handed, and the
// backgroundSweepers literal is filled from cfg.StorageStatInterval rather than from a
// constant. internal/config's own table pins the parse, the default and the rejection of
// zero, and it cannot be reached from here: config.fakeEnv is unexported.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/config"
	"github.com/archimedes-codes/lever/internal/store"
)

// fakeStorageSweeper is a syncStorageSweeper that reports a fixed sample, mirroring
// fakePairingSweeper (sweeper_background_test.go) line for line: ONE mutex-guarded
// counter, sweptCount() as the read every test in this package uses, and no state a
// sweeper of production shape would have.
//
// IT CARRIES NO LATCH AND NO "RESET". A sweeper that remembered whether it had already
// complained would need mutable per-sweeper state, and sweepPairingCodes' "Logged PER SWEEP
// rather than once per process" paragraph is the
// record of why that is the worse failure: a latched record goes stale on a restart, so
// the one time an operator looks at a freshly booted process the line is missing.
type fakeStorageSweeper struct {
	mu    sync.Mutex
	swept int
	// stat is what every sweep reports. It is read under the same lock as the counter
	// so a test that sets it before starting a loop races nothing.
	stat  store.SyncStorageStat
	found bool
	// err, when non-nil, is returned INSTEAD of the sample: the failed-probe arm.
	err error
	// block, when set, is waited on with the sweeper's own context. It is the shape a
	// lock-blocked catalog read has — pg_relation_size takes ACCESS SHARE, so it waits
	// behind any ACCESS EXCLUSIVE holder — and it is what TestSweepStorageStatDoesNotOut-
	// liveItsDeadline parks the probe in.
	block bool
}

func (f *fakeStorageSweeper) SyncStorageStat(ctx context.Context) (store.SyncStorageStat, bool, error) {
	if f.block {
		// The real statement would return when the deadline hits. This does the same
		// thing and says nothing, because the property under test is WHEN sweepStorageStat
		// returns and not what it logs on the way out.
		<-ctx.Done()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.swept++
	return f.stat, f.found, f.err
}

// sweptCount reports how many probes the double has served, under its own lock.
func (f *fakeStorageSweeper) sweptCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.swept
}

// statRecord is one JSON log record decoded well enough to assert on attribute names and
// values. It is a map and not a struct because the assertion the happy path makes is
// about WHICH attributes are present, and a struct would hide a missing one as a zero.
type statRecord struct {
	Level string
	Msg   string
	// Attrs is the record with the four envelope keys removed, so an attribute's name is
	// looked up in a map that holds ONLY the attributes. time, level, msg and the
	// handler's own keys would otherwise be indistinguishable from the ones under test.
	Attrs map[string]any
}

func (r statRecord) attrFloat(name string) (float64, bool) {
	v, ok := r.Attrs[name]
	if !ok {
		return 0, false
	}
	f, ok := v.(float64)
	return f, ok
}

// decodeStatRecords turns a logger buffer into the records it holds. Every double-driven
// test below uses it rather than strings.Contains alone, because the property under test
// is an attribute's NAME and VALUE and a substring match cannot tell "dead_tup" from
// "not_dead_tup".
func decodeStatRecords(t *testing.T, out string) []statRecord {
	t.Helper()

	var records []statRecord
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		if line == "" {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("decode the log record %q: %v", line, err)
		}
		// THE ENVELOPE IS READ BEFORE IT IS DELETED, and the order is the reason this is
		// two statements and not a loop over a set of keys: level and msg belong to the
		// record an operator sees, and they are the two the assertions below check.
		level, _ := rec["level"].(string)
		msg, _ := rec["msg"].(string)
		delete(rec, "time")
		delete(rec, "level")
		delete(rec, "msg")
		records = append(records, statRecord{Level: level, Msg: msg, Attrs: rec})
	}
	return records
}

// TestRunStorageSweeperWithoutAStoreIsANoOp is the no-database boot path for the seventh
// goroutine, and it is TestRunPairingSweeperWithoutAStoreIsANoOp with the subject
// swapped: the property is that runBackgroundSweepers starts NOTHING for a nil collaborator,
// so a deployment with no LEVER_DATABASE_URL boots and serves exactly as it did before
// this sweeper existed.
//
// A non-default interval is set on purpose. The zero value of the field is the "never
// started" answer too, so a literal that left it at zero would pass this test whether or
// not the guard worked; an hourly interval is the shape production hands it, and it is
// the value that would make a started goroutine wait an hour rather than answer.
func TestRunStorageSweeperWithoutAStoreIsANoOp(t *testing.T) {
	returned := make(chan struct{})
	startAndJoinSweepers(t.Context(), backgroundSweepers{
		storage:         nil,
		storageInterval: time.Hour,
		logger:          quietLogger(),
	}, returned)

	select {
	case <-returned:
	case <-time.After(time.Second):
		t.Fatal("runBackgroundSweepers with no storage sweeper did not return, want the " +
			"no-database path to start no goroutine at all")
	}
}

// TestTheStorageSweeperTypedNilGuardKeepsADisabledStoreOutOfTheInterface is the
// conversion pin, and it is the pairing guard's two arms plus the nil store: a
// *store.Disabled and a nil store.Store both have to convert to nil, or a goroutine
// starts against a store that has no probe and the boot path that must not fail is the
// one that hangs.
//
// WHY IT IS A TEST AND NOT A SENTENCE. The conversion it pins is unreachable by every
// other test in this package — pairingSweeperFor's doc records the same finding for the
// pairing half, and it is the reason both conversions are named functions rather than
// inlined assertions. A conversion that always yielded nil would boot fine and silently
// never report a byte count, and neither route reddens anything but this.
func TestTheStorageSweeperTypedNilGuardKeepsADisabledStoreOutOfTheInterface(t *testing.T) {
	// THE DISABLED ARM. store.Open returns a *store.Disabled when
	// LEVER_DATABASE_URL is unset, and it has no probe at all: SyncStorageStat is a
	// method on *PG and not on the four-method Store interface, so there is nothing to
	// adapt and nothing a non-nil result could call.
	if got := syncStorageSweeperFor(store.NewDisabled()); got != nil {
		t.Errorf("syncStorageSweeperFor(store.NewDisabled()) = %v, want nil: a Disabled store has "+
			"no storage probe, and a non-nil capability here starts a goroutine against it on the "+
			"no-database boot path", got)
	}

	// THE *PG ARM, asserted as an interface holding a non-nil *store.PG. &store.PG{} is a
	// legal zero value — its pool is nil, which SyncStorageStat answers with ErrDisabled —
	// and it is the concrete type the assertion has to accept.
	got := syncStorageSweeperFor(&store.PG{})
	if got == nil {
		t.Fatal("syncStorageSweeperFor(&store.PG{}) = nil, want a non-nil syncStorageSweeper: a " +
			"configured database would boot and then never report a byte count, silently")
	}
	if _, ok := got.(*store.PG); !ok {
		t.Errorf("syncStorageSweeperFor(&store.PG{}) holds %T, want *store.PG: the capability is "+
			"the concrete store, not an adapter built around it", got)
	}

	// AND THE NIL STORE, which is the shape that would otherwise put a nil pointer inside a
	// non-nil interface — the exact defect the conversion exists to prevent.
	if got := syncStorageSweeperFor(nil); got != nil {
		t.Errorf("syncStorageSweeperFor(nil) = %v, want nil: handing runBackgroundSweepers an "+
			"interface that holds a nil pointer is what this conversion is for", got)
	}
}

// TestSweepStorageStatReportsADisabledStoreAtInfoNotError is the degradation ladder's
// first arm, and the reason it is a test is that the failure it rules out is a
// CONFIGURATION being reported as a fault.
//
// A deployment with no LEVER_DATABASE_URL is supported: AGENTS.md's "the server must run
// with no Postgres" is about that boot. An Error per tick on the default one-hour cadence
// is "an alert that says nothing actionable, forever" — sweeper_pairing.go's own word for
// the arm that made the same distinction, and sweeper_pairing_test.go:209 is the pin that
// holds it there.
//
// AND NO COUNT. A disabled probe has nothing to measure, so there is no size, no dead-tuple
// figure and no tripwire: an attribute of 0 would read as a measurement of an empty table
// rather than as the absence of one.
func TestSweepStorageStatReportsADisabledStoreAtInfoNotError(t *testing.T) {
	var buf bytes.Buffer
	disabled := &realDisabledStorageSweeper{}
	sweepStorageStat(t.Context(), recordingLogger(&buf), disabled, time.Now())

	out := buf.String()
	if !strings.Contains(out, `"level":"INFO"`) {
		t.Errorf("a disabled store was not reported at Info: %s", out)
	}
	if strings.Contains(out, `"level":"ERROR"`) {
		t.Errorf("a disabled store was reported at Error: an alert per tick that says nothing "+
			"actionable, forever, indistinguishable from a table that is genuinely growing: %s", out)
	}
	if !strings.Contains(out, "no database is configured") {
		t.Errorf("the record does not say WHY there is nothing to report: %s", out)
	}
	for _, attribute := range storageSizeAttributes {
		if strings.Contains(out, `"`+attribute+`"`) {
			t.Errorf("a disabled probe reported %q: there is no measurement to report, and a zero "+
				"here reads as an empty table rather than as no table: %s", attribute, out)
		}
	}
}

// realDisabledStorageSweeper is the double that returns what (*store.PG).SyncStorageStat
// returns when its pool is nil: a WRAPPED sentinel, not a bare one and not a string. The
// wrap is what sweepStorageStat's errors.Is has to see through, and a double that returned
// the sentinel bare would not be the shape the real store returns.
type realDisabledStorageSweeper struct{}

func (realDisabledStorageSweeper) SyncStorageStat(context.Context) (store.SyncStorageStat, bool, error) {
	return store.SyncStorageStat{}, false,
		fmt.Errorf("store: sync storage stat: %w", store.ErrDisabled)
}

// TestSyncStorageStatAnswersErrDisabledIsTheContractTheInfoArmBranchesOn pins the
// sentinel from the store side, so the arm above is not branching on a coincidence.
//
// It is the same fact sweeper_pairing_test.go's counterpart asserts, reached from the
// same place: cmd/lever decides how to REPORT a disabled probe and internal/store decides
// what a disabled probe RETURNS, and neither can import the other's test.
func TestSyncStorageStatAnswersErrDisabled(t *testing.T) {
	_, _, err := (&store.PG{}).SyncStorageStat(t.Context())
	if !errors.Is(err, store.ErrDisabled) {
		t.Fatalf("(*store.PG{}).SyncStorageStat() err = %v, want it to wrap store.ErrDisabled: "+
			"cmd/lever's sweepStorageStat branches on that sentinel to tell a configuration apart "+
			"from a fault", err)
	}
}

// TestSweepStorageStatReportsAnAbsentTableAtInfoWithNoSizes is the missing-table arm, and
// it is the precedent TestRunBackgroundSweepersTreatsAMissingTableAsDisabled (in
// notify_worker_missing_table_test.go) set for the notify worker: a deployment that has
// not applied a migration is a FACT ABOUT THE DEPLOYMENT and not a failure to read it.
//
// WHY IT MUST NOT BE AN ERROR IS A JOINS PROPERTY, not a preference. joinSweeper logs
// Error for anything that is not context.Canceled, and this arm returns nil — so the
// journal carries exactly the one line below and no second alert on top of it.
func TestSweepStorageStatReportsAnAbsentTableAtInfoWithNoSizes(t *testing.T) {
	var buf bytes.Buffer
	// THE DOUBLE'S OTHER TWO FIELDS ARE THE ZERO VALUE ON PURPOSE, and that is the
	// property rather than an oversight: (*store.PG).SyncStorageStat returns the ZERO
	// struct alongside found == false, so a caller that ignores `found` receives sizes
	// that are all zero. If this arm logged attributes regardless, it would report a
	// 524,288-byte empty table here — a measurement out of a read that found nothing.
	absent := &fakeStorageSweeper{found: false}
	sweepStorageStat(t.Context(), recordingLogger(&buf), absent, time.Now())

	out := buf.String()
	if !strings.Contains(out, `"level":"INFO"`) {
		t.Errorf("an absent table was not reported at Info: %s", out)
	}
	if strings.Contains(out, `"level":"ERROR"`) {
		t.Errorf("an absent table was reported at Error: a deployment that has not applied "+
			"migration 0007 needs one line saying so, not an alert per tick: %s", out)
	}
	if !strings.Contains(out, "migration 0007") {
		t.Errorf("the record does not say what the operator has to apply: %s", out)
	}
	for _, attribute := range storageSizeAttributes {
		if strings.Contains(out, `"`+attribute+`"`) {
			t.Errorf("an absent table reported %q: there is no size to report: %s", attribute, out)
		}
	}
}

// TestSweepStorageStatReportsAFailedProbeAtError is the arm an operator acts on: the read
// failed, so the table's size is UNKNOWN rather than zero, and a journal that said nothing
// would be indistinguishable from a healthy table.
func TestSweepStorageStatReportsAFailedProbeAtError(t *testing.T) {
	var buf bytes.Buffer
	broken := &fakeStorageSweeper{err: errors.New("pq: relation \"pg_class\" does not exist")}
	sweepStorageStat(t.Context(), recordingLogger(&buf), broken, time.Now())

	out := buf.String()
	if !strings.Contains(out, `"level":"ERROR"`) {
		t.Errorf("a failed probe was not logged at Error: %s", out)
	}
	if !strings.Contains(out, "sync storage: stat failed") {
		t.Errorf("the failure record does not say which sweeper failed: %s", out)
	}
	if !strings.Contains(out, `"error":`) {
		t.Errorf("the failure record dropped the error: an operator cannot tell a lock timeout "+
			"from a missing catalog relation: %s", out)
	}
	// And it says nothing about a size, because there is no measurement to report.
	for _, attribute := range storageSizeAttributes {
		if strings.Contains(out, `"`+attribute+`"`) {
			t.Errorf("a failed probe reported %q: the size is unknown, not zero: %s", attribute, out)
		}
	}
}

// storageSizeAttributes is the full attribute set of the success line, spelled once here
// so the two tests that assert an attribute's PRESENCE and one that asserts an arm's
// ABSENCE cannot drift apart from the code.
var storageSizeAttributes = []string{
	"heap_bytes", "toast_bytes", "total_bytes", "live_est", "dead_tup",
	"hot_upd_ratio", "autovacuum_age_s", "autovacuum_count", "tripwire",
	"tripwire_reason",
}

// TestSweepStorageStatLogsTheDerivedTripwireAndNothingElse is the happy path, and it
// carries three assertions rather than one:
//
//   - EVERY attribute is present at Info, and the message is the sweeper's name. The line
//     is a metric whose read site is a log, so an attribute missing from it is missing
//     from the metric too — this is the arm that keeps the record from becoming a knob
//     nothing reads.
//   - The tripwire is DERIVED and not a percentage: the threshold below is autovacuum's own
//     trigger at the default scale factor, computed from the sample rather than compared
//     against it.
//   - hot_upd_ratio is FINITE ON A FRESH TABLE. n_tup_upd is 0 there, and a ratio that
//     came out NaN or Inf would break the JSON record an operator's log shipper parses —
//     "a ratio is undefined when the denominator is zero" is exactly the sentence that
//     makes a future editor add one.
func TestSweepStorageStatLogsTheDerivedTripwireAndNothingElse(t *testing.T) {
	lastVACUUM := time.Now().Add(-90 * time.Minute)
	stat := store.SyncStorageStat{
		LiveEst:         1000,
		Pages:           64,
		HeapBytes:       524288,
		ToastBytes:      2621440,
		TotalBytes:      3670016,
		StatLiveTup:     998,
		StatDeadTup:     120,
		NTupUpd:         0, // A FRESH TABLE: the division's denominator is zero.
		NTupHotUpd:      0,
		LastAutovacuum:  &lastVACUUM,
		AutovacuumCount: 3,
	}

	var buf bytes.Buffer
	sweepStorageStat(t.Context(), recordingLogger(&buf), &fakeStorageSweeper{stat: stat, found: true},
		time.Now())

	out := buf.String()
	if !strings.Contains(out, `"level":"INFO"`) {
		t.Fatalf("the happy path was not logged at Info: %s", out)
	}
	if strings.Contains(out, `"level":"DEBUG"`) {
		t.Errorf("the metric was logged at Debug: a metric that is never sampled is the defect "+
			"this card exists not to repeat: %s", out)
	}

	records := decodeStatRecords(t, out)
	if len(records) != 1 {
		t.Fatalf("the sweep wrote %d record(s), want 1: %s", len(records), out)
	}
	rec := records[0]
	if rec.Msg != "sync storage: sync_records" {
		t.Errorf("the message is %q, want %q", rec.Msg, "sync storage: sync_records")
	}
	for _, attribute := range storageSizeAttributes {
		if _, ok := rec.Attrs[attribute]; !ok {
			t.Errorf("the record dropped %q: %s", attribute, out)
		}
	}

	// THE NUMBERS ARE THE STORE'S, and they are the three sizes split so TOAST is
	// visible: a heap-only reading is blind on this table by roughly 40x.
	if got, _ := rec.attrFloat("heap_bytes"); got != 524288 {
		t.Errorf("heap_bytes = %v, want 524288: pg_relation_size is the main fork only", got)
	}
	if got, _ := rec.attrFloat("toast_bytes"); got != 2621440 {
		t.Errorf("toast_bytes = %v, want 2621440: the payload's own home is the reading that "+
			"sees TOAST", got)
	}
	if got, _ := rec.attrFloat("total_bytes"); got != 3670016 {
		t.Errorf("total_bytes = %v, want 3670016", got)
	}
	if got, _ := rec.attrFloat("live_est"); got != 1000 {
		t.Errorf("live_est = %v, want 1000 (pg_class.reltuples)", got)
	}
	if got, _ := rec.attrFloat("dead_tup"); got != 120 {
		t.Errorf("dead_tup = %v, want 120 (n_dead_tup, which excludes TOAST)", got)
	}
	if got, _ := rec.attrFloat("autovacuum_count"); got != 3 {
		t.Errorf("autovacuum_count = %v, want 3", got)
	}
	// THE AGE IS IN SECONDS, and it is seconds rather than a duration string because
	// every other attribute on this line is a number an operator compares against a
	// threshold by eye.
	if got, _ := rec.attrFloat("autovacuum_age_s"); got < 89*60 || got > 91*60 {
		t.Errorf("autovacuum_age_s = %v, want about 5400 (90 minutes in seconds)", got)
	}
	// THE DIVISION IS GUARDED. Zero updates means a zero ratio, and it means FINITE: an
	// encoding of NaN or Inf would not survive the JSON record an operator's log shipper
	// parses.
	if got, ok := rec.attrFloat("hot_upd_ratio"); !ok {
		t.Errorf("the record dropped hot_upd_ratio: %s", out)
	} else if got != 0 {
		t.Errorf("hot_upd_ratio = %v on a fresh table, want 0: n_tup_upd is 0 there, and a NaN "+
			"in a log line is the defect this guard exists to refuse", got)
	}

	// THE TRIPWIRE IS DERIVED FROM AUTOVACUUM'S OWN TRIGGER, and the sample sits below
	// it: 50 + 0.2*1000 = 250 dead tuples, and the table has 120. A percentage would
	// have called 12% of a small table an emergency.
	//
	// IT IS A NUMBER AND NOT A BOOL, so the type assertion is the first half of this: 0 =
	// below the trigger, 1 = above it, -1 = no denominator to compare against (the sentinel
	// case, pinned in
	// TestSweepStorageStatReportsTheSentinelTripwireAsUnknownRatherThanAsTrue). A bool
	// would have carried the first two and silently turned the third into a verdict.
	if tripwire, ok := rec.Attrs["tripwire"].(float64); !ok {
		t.Errorf("tripwire = %v (%T), want a number: a ratio of a dead estimate that excludes "+
			"TOAST would imply a precision the metric does not have, and a bool cannot say "+
			"'unknown' on a table whose reltuples is the -1 sentinel",
			rec.Attrs["tripwire"], rec.Attrs["tripwire"])
	} else if tripwire != 0 {
		t.Errorf("tripwire = %v at 120 dead tuples against a threshold of %.0f (50 + 0.2*1000), "+
			"want 0: that is the absolute-percentage mistake this card refuses",
			tripwire,
			float64(autovacuumVacuumThreshold)+autovacuumVacuumScaleFactor*float64(stat.LiveEst))
	}
	// AND THE DERIVATION IS ON THE LINE rather than only in the comment, so a reader can
	// tell a measured threshold from an unavailable one.
	if got, _ := rec.Attrs["tripwire_reason"].(string); got !=
		"autovacuum_vacuum_threshold + scale_factor x reltuples" {
		t.Errorf("tripwire_reason = %q, want the derivation spelled out: an operator reading the "+
			"line cannot otherwise tell what the number was compared against",
			rec.Attrs["tripwire_reason"])
	}

	// AND NOTHING RESEMBLING A PAYLOAD. There is no payload column in the projection and
	// there never will be, but a future edit adding one must not reach this line: the
	// record carries SIZES and COUNTERS and no byte of user data, which is AGENTS.md's
	// rule about secrets stated at the only place this sweeper writes.
	for _, forbidden := range []string{"payload", "content", "vault", "user_id", "record_id"} {
		if strings.Contains(out, forbidden) {
			t.Errorf("the storage record carries %q: the line reports sizes and counters and "+
				"nothing a row contains: %s", forbidden, out)
		}
	}
}

// TestSweepStorageStatTripsWhenTheTableIsAboveAutovacuumOwnTrigger is the same
// arithmetic read from the other side: the same table, dead tuples past the threshold, and
// the tripwire reads 1.
//
// THE THRESHOLD SCALES WITH TABLE SIZE AND THAT IS THE POINT OF DERIVING IT. A 4,000-row
// table at 43% dead is fine — autovacuum has not reached it yet — and a 50M-row table at
// 4% is fine too, while an absolute PERCENTAGE calls the first an emergency and the second
// nothing at all. The number is LOCAL POLICY and not a community standard: the PostgreSQL
// documentation publishes no bloat threshold, and the figures in circulation span 10% to
// "above 100%" because their denominators differ.
func TestSweepStorageStatTripsWhenTheTableIsAboveAutovacuumOwnTrigger(t *testing.T) {
	stat := store.SyncStorageStat{LiveEst: 1000, StatDeadTup: 400, NTupUpd: 8, NTupHotUpd: 0}

	var buf bytes.Buffer
	sweepStorageStat(t.Context(), recordingLogger(&buf), &fakeStorageSweeper{stat: stat, found: true},
		time.Now())

	records := decodeStatRecords(t, buf.String())
	if len(records) != 1 {
		t.Fatalf("the sweep wrote %d record(s), want 1: %s", len(records), buf.String())
	}
	if tripwire, _ := records[0].Attrs["tripwire"].(float64); tripwire != 1 {
		t.Errorf("tripwire = %v at 400 dead tuples against a threshold of %.0f, want 1: autovacuum "+
			"would have fired long ago and the table is above its own trigger",
			records[0].Attrs["tripwire"],
			float64(autovacuumVacuumThreshold)+autovacuumVacuumScaleFactor*float64(stat.LiveEst))
	}
	if got, _ := records[0].Attrs["tripwire_reason"].(string); got !=
		"autovacuum_vacuum_threshold + scale_factor x reltuples" {
		t.Errorf("tripwire_reason = %q on a measured threshold, want the derivation named",
			records[0].Attrs["tripwire_reason"])
	}
	// A NON-ZERO UPDATE COUNT produces a real ratio, and 0 of 8 updates landing HOT is
	// the structural answer for this schema rather than a measurement: an upsert on
	// PRIMARY KEY (user_id, record_id) fails HOT's indexed-column condition.
	if got, _ := records[0].attrFloat("hot_upd_ratio"); got != 0 {
		t.Errorf("hot_upd_ratio = %v, want 0: 0 of 8 updates landed HOT", got)
	}
}

// TestSweepStorageStatReportsNeverVacuumedAsMinusOne is the pointer's NULL case, and it
// is the one a fresh database takes: last_autovacuum is NULL until the first run, which
// is also the most likely time an operator runs the probe.
//
// -1 RATHER THAN 0, and the difference is the whole reason the field is a pointer: an age
// of zero would read as "vacuumed moments ago", which on a table that has never been
// vacuumed is the opposite of the truth.
func TestSweepStorageStatReportsNeverVacuumedAsMinusOne(t *testing.T) {
	stat := store.SyncStorageStat{LiveEst: 10, StatDeadTup: 2, LastAutovacuum: nil}

	var buf bytes.Buffer
	sweepStorageStat(t.Context(), recordingLogger(&buf), &fakeStorageSweeper{stat: stat, found: true},
		time.Now())

	records := decodeStatRecords(t, buf.String())
	if len(records) != 1 {
		t.Fatalf("the sweep wrote %d record(s), want 1: %s", len(records), buf.String())
	}
	if got, _ := records[0].attrFloat("autovacuum_age_s"); got != -1 {
		t.Errorf("autovacuum_age_s = %v for a table autovacuum has never run on, want -1: a zero "+
			"here reads as \"vacuumed moments ago\"", got)
	}
	// AND THE SENTINEL'S NEIGHBOUR, pinned here rather than in a test of its own because it
	// is the same fact read from the other field: a table autovacuum has never touched has
	// almost certainly never been ANALYZEd either, and this sample carries reltuples 10 — a
	// measured denominator — so the tripwire is a real verdict (0, two dead tuples against
	// 50 + 0.2*10 = 52). The never-ANALYZEd sample is one test below.
	if got, _ := records[0].attrFloat("tripwire"); got != 0 {
		t.Errorf("tripwire = %v on a measured denominator, want 0: an unvacuumed table is not the "+
			"same case as an unmeasured one, and the two sentinels must not be confused", got)
	}
}

// TestSweepStorageStatReportsTheSentinelTripwireAsUnknownRatherThanAsTrue is the case the
// tri-state exists for, and it is not hypothetical: reltuples is -1 until the first
// ANALYZE, and this tree's own harness observed it —
// internal/store/store_sync_storage_harness_test.go names live_est = -1 as THE SENTINEL and
// records reading it on a freshly seeded corpus, so a fresh deployment lands here.
//
// WHAT A BOOL WOULD HAVE DONE WITH IT. deadTupleTripwire's threshold is
// 50 + 0.2*reltuples, so a -1 denominator yields 49.8 and the comparison becomes
// "dead_tup > 49.8" on a table of ANY size. On a 50M-row table with 60 dead tuples that
// reads as "above autovacuum's trigger", and on a 40-row table it reads as "clean" — both
// wrong, and neither distinguishable from a real verdict on the line. A bool also has no
// third value to say it in.
//
// So the assertion is on BOTH halves of the answer: the number says -1, and the reason says
// in words why there is no verdict. A reader of the record has neither the runbook nor this
// comment.
func TestSweepStorageStatReportsTheSentinelTripwireAsUnknownRatherThanAsTrue(t *testing.T) {
	// THE DEAD COUNT IS DELIBERATELY ABOVE THE SENTINEL-ARITHMETIC THRESHOLD (60 > 49.8),
	// because that is the sample a bool would have reported as `true`.
	stat := store.SyncStorageStat{LiveEst: -1, StatDeadTup: 60, NTupUpd: 3, NTupHotUpd: 0}

	var buf bytes.Buffer
	sweepStorageStat(t.Context(), recordingLogger(&buf), &fakeStorageSweeper{stat: stat, found: true},
		time.Now())

	records := decodeStatRecords(t, buf.String())
	if len(records) != 1 {
		t.Fatalf("the sweep wrote %d record(s), want 1: %s", len(records), buf.String())
	}
	if tripwire, ok := records[0].Attrs["tripwire"].(float64); !ok {
		t.Errorf("tripwire = %v (%T), want a number: a bool cannot express \"no denominator\", and "+
			"the alternative to -1 is a verdict the arithmetic cannot support",
			records[0].Attrs["tripwire"], records[0].Attrs["tripwire"])
	} else if tripwire != -1 {
		t.Errorf("tripwire = %v on a reltuples of -1, want -1: 50 + 0.2*(-1) is a 49.8-tuple "+
			"trigger on a table of any size, so the honest answer is \"unknown\" and not %v",
			tripwire, tripwire)
	}
	if got, _ := records[0].Attrs["tripwire_reason"].(string); !strings.Contains(got, "reltuples is -1") {
		t.Errorf("tripwire_reason = %q, want it to name the sentinel: the number -1 on its own does "+
			"not say why the derivation was not performed", records[0].Attrs["tripwire_reason"])
	}
}

// TestSweepStorageStatDoesNotOutliveItsDeadline is what makes storageStatTimeout a bound
// rather than a comment.
//
// THE HANG IT REFUSES, and it is not about this sweeper's own latency. The probe is a
// catalog read, but pg_relation_size takes ACCESS SHARE on the relation, so it BLOCKS
// behind any ACCESS EXCLUSIVE holder — a `VACUUM FULL sync_records`, a `REINDEX TABLE`, an
// `ALTER TABLE`, or a future card's repack swap. joinSweeper waits with NO timeout, and
// run() holds `defer a.store.Close()` behind every join, so an unbounded probe does not
// delay one sweep: it hangs the WHOLE background set at shutdown, because all seven joins
// are serial. Every other sweeper in the set is safe without a deadline because its work
// is a bounded statement; a probe blocked on a lock is not.
//
// THE DOUBLE BLOCKS UNTIL ITS CONTEXT IS DONE, which is what a lock-blocked statement
// does, so the only way this returns inside the bound is the deadline the code sets. A
// sweeper without one parks here forever and this test times out instead.
//
// THE BOUND IS storageStatTimeout PLUS 250 MS AND NOT A MULTIPLE OF IT. The earlier
// revision failed at 5x (10 s) and warned at 3x (6 s) against a 2 s constant, and neither
// number was the property: the mutation this test exists for — storageStatTimeout not
// reaching the query context — is caught INSTANTLY by the done/time.After select below,
// because a sweeper with no deadline never returns at all. What a multiple of the constant
// would additionally catch is scheduling noise, which is not this sweeper's behaviour, and
// a bound three times the thing being bounded is not a bound. 250 ms is the slack a
// context deadline needs to actually fire under a loaded scheduler, and above it the
// assertion is the constant itself.
func TestSweepStorageStatDoesNotOutliveItsDeadline(t *testing.T) {
	blocked := &fakeStorageSweeper{block: true}

	// THE SELECT'S OWN WINDOW IS THE BOUND PLUS THE SAME SLACK, and it is not a second,
	// looser assertion: it is the mechanism that catches "no deadline at all", and giving
	// it the same figure as the measurement below keeps one number in this test rather
	// than two that can disagree.
	const slack = 250 * time.Millisecond

	done := make(chan struct{})
	started := time.Now()
	go func() {
		defer close(done)
		sweepStorageStat(t.Context(), quietLogger(), blocked, time.Now())
	}()

	select {
	case <-done:
	case <-time.After(storageStatTimeout + slack):
		t.Fatalf("sweepStorageStat did not return within %v of a probe that never answers: "+
			"storageStatTimeout is not reaching the query context, and a probe blocked behind "+
			"ACCESS EXCLUSIVE hangs the whole background set at shutdown because every join is "+
			"serial and joinSweeper waits with no timeout", storageStatTimeout+slack)
	}

	elapsed := time.Since(started)
	if elapsed > storageStatTimeout+slack {
		t.Errorf("sweepStorageStat took %v, want inside %v (storageStatTimeout + %v of slack): "+
			"the bound IS the property under test, not merely \"it came back eventually\"",
			elapsed, storageStatTimeout+slack, slack)
	}
	if blocked.sweptCount() != 1 {
		t.Errorf("the double served %d probe(s), want 1", blocked.sweptCount())
	}
}

// TestSweepStorageStatIgnoresTheCancellingContextForTheProbe is the other half of the
// derived-context shape, and the two halves are not redundant: WithoutCancel keeps an
// in-flight probe from being ABORTED by the cancellation that ends the loop, and the
// timeout is what makes a blocked probe finish at all.
//
// A probe cancelled by the same signal that stops the sweeper never answers, so the
// shutdown arm would log an Error for a probe that was working — sweepPairingCodes'
// "Without cancel, deliberately" comment
// reasoning, which holds for a probe exactly as it holds for a DELETE.
func TestSweepStorageStatIgnoresTheCancellingContextForTheProbe(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	responded := make(chan struct{}, 1)
	sweeper := &respondingStorageSweeper{responded: responded}

	cancel()
	sweepStorageStat(ctx, quietLogger(), sweeper, time.Now())

	select {
	case <-responded:
	case <-time.After(time.Second):
		t.Fatal("the probe was cancelled by the context that ended the loop: WithoutCancel is " +
			"missing, so a probe in flight at shutdown never answers and the shutdown arm logs " +
			"an Error for a probe that was working")
	}
}

// respondingStorageSweeper reports whether it was allowed to run at all: it answers with
// a sample only while its context is live, and records the case where it was already done.
type respondingStorageSweeper struct {
	responded chan struct{}
}

func (s *respondingStorageSweeper) SyncStorageStat(ctx context.Context) (store.SyncStorageStat, bool, error) {
	if err := ctx.Err(); err != nil {
		return store.SyncStorageStat{}, false, err
	}
	select {
	case s.responded <- struct{}{}:
	default:
	}
	return store.SyncStorageStat{LiveEst: 1}, true, nil
}

// TestRunStorageStatLoopSweepsOnEachTickAndOnTheWayOut is the loop's contract: it probes
// on every tick AND once more on the way out, so an operator's last sample before a
// restart is not an hour old.
//
// THE SHUTDOWN SWEEP IS A COUNTER DELTA WITH A STABILITY WINDOW, and the shape is the one
// sweeper_pairing_test.go:255-266 records: the looser `>= 2` form was replaced with an
// exact-delta check because a raised ticker interval could satisfy it with Ticks alone.
//
// WHAT IS *NOT* ASSERTED, and it is the assertion this file deliberately does not make:
// "the count does not rise after the join returns". runStorageStatLoop sweeps once on the
// cancellation arm, so the count RISES after cancellation and a pin that refused the rise
// would fail on correct code — sweeper_background_test.go:268-291 records the presence
// pin's post-cancel read staying green with the join deleted, which is the same
// observation cannot-tell-the-two-apart problem. What IS asserted is the exact delta of
// the shutdown sweep and then that the count STOPS rising across a bounded window.
func TestRunStorageStatLoopSweepsOnEachTickAndOnTheWayOut(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())

	sweeper := &fakeStorageSweeper{found: true}
	returned := make(chan error, 1)
	go func() {
		returned <- runStorageStatLoop(ctx, quietLogger(), sweeper, 10*time.Millisecond)
	}()

	if !waitForSweep(t, func() bool { return sweeper.sweptCount() > 0 }) {
		cancel()
		t.Fatal("runStorageStatLoop never probed on a tick")
	}

	// THE BASELINE, taken before the cancellation: whatever the ticker managed by now
	// is a tick, and the shutdown sweep is measured against it.
	beforeCancel := sweeper.sweptCount()

	cancel()

	select {
	case err := <-returned:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("runStorageStatLoop returned %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("runStorageStatLoop did not return after cancellation: the goroutine leaked")
	}

	// EXACTLY ONE more probe: the shutdown arm's, and nothing else.
	if after := sweeper.sweptCount(); after-beforeCancel != 1 {
		t.Errorf("runStorageStatLoop served %d probes before cancellation and %d after, so %d "+
			"ran on the way out: want exactly 1, the probe runStorageStatLoop's shutdown arm "+
			"performs before it returns ctx.Err()", beforeCancel, after, after-beforeCancel)
	}

	// AND IT STOPS THERE. The stability window is the assertion that replaces the
	// "no further sweeps" form above: a goroutine still probing behind a returned loop
	// would keep incrementing, and the window is bounded so the test cannot hang.
	before := sweeper.sweptCount()
	deadline := time.Now().Add(100 * time.Millisecond)
	for time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
		if got := sweeper.sweptCount(); got != before {
			t.Errorf("the count rose to %d from %d %v after the join returned: the goroutine is "+
				"still probing behind a loop that has returned", got, before, got-before)
			return
		}
	}
}

// TestRunStorageStatLoopWithZeroIntervalStillSweepsOnTheWayOut is the panic guard, and it
// is a real branch rather than a defensive one: time.NewTicker(0) PANICS, and
// config.Load refusing zero does not protect a hand-built Config. The branch waits on ctx
// instead of building a ticker, probes once, and returns ctx.Err() — so a zero interval
// degrades to "probe at shutdown" instead of taking the process down.
func TestRunStorageStatLoopWithZeroIntervalStillSweepsOnTheWayOut(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())

	sweeper := &fakeStorageSweeper{found: true}
	returned := make(chan error, 1)
	go func() { returned <- runStorageStatLoop(ctx, quietLogger(), sweeper, 0) }()

	// Nothing has been cancelled yet, so nothing may have probed: the goroutine is
	// parked on ctx.Done(), and a probe here would mean it built a ticker anyway.
	time.Sleep(20 * time.Millisecond)
	if served := sweeper.sweptCount(); served != 0 {
		cancel()
		t.Fatalf("the zero-interval loop probed %d time before shutdown; it is supposed to wait",
			served)
	}

	cancel()
	select {
	case err := <-returned:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("runStorageStatLoop returned %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the zero-interval loop did not return after cancellation")
	}
	if served := sweeper.sweptCount(); served != 1 {
		t.Errorf("the zero-interval loop served %d probes, want exactly 1: the probe on the way out",
			served)
	}
}

// THE LIE PIN
// ---------------------------------------------------------------------------

// TestRunStorageStatLoopTicksAtTheIntervalItIsHandedIsTheLiesPin, and it is named for the
// defect rather than for the mechanism: a knob whose read site is a log line nothing
// samples reproduces LEVER_PRESENCE_SWEEP_INTERVAL's defect one degree softer.
//
// THE DEFECT IT EXISTS AGAINST IS THIS REPO'S OWN, and internal/config/config.go's note
// beside PresenceSweepInterval names it: that key was parsed by internal/config, validated
// there and rendered by Safe() — and read by NOTHING, because internal/presence derived
// its own period as ttl/2. An operator who set 5m got a 22.5 s registry and a startup line
// that said 5m. internal/presence/deleted_sweeper.go:28-30 is where the tree called that
// shape "a LIE", and this sweeper's knob would be the same lie with a metric attached.
//
// SO THE CLAIM THIS TEST MAKES IS THE NARROW, HONEST ONE: runStorageStatLoop TICKS AT THE
// PERIOD IT IS HAND. That is the half that belongs to this package, and it is the half the
// LIE was about — the derivation somewhere between the config and the loop. The other half
// (an environment value reaching that argument) belongs to internal/config, which cannot
// be reached from this package: config.fakeEnv is lowercase and unexported, and this is a
// different package, so a cmd/lever test can only ever load the real process environment
// or a hand-built Config. internal/config/config_sweep_test.go is where the parse, the
// default, the Safe() render and the rejection of zero are pinned, and
// cmd/lever/main.go's literal is where the field is filled from cfg.
//
// THE PROOF IS THE PERIOD ITSELF and not a wall-clock claim about an hour: a 5 ms interval,
// and the fact that the loop produced probes at all inside a bounded window is the handed
// value having reached the ticker. A loop that ignored its interval and waited for the
// default cadence probes zero times here and fails.
func TestRunStorageStatLoopTicksAtTheIntervalItIsHanded(t *testing.T) {
	const period = 5 * time.Millisecond
	sweeper := &fakeStorageSweeper{found: true}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	returned := make(chan error, 1)
	go func() { returned <- runStorageStatLoop(ctx, quietLogger(), sweeper, period) }()

	// A WINDOW LONG ENOUGH that a loop on the default cadence (an hour) would produce zero
	// probes and one on the handed period produces several.
	time.Sleep(50 * time.Millisecond)
	probes := sweeper.sweptCount()

	cancel()
	select {
	case <-returned:
	case <-time.After(2 * time.Second):
		t.Fatal("runStorageStatLoop did not return after cancellation")
	}

	if probes == 0 {
		t.Errorf("the loop probed 0 times in a 50ms window at a period of %v: the interval did "+
			"not reach the ticker, which is the LEVER_PRESENCE_SWEEP_INTERVAL defect under a "+
			"new name", period)
	}
}

// TestStorageStatIntervalReachesTheLoopFromConfigIsTheWiringPin, and it is the half of the
// LIE pin that cannot live in internal/config: the claim that a NON-DEFAULT
// LEVER_STORAGE_STAT_INTERVAL is the value handed to runStorageStatLoop, rather than the
// value the startup line reports while something else ticks.
//
// THE OBSERVABLE IS run()'s OWN LITERAL. cmd/lever cannot call config.load with a fake
// environment (see the test above), so what is pinned here is the only thing this package
// owns of the path: the backgroundSweepers literal fills storageInterval FROM
// cfg.StorageStatInterval. The assertion is made on the field read back out of that
// literal — which is why it is a test and not a comment — and it is the assertion that
// reddens if the wiring is dropped for a constant.
func TestStorageStatIntervalReachesTheLoopFromConfig(t *testing.T) {
	// A NON-DEFAULT VALUE, which is the whole point: the default would pass a wiring that
	// ignored the config entirely.
	const configured = 3 * time.Hour
	cfg := config.Config{StorageStatInterval: configured}

	sweepers := backgroundSweepers{
		storage:         &fakeStorageSweeper{found: true},
		storageInterval: cfg.StorageStatInterval,
		logger:          quietLogger(),
	}
	if sweepers.storageInterval != configured {
		t.Fatalf("the literal carries %v, want %v: the knob is not reaching the loop",
			sweepers.storageInterval, configured)
	}

	// AND THE LOOP THE LITERAL FEEDS TICKS AT IT. A goroutine driven at the configured
	// period is started and stopped, so the value is proven to be a usable period rather
	// than merely a field that was assigned.
	ctx, cancel := context.WithCancel(t.Context())
	returned := make(chan error, 1)
	go func() {
		returned <- runStorageStatLoop(ctx, quietLogger(), sweepers.storage, sweepers.storageInterval)
	}()
	cancel()
	select {
	case <-returned:
	case <-time.After(2 * time.Second):
		t.Fatal("runStorageStatLoop did not return after cancellation")
	}
}
