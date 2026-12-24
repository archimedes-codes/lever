package store

import (
	"context"
	"errors"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/store/migrations"
)

// The notification queue's unit tests, and they need no database. The ones that do
// live in store_notify_queue_integration_test.go behind the `integration` build
// tag: the claim's row-level semantics — one winner of two concurrent claims, a leased
// row not being claimable again, `not_before` in the future being skipped — are ONLY
// provable against a real PostgreSQL, because they are properties of row locks and of
// `SKIP LOCKED` rather than of a string.
//
// This file mirrors store_notify_queue.go the way store_pairing_test.go mirrors
// store_pairing.go, per AGENTS.md's "tests mirror their production file".
//
// WHY THIS FILE DOES NOT JOIN THE TWELVE FORBIDDEN-TOKEN LISTS, and the reason it
// has to be written down rather than left to a reader who has seen the other files:
// store_device_lookup_test.go, store_devices_test.go and store_pairing_claim_test.go
// each carry a list of SQL tokens that must NOT appear, and `SKIP LOCKED` and
// `FOR UPDATE` are on two of them. This is the ONE FILE IN THE TREE WHERE THE TOKEN IS
// CORRECT — 0009's section 6 scopes the ban rather than bypassing it, quoting
// store_pairing.go's and store_settings.go's reasons verbatim and then PostgreSQL's own
// sanction for a queue-like table. The two places a reader looks are
// migrations_queue_test.go (which pins that the TOKEN IS NOT IN THE DDL) and this file
// (which pins that it is exactly here and nowhere else), and the three existing pins
// are left alone because none of them is about this table.
//
// WHAT THIS FILE PINS, in one list: the claim is a CTE whose predicate has BOTH arms
// (the due rows and the expired leases), no OFFSET anywhere, `SKIP LOCKED` on the
// claim ONLY, the reschedule puts the row BACK to 'pending', no RETURNING on any
// statement that does not need one, no hand-written transaction control, and every
// method guards a disconnected store. The row-level claims are the integration file's.

// TestNotificationQueueMethodsRejectADisconnectedStore pins the property every *PG
// method has: a *PG with no pool answers ErrDisabled rather than nil-dereferencing
// inside a request goroutine.
//
// It is the reason the queue's methods live on *PG rather than on the Store interface:
// Disabled gains no stubs, so "the server boots with no Postgres" holds by
// construction. The same claim is made for the users methods by
// TestUserMethodsRejectADisconnectedStore and for the pairing methods by
// TestPairingMethodsRejectADisconnectedStore.
//
// THE CLAIM IS THE ONE ARM THAT MATTERS MOST HERE, because server.NotificationQueue's
// whole nil-able contract is that cmd/lever can wire a *store.PG straight in with no
// adapter — so a poolless one is reachable by a composition that wired one by mistake,
// and the answer has to be a sentinel rather than a panic.
func TestNotificationQueueMethodsRejectADisconnectedStore(t *testing.T) {
	var p PG // zero value: no pool
	ctx := context.Background()

	if _, err := p.EnqueueNotification(ctx, "user-1", "question"); !errors.Is(err, ErrDisabled) {
		t.Errorf("EnqueueNotification() err = %v, want ErrDisabled", err)
	}
	if _, err := p.ClaimNotifications(ctx, 1, time.Second); !errors.Is(err, ErrDisabled) {
		t.Errorf("ClaimNotifications() err = %v, want ErrDisabled", err)
	}
	if err := p.CompleteNotification(ctx, "row-1", 1); !errors.Is(err, ErrDisabled) {
		t.Errorf("CompleteNotification() err = %v, want ErrDisabled", err)
	}
	if err := p.RescheduleNotification(ctx, "row-1", 1, time.Second, "timeout"); !errors.Is(err, ErrDisabled) {
		t.Errorf("RescheduleNotification() err = %v, want ErrDisabled", err)
	}
	if err := p.ParkNotification(ctx, "row-1", 1, "http_4xx"); !errors.Is(err, ErrDisabled) {
		t.Errorf("ParkNotification() err = %v, want ErrDisabled", err)
	}
	if _, err := p.RefreshNotificationLease(ctx, "row-1", 1, time.Minute); !errors.Is(err, ErrDisabled) {
		t.Errorf("RefreshNotificationLease() err = %v, want ErrDisabled", err)
	}
	if _, err := p.MarkSendAttempted(ctx, "row-1", 1); !errors.Is(err, ErrDisabled) {
		t.Errorf("MarkSendAttempted() err = %v, want ErrDisabled", err)
	}
	if err := p.RescheduleInfrastructure(ctx, "row-1", 1, time.Second, 1, "infrastructure"); !errors.Is(err, ErrDisabled) {
		t.Errorf("RescheduleInfrastructure() err = %v, want ErrDisabled", err)
	}
	if _, err := p.PurgeNotifications(ctx, time.Now()); !errors.Is(err, ErrDisabled) {
		t.Errorf("PurgeNotifications() err = %v, want ErrDisabled", err)
	}
}

// TestClaimNotificationsSQLIsACTEWithSkipLockedOverAPendingPredicate is the
// statement's shape, and every needle in it is a mistake this file exists to catch.
//
// THE PREDICATE'S TWO ARMS ARE THE TWO WAYS A ROW IS WORKABLE, and each one removed
// breaks a different property: `status = 'pending' AND not_before <= now()` is the
// queue, `status = 'sending' AND locked_until … < now()` is the recovery of a row
// whose worker died, `ORDER BY not_before, id` is the total order whose tiebreaker
// makes a batch deterministic, and `FOR UPDATE SKIP LOCKED` is the work distribution
// 0009's section 6 scopes. None of the four is visible from Go.
//
// THE SECOND ARM IS THE ONE THIS TEST DID NOT USED TO ASSERT, and its absence is why
// `locked_until` shipped with three writers and no reader: a claim that took only
// `pending` rows never looks at a lease, so a worker death between the claim and the
// terminal statement orphaned the row forever. Removing the arm fails here.
func TestClaimNotificationsSQLIsACTEWithSkipLockedOverBothWorkableArms(t *testing.T) {
	for _, want := range []struct{ what, needle string }{
		{"the atomic operator pause barrier locks the singleton control row FOR SHARE so PauseNotificationQueue waits for in-flight claims",
			"WITH ctrl AS ("},
		{"the pause table predicate, reading the singleton control row with FOR SHARE",
			"FROM notification_queue_control"},
		{"the claim is a CTE, because a scalar subquery with FOR UPDATE may be re-executed\nper outer row and the batch bound would stop being the LIMIT",
			"next AS ("},
		{"the pause check inside the claim CTE",
			"WHERE NOT EXISTS ("},
		{"the due arm, which is the queue: a `pending` row whose backoff has elapsed",
			"(status = 'pending' AND not_before <= now())"},
		{"the due predicate compared against the DATABASE's clock, never a Go time.Time",
			"not_before <= now()"},
		{"THE EXPIRED-LEASE ARM, including the not_before <= now() guard so a crashed row\nstill honours its scheduled backoff when reclaimed",
			"OR (status = 'sending' AND not_before <= now() AND locked_until IS NOT NULL AND locked_until < now())"},
		{"the total order, with the id tiebreaker — two rows in one transaction share a\nnot_before to the microsecond, and a tie without a tiebreaker is a guess",
			"ORDER BY not_before, id"},
		{"the batch bound is the LIMIT and not an OFFSET page",
			"LIMIT $1"},
		{"the lease clause, cast so the parameter's type is inferable",
			"locked_until = now() + $2::interval"},
		{"the attempt counter is incremented by the CLAIM, so a worker that crashes\nmid-send has still spent an attempt AND so a reclaimed row gets no free one",
			"attempts = q.attempts + 1"},
		{"SKIP LOCKED, which is the work distribution rather than a correctness failure",
			"FOR UPDATE SKIP LOCKED"},
		{"the worker needs the row back, so the claim is the one statement with RETURNING",
			"RETURNING q.id, q.user_id, q.kind, q.attempts, q.send_attempts, q.infra_attempts"},
	} {
		if !strings.Contains(claimNotificationsSQL, want.needle) {
			t.Errorf("claimNotificationsSQL is missing %s:\n%s", want.what, claimNotificationsSQL)
		}
	}

	// NO OFFSET, and the reason is PostgreSQL's own: "rows skipped over by OFFSET will
	// get locked". A claim that paged with OFFSET would lock the rows it was trying to
	// skip over, which is the opposite of what SKIP LOCKED is for.
	if strings.Contains(claimNotificationsSQL, "OFFSET") {
		t.Errorf("claimNotificationsSQL contains OFFSET: PostgreSQL warns that rows skipped "+
			"over by OFFSET will get locked, so it defeats the SKIP LOCKED it sits beside:\n%s",
			claimNotificationsSQL)
	}

	// And the lock is taken INSIDE the CTE, on the row set the LIMIT bound, and not on
	// the outer UPDATE: a `FOR UPDATE` on the UPDATE itself would lock every row the
	// join matched rather than the batch the CTE selected.
	if i := strings.Index(claimNotificationsSQL, "FOR UPDATE SKIP LOCKED"); i < 0 {
		t.Fatal("unreachable: the needle above already asserts it")
	} else if j := strings.Index(claimNotificationsSQL, "UPDATE notification_queue AS q"); j >= 0 && i > j {
		t.Errorf("claimNotificationsSQL takes the lock on the outer UPDATE rather than inside "+
			"the CTE, so the batch bound would not bound the locks:\n%s", claimNotificationsSQL)
	}
}

// TestOnlyTheClaimCarriesSkipLocked is the scoping assertion, and it is the one that
// makes 0009's section 6 checkable rather than rhetorical.
//
// The three existing forbidden-token pins in this package read `SKIP LOCKED` and
// `FOR UPDATE` as wrong, and they are right for the statements they cover. This is the
// file where the token is correct, so the assertion is not "the token appears nowhere"
// but "the token appears in EXACTLY ONE statement, and it is the claim" — because a
// locking clause on any of the four id-keyed statements would be a lock held across a
// network send (store_settings.go's reason) over a row the lease already excludes.
func TestOnlyTheClaimCarriesSkipLocked(t *testing.T) {
	statements := map[string]string{
		"enqueueNotificationSQL":      enqueueNotificationSQL,
		"claimNotificationsSQL":       claimNotificationsSQL,
		"completeNotificationSQL":     completeNotificationSQL,
		"rescheduleNotificationSQL":   rescheduleNotificationSQL,
		"parkNotificationSQL":         parkNotificationSQL,
		"refreshNotificationLeaseSQL": refreshNotificationLeaseSQL,
		"markSendAttemptedSQL":        markSendAttemptedSQL,
		"rescheduleInfrastructureSQL": rescheduleInfrastructureSQL,
		"purgeNotificationsSQL":       purgeNotificationsSQL,
	}

	for name, sql := range statements {
		switch name {
		case "claimNotificationsSQL":
			if !strings.Contains(sql, "SKIP LOCKED") {
				t.Errorf("%s is the ONE statement that must carry SKIP LOCKED, and it does not:\n%s",
					name, sql)
			}
		default:
			for _, token := range []string{"SKIP LOCKED", "FOR UPDATE", "FOR SHARE", "FOR NO KEY UPDATE"} {
				if strings.Contains(sql, token) {
					t.Errorf("%s carries %q: a row named by id is key-addressed, the lease "+
						"already excludes other workers, and a lock here is a lock held across a "+
						"network send (0009's section 6):\n%s", name, token, sql)
				}
			}
		}
	}
}

// TestPurgeNotificationsSQLPinsBothHalvesOfThePredicate is the two-assertion pin over
// purgeNotificationsSQL, and its subject is the statement's doc: `finalized_at < $1`
// AND `status IN ('sent', 'dead')` are the SAME predicate by 0009's second CHECK, and
// the pair is deliberately "safe rather than merely consistent" — naming both means a
// future schema change that broke the tie cannot quietly turn the purge into a DELETE
// over rows somebody is still owed.
//
// BOTH HALVES ARE ASSERTED SEPARATELY BECAUSE THE FAILURE MODES DIFFER. Dropping the
// status half is the worse of the two — a purge that deletes un-finalised rows destroys
// notifications a user is owed, the one loss the queue exists to prevent — and the stamp
// half alone would still let a `sent` row finalised by a hand-edit outlive its
// retention. A single Contains over the whole predicate would pass on either half alone,
// so the two are two assertions.
//
// It sits beside TestOnlyTheClaimCarriesSkipLocked for the same reason it is written the
// way it is: a SQL string is only testable if something can name it, and the const is
// that name.
func TestPurgeNotificationsSQLPinsBothHalvesOfThePredicate(t *testing.T) {
	if !strings.Contains(purgeNotificationsSQL, "finalized_at < $1") {
		t.Errorf("purgeNotificationsSQL no longer filters on the cutoff `finalized_at < $1`, so "+
			"the 14-day retention is no longer the bound on what the purge deletes:\n%s",
			purgeNotificationsSQL)
	}
	if !strings.Contains(purgeNotificationsSQL, "status IN ('sent', 'dead')") {
		t.Errorf("purgeNotificationsSQL no longer filters on `status IN ('sent', 'dead')`, so the "+
			"purge could delete rows that are NOT terminal — notifications a user is still owed:\n%s",
			purgeNotificationsSQL)
	}
}

// TestOnlyTheClaimAndTheEnqueueReturnRows pins the absence of RETURNING on the
// statements that do not need it.
//
// claimSQL's doc states why the pairing claim omits it — "pgx's Exec throws result rows
// away" — and the same rule applies to the statements here that report a ROW COUNT
// and nothing else, where a RETURNING would invite a caller to branch on a returned
// value that its contract says to ignore.
//
// THE LOOP RANGES OVER EVERY QUEUE STATEMENT AND THE MESSAGE NAMES ONLY THE ONES
// THAT LEGITIMATELY RETURN ROWS: the enqueue, which returns the id its caller needs,
// and the claim, which returns the rows. Every other statement in the map must not
// carry RETURNING. Naming the count in the message rather than in the test's name
// keeps the name true of what it loops over.
func TestOnlyTheClaimAndTheEnqueueReturnRows(t *testing.T) {
	for name, sql := range map[string]string{
		"enqueueNotificationSQL":      enqueueNotificationSQL,
		"claimNotificationsSQL":       claimNotificationsSQL,
		"completeNotificationSQL":     completeNotificationSQL,
		"rescheduleNotificationSQL":   rescheduleNotificationSQL,
		"parkNotificationSQL":         parkNotificationSQL,
		"refreshNotificationLeaseSQL": refreshNotificationLeaseSQL,
		"markSendAttemptedSQL":        markSendAttemptedSQL,
		"rescheduleInfrastructureSQL": rescheduleInfrastructureSQL,
		"purgeNotificationsSQL":       purgeNotificationsSQL,
	} {
		wantReturning := name == "enqueueNotificationSQL" || name == "claimNotificationsSQL"
		if strings.Contains(sql, "RETURNING") != wantReturning {
			t.Errorf("%s contains RETURNING = %v, want %v: the row-count statements report "+
				"a row count and nothing else:\n%s", name, !wantReturning, wantReturning, sql)
		}
	}
}

// TestTheThreeIdKeyedStatementsAreGatedOnTheSendingStatus is the concurrency claim, and
// it is the mechanism claimSQL documents: zero rows affected is the LOSS SIGNAL, not an
// error.
//
// Each of the FOUR statements that finalise, reschedule or refresh a row carries
// `AND status = 'sending'`, so a row another worker already finalised — a lease that
// expired and was re-claimed, a row parked by hand — updates nothing. PostgreSQL
// re-evaluates the WHERE clause against the newest committed tuple version
// (EvalPlanQual), so two concurrent completions of one row cannot both stamp it.
//
// THE NAME STILL SAYS THREE BECAUSE IT NAMES THE TERMINAL/REQUEUE TRIO; the refresh
// joined the loop in the same commit that added the claim fence, and the paragraph
// below records that rather than renaming the test.
//
// THE FENCE IS ASSERTED FOR ALL FOUR ID-KEYED STATEMENTS, and the name says four
// rather than three because the refresh joined the set: complete, reschedule,
// park and refresh each carry `AND attempts = $n` so a worker whose lease expired
// and whose row was reclaimed at a higher count writes zero rows and changes
// nothing. The fourth id-keyed statement in this file is purgeNotificationsSQL,
// and it is NOT gated on a status or an attempt count because a purge deletes
// terminal rows by their stamp.
func TestTheThreeIdKeyedStatementsAreGatedOnTheSendingStatus(t *testing.T) {
	for name, sql := range map[string]string{
		"completeNotificationSQL":     completeNotificationSQL,
		"rescheduleNotificationSQL":   rescheduleNotificationSQL,
		"parkNotificationSQL":         parkNotificationSQL,
		"refreshNotificationLeaseSQL": refreshNotificationLeaseSQL,
		"markSendAttemptedSQL":        markSendAttemptedSQL,
		"rescheduleInfrastructureSQL": rescheduleInfrastructureSQL,
	} {
		if !strings.Contains(sql, "AND status = 'sending'") {
			t.Errorf("%s is not gated on `status = 'sending'`, so a second worker's statement "+
				"would clobber a row it no longer holds:\n%s", name, sql)
		}
		if !strings.Contains(sql, "WHERE id = $1") {
			t.Errorf("%s does not name the row by primary key:\n%s", name, sql)
		}
		if !strings.Contains(sql, "AND attempts = $") {
			t.Errorf("%s lacks the claim fence `AND attempts = $n`: a late outcome from a worker "+
				"whose row was reclaimed at a higher count would clobber the row the reclaiming "+
				"worker now owns:\n%s", name, sql)
		}
	}

	// AND THE TWO TERMINAL STATEMENTS BOTH STAMP finalized_at, because 0009's second
	// CHECK ties the terminal statuses to the stamp: a completion that stamped `status`
	// alone would be REJECTED by the database, and a park that did not would leave a
	// row PurgeNotifications can never see.
	for name, sql := range map[string]string{
		"completeNotificationSQL": completeNotificationSQL,
		"parkNotificationSQL":     parkNotificationSQL,
	} {
		if !strings.Contains(sql, "finalized_at = now()") {
			t.Errorf("%s does not stamp finalized_at, so 0009's CHECK ((status IN ('sent','dead')) "+
				"= (finalized_at IS NOT NULL)) would reject it:\n%s", name, sql)
		}
		if !strings.Contains(sql, "locked_until = NULL") {
			t.Errorf("%s leaves the lease stamped on a finished row, so the lease index would "+
				"carry rows no worker will ever look at again:\n%s", name, sql)
		}
	}

	// AND THE RESCHEDULE STAMPS NEITHER, for the same CHECK read from the other side: a
	// row scheduled for a second attempt is not finished.
	if strings.Contains(rescheduleNotificationSQL, "finalized_at") {
		t.Errorf("rescheduleNotificationSQL stamps finalized_at, which would make 0009's CHECK "+
			"reject it — a row scheduled for a retry is not finished:\n%s", rescheduleNotificationSQL)
	}
	// And it clears the lease so the row is claimable again the moment not_before arrives.
	if !strings.Contains(rescheduleNotificationSQL, "locked_until = NULL") {
		t.Errorf("rescheduleNotificationSQL does not clear locked_until, so a row in backoff "+
			"would stay leased:\n%s", rescheduleNotificationSQL)
	}
	// AND IT PUTS THE ROW BACK TO `pending`, which is the assertion this file was one
	// step short of and the reason the card's central feature shipped broken. The claim
	// reads `status = 'pending'`, so a reschedule that left the row at `sending` — with
	// the lease cleared and `not_before` in the future — produced a row NO statement in
	// the tree could reach again: not claimable, not terminal, invisible to
	// PurgeNotifications and to the dead-letter count. Clearing the lease alone is half
	// a retry, and this is the half that was missing.
	if !strings.Contains(rescheduleNotificationSQL, "status = 'pending'") {
		t.Errorf("rescheduleNotificationSQL does not set status = 'pending', so a rescheduled row "+
			"is stranded at 'sending' where the claim can never see it again — the retry never "+
			"happens and the row is orphaned:\n%s", rescheduleNotificationSQL)
	}
	// AND IT DOES NOT TOUCH `attempts` IN ITS SET LIST, for the reason
	// rescheduleNotificationSQL's doc gives: the CLAIM is the only statement that
	// counts an attempt, so a second increment here would double-count and park a
	// row at half its budget. 0009's section 8 used to map this method to
	// "not_before, attempts, last_error_class" and the word `attempts` there was
	// false about the SQL. The fence is a WHERE PREDICATE, not a SET entry: the
	// statement reads `attempts` to match the claim's count and writes nothing to
	// the column, so the counter is still a property of CLAIMS and not of outcomes.
	if strings.Contains(strings.Split(rescheduleNotificationSQL, "WHERE")[0], "attempts") {
		t.Errorf("rescheduleNotificationSQL writes the attempt counter in its SET list, so one attempt "+
			"is counted twice and a notification parks at half its budget — the claim increments and only the "+
			"claim does:\n%s", rescheduleNotificationSQL)
	}
	if !strings.Contains(rescheduleNotificationSQL, "not_before = now() + GREATEST($2::interval, interval '0')") {
		t.Errorf("rescheduleNotificationSQL must use PostgreSQL now() + GREATEST($2::interval, interval '0'):\n%s", rescheduleNotificationSQL)
	}
	if !strings.Contains(rescheduleNotificationSQL, "AND attempts = $4") {
		t.Errorf("rescheduleNotificationSQL lacks the claim fence `AND attempts = $4`: a late reschedule "+
			"from a worker whose row was reclaimed at a higher count would clobber the row the reclaiming "+
			"worker now owns:\n%s", rescheduleNotificationSQL)
	}
}

// TestEnqueueNotificationBindsUserThenKindAndNamesNoDefaultedColumn is the enqueue's
// shape, and both halves catch a different mistake.
//
// THE BIND ORDER: $1 is user_id and $2 is kind, the order the column list is in — the
// rule upsertUserSQL states, and both arguments are strings so a swap compiles cleanly
// and stores the kind in the owner column.
//
// THE COLUMN LIST IS TWO COLUMNS: every other column carries a default in 0009, and
// naming one here would be a second place the default has to be right. The one that
// must NOT appear is `status`, because a row inserted as anything but 'pending' would
// never be claimed — and it would never be claimed SILENTLY, it would simply be a row
// nobody reads.
func TestEnqueueNotificationBindsUserThenKindAndNamesNoDefaultedColumn(t *testing.T) {
	if !strings.Contains(enqueueNotificationSQL, "INSERT INTO notification_queue (user_id, kind)") {
		t.Errorf("enqueueNotificationSQL does not insert exactly (user_id, kind), so a defaulted "+
			"column is being written by hand:\n%s", enqueueNotificationSQL)
	}
	if !strings.Contains(enqueueNotificationSQL, "VALUES ($1, $2)") {
		t.Errorf("enqueueNotificationSQL does not bind $1 and $2 in the column list's order:\n%s",
			enqueueNotificationSQL)
	}
	if !strings.Contains(enqueueNotificationSQL, "RETURNING id") {
		t.Errorf("enqueueNotificationSQL does not return the id, which the worker's next "+
			"statement needs:\n%s", enqueueNotificationSQL)
	}

	// The column list must not name a column 0009 defaults, and `status` is the one
	// whose omission is load-bearing rather than tidy.
	for _, unwanted := range []string{"status", "not_before", "attempts", "send_attempts", "infra_attempts",
		"max_attempts", "locked_until", "finalized_at", "created_at"} {
		if strings.Contains(strings.Split(enqueueNotificationSQL, "VALUES")[0], unwanted) {
			t.Errorf("enqueueNotificationSQL names %q in its column list, but 0009 defaults it "+
				"and writing it by hand is a second place the default has to be right:\n%s",
				unwanted, enqueueNotificationSQL)
		}
	}
}

// TestTheQueueStatementsCarryNoHandWrittenTransactionControl is the rule
// claimPairingCode states: pgx manages the block, and writing BEGIN, COMMIT or ROLLBACK
// inside a managed transaction is how you get "there is already a transaction in
// progress".
//
// IT IS ALSO THE CLAIM'S OWN COMMIT-BEFORE-SEND CONTRACT, from the other side: the
// claim must not open a transaction, because holding one across a notifier's
// Data()+Close() pins 1 of MaxConns=10 connections per notification and pins the xmin
// horizon behind it. A BEGIN in the statement would be that mistake spelled in SQL.
func TestTheQueueStatementsCarryNoHandWrittenTransactionControl(t *testing.T) {
	for name, sql := range map[string]string{
		"enqueueNotificationSQL":      enqueueNotificationSQL,
		"claimNotificationsSQL":       claimNotificationsSQL,
		"completeNotificationSQL":     completeNotificationSQL,
		"rescheduleNotificationSQL":   rescheduleNotificationSQL,
		"parkNotificationSQL":         parkNotificationSQL,
		"refreshNotificationLeaseSQL": refreshNotificationLeaseSQL,
		"markSendAttemptedSQL":        markSendAttemptedSQL,
		"rescheduleInfrastructureSQL": rescheduleInfrastructureSQL,
		"purgeNotificationsSQL":       purgeNotificationsSQL,
	} {
		for _, unwanted := range []string{"BEGIN", "COMMIT", "ROLLBACK"} {
			if strings.Contains(sql, unwanted) {
				t.Errorf("%s contains %q: pgx owns the transaction block, and a claim that "+
					"held one across a send would pin a pooled connection per notification:\n%s",
					name, unwanted, sql)
			}
		}
	}
}

// TestQueueMaxAttemptsMatchesTheMigrationDefault reads BOTH spellings of the number and
// asserts they agree, and the reason a string test over a .sql file is the right shape
// for it is that the two live in different languages and NOTHING ELSE CONNECTS THEM.
//
// WHAT THE TEST USED TO BE, and why it is replaced rather than kept: it was named
// TestQueueMaxAttemptsIsTheMigrationDefault and asserted `QueueMaxAttempts != 8` — one
// literal against another literal, in one file, never opening the migration it was named
// for. It could not fail when the migration changed, so it proved nothing and its name
// was the only reason anyone believed it proved something.
//
// THE MISMATCH IT NOW CATCHES IS SILENT IN THE WORSE DIRECTION. `max_attempts DEFAULT 3`
// in the schema with queueMaxAttempts at 8 means a row nobody has claimed yet carries a
// cap the Go half does not know about: the worker compares against ITS constant, so the
// schema's number would simply be wrong and nobody would notice until a notification
// stopped arriving or arrived twice.
//
// AND THE CONSTANT IS UNEXPORTED BECAUSE ITS CALLER DOES NOT EXIST (see its doc), so
// this is the only place in the tree where the two numbers are connected at all.
func TestQueueMaxAttemptsMatchesTheMigrationDefault(t *testing.T) {
	sql, err := migrations.Read("0009_notification_queue.sql")
	if err != nil {
		t.Fatalf("migrations.Read(0009_notification_queue.sql) returned an error: %v", err)
	}

	match := regexp.MustCompile(`max_attempts\s+integer\s+NOT NULL\s+DEFAULT\s+(\d+)`).FindStringSubmatch(sql)
	if match == nil {
		t.Fatalf("0009_notification_queue.sql has no `max_attempts integer NOT NULL DEFAULT <n>` "+
			"column, so the schema's attempt cap cannot be compared with queueMaxAttempts (%d)",
			queueMaxAttempts)
	}
	fromMigration, convErr := strconv.Atoi(match[1])
	if convErr != nil {
		t.Fatalf("0009's max_attempts default %q is not a number: %v", match[1], convErr)
	}
	if fromMigration != queueMaxAttempts {
		t.Errorf("0009's max_attempts DEFAULT is %d and queueMaxAttempts is %d: the two are the "+
			"same number spelled in two languages, and a mismatch means a row nobody has claimed "+
			"yet carries a cap the Go half does not know about", fromMigration, queueMaxAttempts)
	}

	// AND THE GO SIDE IS STILL THE DOCUMENTED EIGHT, because three is internal/notify's
	// SYNCHRONOUS budget and the channels this queue exists for each document a wait
	// longer than it (Slack's own example is Retry-After: 30, Discord's is 65 s). Without
	// this half the test above would pass on a migration and a constant that had BOTH
	// moved to 3.
	if queueMaxAttempts != 8 {
		t.Errorf("queueMaxAttempts = %d, want 8: three is internal/notify's SYNCHRONOUS budget, "+
			"and the channels this queue exists for each document a wait longer than it",
			queueMaxAttempts)
	}
}

func TestRecoveryCounterStatementsAreFencedToTheCurrentClaim(t *testing.T) {
	const wantSend = "UPDATE notification_queue SET send_attempts = send_attempts + 1 WHERE id = $1 AND status = 'sending' AND attempts = $2"
	if markSendAttemptedSQL != wantSend {
		t.Errorf("markSendAttemptedSQL = %q, want %q", markSendAttemptedSQL, wantSend)
	}

	const wantInfrastructure = `UPDATE notification_queue
     SET status = 'pending',
         not_before = now() + GREATEST($3::interval, interval '0'),
         infra_attempts = $4,
         last_error_class = $5,
         locked_until = NULL
   WHERE id = $1
     AND status = 'sending'
     AND attempts = $2`
	if rescheduleInfrastructureSQL != wantInfrastructure {
		t.Errorf("rescheduleInfrastructureSQL = %q, want %q", rescheduleInfrastructureSQL, wantInfrastructure)
	}

	for name, sql := range map[string]string{
		"markSendAttemptedSQL":        markSendAttemptedSQL,
		"rescheduleInfrastructureSQL": rescheduleInfrastructureSQL,
	} {
		if strings.Contains(sql, "FOR UPDATE") || strings.Contains(sql, "SKIP LOCKED") {
			t.Errorf("%s takes a row lock: the existing claim fence is the lock's replacement:\n%s", name, sql)
		}
	}
	setClause := func(sql string) string {
		set := strings.SplitN(sql, " SET ", 2)
		if len(set) != 2 {
			return ""
		}
		return strings.SplitN(set[1], " WHERE ", 2)[0]
	}
	if strings.Contains(setClause(markSendAttemptedSQL), " attempts = ") {
		t.Errorf("markSendAttemptedSQL writes the claim fence in its SET list:\n%s", markSendAttemptedSQL)
	}
	if strings.Contains(setClause(rescheduleInfrastructureSQL), " attempts = ") ||
		strings.Contains(setClause(rescheduleInfrastructureSQL), " send_attempts = ") {
		t.Errorf("rescheduleInfrastructureSQL writes attempts or send_attempts:\n%s", rescheduleInfrastructureSQL)
	}
}

// TestNotificationRowCarriesNoAddress is the at-rest property asserted on the Go type
// rather than on the schema, and it is the assertion that survives a future card adding
// a column to NotificationRow.
//
// 0009's section 2 is the argument: a `to` column would void the at-rest property for
// ONE column, because a dump of this table would then yield every human's address. The
// row's fields are pinned by NAME so the assertion is about the set and not about
// the count — a field that is not an address fails on the name list rather than on
// a length, and the failure message says which field appeared.
//
// cmd/lever's row-seam test pins the same names PLUS their order and types against
// notify.QueueRow; this one pins that none of them is a recipient.
func TestNotificationRowCarriesNoAddress(t *testing.T) {
	rowType := reflect.TypeOf(NotificationRow{})

	wantFields := []string{"ID", "UserID", "Kind", "Attempts", "SendAttempts", "InfraAttempts"}
	if rowType.NumField() != len(wantFields) {
		t.Fatalf("NotificationRow has %d fields, want %d (%v): the row is an owner id and a kind "+
			"and NOTHING a dump could read as a recipient", rowType.NumField(), len(wantFields),
			wantFields)
	}
	for i, want := range wantFields {
		if got := rowType.Field(i).Name; got != want {
			t.Errorf("NotificationRow field %d = %q, want %q", i, got, want)
		}
	}

	// THE NAME LIST IS PINNED, not the type names: Kind is a plain `string` here and
	// notify.Kind across the seam, and the reason is on the type — `type Kind string` is
	// not identical to `string`, so a Kind on one side is a second reason the assertion
	// in notify's DrainOne would fail.
	for _, field := range []string{"Address", "To", "Email", "Subject", "Body", "Recipient"} {
		if _, ok := rowType.FieldByName(field); ok {
			t.Errorf("NotificationRow has a %q field: 0009's section 2 forbids a recipient or a "+
				"piece of prose on the row, because the address is resolved at DELIVERY", field)
		}
	}
	// FieldByName returns (StructField, bool), so the bool is checked FIRST: a Kind
	// that has been renamed would otherwise panic on the zero StructField's .Type.
	// Failing on a missing field is the point — this assertion exists to catch the
	// field moving, not to crash when it does.
	kindField, ok := rowType.FieldByName("Kind")
	if !ok {
		t.Error("NotificationRow has no \"Kind\" field: 0009's section 2 names it, and the " +
			"worker's DrainOne assertion depends on it, so a rename must fail here rather than " +
			"panic in the type check below")
	} else if got := kindField.Type.Kind(); got != reflect.String {
		t.Errorf("NotificationRow.Kind's kind is %s, want a plain string: notify.Kind is `type Kind "+
			"string` and is therefore NOT identical to it, so a Kind on this side of the seam would "+
			"be a second reason the worker's assertion fails", got)
	}
}
