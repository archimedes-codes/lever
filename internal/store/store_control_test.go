package store

import (
	"context"
	"errors"
	"os"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The command ledger's unit tests, and they need no database. The database-bound
// ones — the keyed insert's conflict behaviour against a real PostgreSQL, and the
// three ON DELETE CASCADE arms — live behind the `integration` build tag: the
// cascades in 0010_control_commands_integration_test.go, which is where the live
// catalog proves them.
//
// This file mirrors store_control.go the way store_notify_queue_test.go mirrors
// store_notify_queue.go, per AGENTS.md's "tests mirror their production file".
//
// WHAT THIS FILE PINS, in one list: every method guards a disconnected store; the
// insert binds user_id FIRST and names no defaulted column; the conflict arm is
// DO NOTHING and not DO UPDATE; the delivered stamp is owner-scoped and
// first-wins; the audit read selects the eight metadata columns and no payload
// column anywhere; the row types carry no field that could hold a prompt; the
// conflict and not-found states are sentinel values rather than strings; and all
// four statements number their placeholders contiguously.
//
// The at-most-once SEMANTICS — a duplicate key returning the original row, a
// different-content duplicate conflicting — are properties of the SERVER's
// conflict resolution and are proved in the integration file. What is pinned here
// is the statement shape those semantics rest on, which is the half a no-database
// test can see.

// TestCommandMethodsRejectADisconnectedStore pins the property every *PG method
// has: a *PG with no pool answers ErrDisabled rather than nil-dereferencing
// inside a request goroutine.
//
// It is the reason the ledger's methods live on *PG rather than on the Store
// interface: Disabled gains no stubs, so "the server boots with no Postgres"
// holds by construction. The same claim is made for the queue methods by
// TestNotificationQueueMethodsRejectADisconnectedStore and for the users methods
// by TestUserMethodsRejectADisconnectedStore.
func TestCommandMethodsRejectADisconnectedStore(t *testing.T) {
	var p PG // zero value: no pool
	ctx := context.Background()

	if _, err := p.RecordCommand(ctx, CommandIn{
		CommandID: "cmd-1", UserID: "user-1", TargetID: "device-1",
		ControllerID: "device-2", Verb: "status",
	}); !errors.Is(err, ErrDisabled) {
		t.Errorf("RecordCommand() err = %v, want ErrDisabled", err)
	}
	if err := p.MarkCommandDelivered(ctx, "user-1", "cmd-1", time.Now()); !errors.Is(err, ErrDisabled) {
		t.Errorf("MarkCommandDelivered() err = %v, want ErrDisabled", err)
	}
	if _, err := p.RecentCommandsForUser(ctx, "user-1", 10); !errors.Is(err, ErrDisabled) {
		t.Errorf("RecentCommandsForUser() err = %v, want ErrDisabled", err)
	}
}

// TestRecordCommandSQLBindsUserIDFirst pins the owner-scoping convention on the
// insert: `user_id` is the FIRST column of the column list and $1 is the FIRST
// bound argument, per the rule store_users.go states and this card's acceptance
// criterion.
//
// The substrings are asserted WITHOUT leading whitespace, the way
// TestDeviceSQLBindsFourParameters does it: recordCommandSQL is a raw string
// whose continuation lines are indented, and a test that copied the indentation
// from one place while the constant kept another would produce a red test with no
// visible cause.
func TestRecordCommandSQLBindsUserIDFirst(t *testing.T) {
	for _, want := range []string{
		"INSERT INTO control_commands",
		"(user_id, command_id, target_id, controller_id, verb)",
		"VALUES ($1, $2, $3, $4, $5)",
	} {
		if !strings.Contains(recordCommandSQL, want) {
			t.Errorf("recordCommandSQL is missing %q:\n%s", want, recordCommandSQL)
		}
	}

	// The first BOUND parameter must be $1 and it must bind user_id: five
	// interchangeable-ish strings, so a swapped bind compiles cleanly and stores
	// the key in the owner column — the silent-failure class UpsertUser's doc
	// names. The position of the $1 in the VALUES list is the whole assertion.
	if !strings.HasPrefix(strings.SplitN(recordCommandSQL, "$", 2)[1], "1,") {
		t.Errorf("recordCommandSQL's first bound parameter is not $1:\n%s", recordCommandSQL)
	}
	values := recordCommandSQL[strings.Index(recordCommandSQL, "VALUES")+len("VALUES "):]
	if !strings.HasPrefix(values, "($1, $2") {
		t.Errorf("recordCommandSQL's VALUES list does not open with $1 (user_id):\n%s",
			recordCommandSQL)
	}
}

// TestRecordCommandSQLIsKeyedDoNothing pins the two arms that make the insert a
// keyed insert rather than a plain one: the conflict target is the primary key and
// the arm is DO NOTHING.
//
// DO UPDATE WOULD BE THE SECOND SHELL COMMAND. A DO UPDATE arm would make a
// same-key retry REWRITE accepted_at and reset delivered_at — a fresh command
// wearing the same key, which is the at-least-once-without-dedupe failure the
// design exists to prevent. The arm must stay DO NOTHING, and the zero-row result
// it produces is the signal RecordCommand reads.
func TestRecordCommandSQLIsKeyedDoNothing(t *testing.T) {
	if !strings.Contains(recordCommandSQL, "ON CONFLICT (command_id) DO NOTHING") {
		t.Errorf("recordCommandSQL is not a keyed insert with a DO NOTHING arm, so a "+
			"repeated key is either an error or a rewrite rather than a retry answering "+
			"with the original row:\n%s", recordCommandSQL)
	}
	if strings.Contains(recordCommandSQL, "DO UPDATE") {
		t.Errorf("recordCommandSQL carries a DO UPDATE arm: a same-key retry would rewrite "+
			"accepted_at and reset delivered_at, which is a second command with the same "+
			"key rather than a retry:\n%s", recordCommandSQL)
	}

	// NO DEFAULTED COLUMN IS NAMED, for the reason enqueueNotificationSQL's shape
	// test gives: accepted_at carries DEFAULT now() in 0010, and writing it by
	// hand would be a second place the default has to be right — and a Go clock
	// in that column is the disagreement claimPairingCode refuses. The column list
	// is the text before VALUES, so a needle here cannot be fooled by the same
	// word appearing in the RETURNING list.
	for _, unwanted := range []string{"accepted_at", "delivered_at", "result_code"} {
		if strings.Contains(strings.Split(recordCommandSQL, "VALUES")[0], unwanted) {
			t.Errorf("recordCommandSQL names %q in its column list, but 0010 either defaults "+
				"it or leaves it NULL for a row nobody has delivered:\n%s", unwanted, recordCommandSQL)
		}
	}
}

// TestMarkCommandDeliveredSQLIsOwnerScopedAndFirstWins pins the stamp's two
// predicates, and each catches a different mistake.
//
// THE OWNER PREDICATE IS THE SECURITY BOUNDARY: `user_id = $1` beside the key, so
// a command id from another human's ledger matches nothing — the same reasoning
// revokeOwnedDeviceSQL gives, and the acceptance criterion "every SQL statement
// leads with user_id" made checkable.
//
// `delivered_at IS NULL` IS FIRST-WINS: two streams taking the same command both
// run this and the second matches nothing, so the timestamp stays the first
// handover's rather than being clobbered — the zero-rows-is-the-signal mechanism
// completeNotificationSQL documents.
func TestMarkCommandDeliveredSQLIsOwnerScopedAndFirstWins(t *testing.T) {
	if !strings.Contains(markCommandDeliveredSQL, "WHERE user_id = $1") {
		t.Errorf("markCommandDeliveredSQL does not scope by user_id first, so any "+
			"authenticated human could stamp delivered_at on another human's row:\n%s",
			markCommandDeliveredSQL)
	}
	if !strings.Contains(markCommandDeliveredSQL, "AND command_id = $3") {
		t.Errorf("markCommandDeliveredSQL does not name the row by key:\n%s",
			markCommandDeliveredSQL)
	}
	if !strings.Contains(markCommandDeliveredSQL, "AND delivered_at IS NULL") {
		t.Errorf("markCommandDeliveredSQL is not first-wins, so a second handover clobbers "+
			"the timestamp of the first:\n%s", markCommandDeliveredSQL)
	}
	if strings.Contains(markCommandDeliveredSQL, "RETURNING") {
		t.Errorf("markCommandDeliveredSQL carries RETURNING: the row count is the whole "+
			"answer and a returned row would invite a caller to branch on it:\n%s",
			markCommandDeliveredSQL)
	}
}

// TestRecentCommandsForUserSQLSelectsNoPayloadColumn is the never-store rule read
// from the query side: the audit projection is CommandRow's eight metadata columns
// and nothing else, so no future edit can widen this read into a leak without also
// adding a column to the table — and the table's columns are pinned by
// 0010_control_commands_test.go on the migration side.
//
// The projection is asserted as a LIST of column names between SELECT and FROM,
// not as one whole-string needle, so re-indenting the statement does not fail the
// test for a reason that is not a leak.
// projectionColumn splits one top-level projection token into the COLUMN it names
// and whether the token wraps that column in a COALESCE.
//
// THE SPLIT IS BY PREFIX AND SUFFIX RATHER THAN BY REGEX, because the token is
// either a bare `name` or `COALESCE(name, 'fallback')` and nothing else appears in
// these projections. A token that is neither — a cast, an alias, an expression —
// reports the whole token as its name, which fails the position check below with
// the token itself in the message rather than being silently accepted.
func projectionColumn(token string) (name string, coalesced bool) {
	const open, closeParen = "COALESCE(", ")"
	if !strings.HasPrefix(token, open) || !strings.HasSuffix(token, closeParen) {
		return token, false
	}
	inner := strings.TrimSuffix(strings.TrimPrefix(token, open), closeParen)
	if comma := strings.Index(inner, ","); comma >= 0 {
		return strings.TrimSpace(inner[:comma]), true
	}
	return inner, true
}

// projectionTokens splits a projection list on its TOP-LEVEL commas and returns the
// tokens with surrounding space trimmed.
//
// WHY IT IS NOT strings.Fields(ReplaceAll(list, ",", " ")), which is what this file
// used to do. That form is fine while every token is a bare column name, and
// COALESCE(result_code, ”) has a comma of its own: the naive split turns one token
// into two, so the count check reports a NINTH column for an eight-column read and
// the eighth token compares as `COALESCE(result_code` against `result_code`. A
// comma inside parentheses belongs to the expression, and depth is what tells the
// two apart — the same rule SQL's own tokenizer applies.
func projectionTokens(projection string) []string {
	depth := 0
	start := 0
	out := []string{}
	for i, r := range projection {
		switch r {
		case '(':
			depth++
		case ')':
			if depth > 0 {
				depth--
			}
		case ',':
			if depth == 0 {
				out = append(out, strings.TrimSpace(projection[start:i]))
				start = i + 1
			}
		}
	}
	return append(out, strings.TrimSpace(projection[start:]))
}

// TestCommandProjectionsCoalesceTheNullableOutcome pins the SAME rule on the three
// statements the ledger reads a row back through.
//
// WHY IT IS A PIN AND NOT A COMMENT, with the defect it stands for. All three
// statements project result_code, and a fresh row's value there is NULL — the
// column has no default and nothing writes it until an outcome is recorded.
// recordCommandSQL's RETURNING is the sharp case: it runs on the INSERT that just
// wrote the row, so the very first dispatch of every new command read NULL back
// into a plain Go string, which pgx refuses, so the dispatch answered 500 before it
// reached the relay. The re-read is the same fact reached by the conflict path.
//
// The coalesce decides what a statement HANDS BACK; it does not give the column a
// default, which is why TestRecordCommandSQLIsKeyedDoNothing's "no defaulted column
// in the column list" rule still holds — that rule reads the text before VALUES.
func TestCommandProjectionsCoalesceTheNullableOutcome(t *testing.T) {
	// The needle is the whole expression rather than the word COALESCE, so a
	// coalesce over a DIFFERENT column — delivered_at, say — does not satisfy it.
	const needle = "COALESCE(result_code, '')"

	for name, sql := range map[string]string{
		"recordCommandSQL":         recordCommandSQL,
		"existingCommandSQL":       existingCommandSQL,
		"recentCommandsForUserSQL": recentCommandsForUserSQL,
	} {
		if !strings.Contains(sql, needle) {
			t.Errorf("%s does not project %s, and result_code is NULL on a row whose "+
				"outcome is unknown: pgx refuses a NULL into CommandRow's scan target and "+
				"the read fails at runtime:\n%s", name, needle, sql)
		}
		if !projectsColumn(sql, "result_code") {
			t.Errorf("%s does not project result_code at all, so the ledger's one outcome "+
				"column is never handed back to the caller:\n%s", name, sql)
		}
	}
}

// projectsColumn reports whether a statement's projection — a RETURNING list or a
// SELECT list, whichever the statement carries — names the column, tolerating the
// COALESCE wrapper. It answers from the tokens rather than from a substring match,
// so `result_code_history` does not count as `result_code`.
func projectsColumn(sql, column string) bool {
	rest := sql
	if i := strings.LastIndex(sql, "RETURNING"); i >= 0 {
		rest = sql[i+len("RETURNING"):]
	} else if i := strings.Index(sql, "SELECT"); i >= 0 {
		rest = sql[i+len("SELECT"):]
	}
	if end := strings.Index(rest, " FROM "); end >= 0 {
		rest = rest[:end]
	}
	for _, token := range projectionTokens(rest) {
		name, _ := projectionColumn(token)
		if name == column {
			return true
		}
	}
	return false
}

// TestRecentCommandsForUserSQLSelectsNoPayloadColumn is the audit read's projection
// pinned column by column, in order.
func TestRecentCommandsForUserSQLSelectsNoPayloadColumn(t *testing.T) {
	projection := recentCommandsForUserSQL[strings.Index(recentCommandsForUserSQL, "SELECT")+len("SELECT"):]
	if end := strings.Index(projection, " FROM "); end >= 0 {
		projection = projection[:end]
	} else {
		t.Fatalf("recentCommandsForUserSQL has no FROM clause to bound its projection:\n%s",
			recentCommandsForUserSQL)
	}

	want := []string{"command_id", "user_id", "target_id", "controller_id", "verb",
		"accepted_at", "delivered_at", "result_code"}
	got := projectionTokens(projection)
	if len(got) != len(want) {
		t.Fatalf("recentCommandsForUserSQL projects %d columns (%v), want the %d of CommandRow "+
			"(%v) — a ninth column is schema for a value the row type cannot carry, and the "+
			"never-store rule is what forbids it:\n%s",
			len(got), got, len(want), want, recentCommandsForUserSQL)
	}
	for i, name := range want {
		gotName, coalesced := projectionColumn(got[i])
		if gotName != name {
			t.Errorf("recentCommandsForUserSQL projects %q at position %d, want %q:\n%s",
				got[i], i, name, recentCommandsForUserSQL)
		}
		// AND THE NULLABLE OUTCOME COLUMN IS COALESCED, which is the second half of
		// the scan fix and the only half a no-database test can see. result_code is
		// NULL on a fresh row, pgx refuses a NULL into a plain string, and a
		// projection that lost the coalesce would answer 500 on every audit read of
		// an undelivered command. TestCommandProjectionsCoalesceTheNullableOutcome
		// pins the same thing on the other two statements.
		if name == "result_code" && !coalesced {
			t.Errorf("recentCommandsForUserSQL projects result_code WITHOUT "+
				"COALESCE(result_code, ''): a row whose outcome is unknown reads back as "+
				"SQL NULL and pgx refuses it into CommandRow's scan target:\n%s",
				recentCommandsForUserSQL)
		}
	}

	// AND THE OWNER PREDICATE IS FIRST, per the convention store_users.go states:
	// the user id comes from an authenticated session, never from a URL.
	if !strings.Contains(recentCommandsForUserSQL, "WHERE user_id = $1") {
		t.Errorf("recentCommandsForUserSQL does not scope by user_id first:\n%s",
			recentCommandsForUserSQL)
	}
	if !strings.Contains(recentCommandsForUserSQL, "ORDER BY accepted_at DESC") {
		t.Errorf("recentCommandsForUserSQL is not newest-first, which is the audit order the "+
			"index control_commands_user_idx covers:\n%s", recentCommandsForUserSQL)
	}
	if !strings.Contains(recentCommandsForUserSQL, "LIMIT $2") {
		t.Errorf("recentCommandsForUserSQL does not bound the read by a bound LIMIT:\n%s",
			recentCommandsForUserSQL)
	}
}

// TestCommandTypesCarryNoPayloadField is the at-rest property asserted on the Go
// types rather than on the schema, and it is the assertion that survives a future
// card adding a field to CommandIn or CommandRow.
//
// The never-store rule (store_control.go's header) forbids prompts, message
// bodies, tool arguments, tool results, attachments, filenames, URLs, command
// output and raw error text, and the field-name lists below are that rule spelled
// as identifiers. A field that passes the list is not automatically allowed — the
// rule is about what a field HOLDS, and a field named `Text` would pass a name
// list while failing the rule — but a field NAMED one of these is the mistake the
// list exists to catch, and the migration-side pin in
// 0010_control_commands_test.go is the other half.
func TestCommandTypesCarryNoPayloadField(t *testing.T) {
	for _, tc := range []struct {
		name string
		rt   reflect.Type
	}{
		{"CommandIn", reflect.TypeOf(CommandIn{})},
		{"CommandRow", reflect.TypeOf(CommandRow{})},
	} {
		forbidden := []string{"Prompt", "Body", "Message", "Text", "Payload", "Arguments",
			"Args", "Output", "Result", "Error", "RawError", "Filename", "File", "URL",
			"Attachment", "Content", "Data"}
		for _, field := range forbidden {
			if _, ok := tc.rt.FieldByName(field); ok {
				t.Errorf("%s has a %q field: the never-store rule in store_control.go's "+
					"header forbids a prompt, a body, an argument, an output, a raw error "+
					"or any other payload on the row", tc.name, field)
			}
		}
	}

	// AND THE SHAPES THE LEDGER NEEDS ARE PINNED BY NAME, so a rename fails here
	// rather than silently changing what the three methods mean.
	inType := reflect.TypeOf(CommandIn{})
	for _, field := range []string{"CommandID", "UserID", "TargetID", "ControllerID", "Verb"} {
		if _, ok := inType.FieldByName(field); !ok {
			t.Errorf("CommandIn has no %q field: the keyed insert binds exactly these five", field)
		}
	}
	rowType := reflect.TypeOf(CommandRow{})
	for _, field := range []string{"CommandID", "UserID", "TargetID", "ControllerID", "Verb",
		"AcceptedAt", "DeliveredAt", "ResultCode"} {
		if _, ok := rowType.FieldByName(field); !ok {
			t.Errorf("CommandRow has no %q field: the audit read projects exactly these eight", field)
		}
	}
	// DeliveredAt MUST be a pointer: nil is "never delivered", and a pointer to
	// the zero time would be a different fact no query can tell apart. FieldByName
	// returns (StructField, bool), so the bool is checked first — a renamed field
	// fails here rather than panicking on the zero StructField's .Type.
	if delivered, ok := rowType.FieldByName("DeliveredAt"); !ok {
		t.Error("CommandRow has no \"DeliveredAt\" field, so the accepted-vs-delivered " +
			"distinction — the audit trail's whole content — is gone")
	} else if delivered.Type.Kind() != reflect.Pointer {
		t.Errorf("CommandRow.DeliveredAt's kind is %s, want a pointer: nil is \"never "+
			"delivered\" and pgx refuses a NULL into a non-nullable target", delivered.Type.Kind())
	}

	// THE POINTER IS THE SECOND HALF OF THE SCAN FIX, asserted beside DeliveredAt's
	// because the two are the same rule about the same kind of column: a NULLable
	// column scans into a pointer. result_code is NULL until an outcome is recorded,
	// and a plain string target turned every fresh row's RETURNING into a scan error —
	// every new command answering 500 before it could be dispatched. The projections'
	// COALESCE(result_code, '') is the other half and
	// TestCommandProjectionsCoalesceTheNullableOutcome pins it.
	if result, ok := rowType.FieldByName("ResultCode"); !ok {
		t.Error("CommandRow has no \"ResultCode\" field, so the ledger's one outcome column " +
			"is never read back")
	} else if result.Type.Kind() != reflect.Pointer {
		t.Errorf("CommandRow.ResultCode's kind is %s, want a pointer: result_code is NULL "+
			"until an outcome is recorded and pgx refuses a NULL into a non-nullable target",
			result.Type.Kind())
	}
}

// TestCommandSentinelsAreDistinct pins that the ledger's two branch-on values are
// two different values, and that neither is a string comparison waiting to happen.
//
// errors.Is matches by identity, so two sentinels declared with the same message
// would still be different values — but a copy-paste that made them the SAME
// variable would collapse two different answers (a conflict the Controller must
// never retry, and a miss it may treat as new) into one, and this is the only
// place that can see it without a database.
//
// ErrCommandConflict is exported because Task 4's handler branches on it;
// errCommandNotFound is unexported because no caller above the HTTP layer branches
// on it yet (see its declaration). Both must stay distinct from ErrDisabled, which
// is a deployment state rather than a command outcome.
func TestCommandSentinelsAreDistinct(t *testing.T) {
	sentinels := []struct {
		name string
		err  error
	}{
		{"ErrCommandConflict", ErrCommandConflict},
		{"errCommandNotFound", errCommandNotFound},
	}

	for i, a := range sentinels {
		if a.err == nil {
			t.Fatalf("%s is nil", a.name)
		}
		if errors.Is(a.err, ErrDisabled) {
			t.Errorf("%s matches ErrDisabled; a deployment state must not look like a "+
				"command outcome", a.name)
		}
		for _, b := range sentinels[i+1:] {
			if errors.Is(a.err, b.err) {
				t.Errorf("%s and %s are the same value", a.name, b.name)
			}
		}
	}

	// AND NEITHER MESSAGE IS A STRING COMPARISON WAITING TO HAPPEN: the two
	// messages must differ, so a future reader who reaches for err.Error() gets a
	// distinguishable string rather than two identical ones that silently match.
	if ErrCommandConflict.Error() == errCommandNotFound.Error() {
		t.Error("ErrCommandConflict and errCommandNotFound share a message: even a string " +
			"comparison between them could not tell the two answers apart")
	}
}

// TestCommandStatementsCarryNoHandWrittenTransactionControl is the rule
// claimPairingCode states: pgx manages the block, and writing BEGIN, COMMIT or
// ROLLBACK inside a managed statement is how you get "there is already a
// transaction in progress".
//
// It is also the ledger's not-a-queue property from the other side: there is no
// claim transaction to hold, no lease to commit before the work, and no retry to
// wrap — the statements are independent autocommit statements, which is what "the
// ladder is bounded by the connection" means in SQL.
func TestCommandStatementsCarryNoHandWrittenTransactionControl(t *testing.T) {
	for name, sql := range commandStatements() {
		for _, unwanted := range []string{"BEGIN", "COMMIT", "ROLLBACK", "SKIP LOCKED", "FOR UPDATE"} {
			if strings.Contains(sql, unwanted) {
				t.Errorf("%s contains %q: the ledger has no claim, no lease and no worker, "+
					"so there is no transaction for pgx to manage and no lock for a "+
					"concurrent reader to fight over:\n%s", name, unwanted, sql)
			}
		}
	}
}

// TestRecentCommandsForUserRefusesANonPositiveLimit pins the guard's shape: zero is
// refused rather than passed through, because `LIMIT 0` is a legal statement that
// returns nothing and a caller passing zero would get an empty slice with no
// indication its configuration was wrong — ClaimNotifications' own reasoning, and
// the same guard ClaimNotifications carries.
func TestRecentCommandsForUserRefusesANonPositiveLimit(t *testing.T) {
	var p PG // zero value: no pool, so the pool guard is what answers first
	ctx := context.Background()

	if _, err := p.RecentCommandsForUser(ctx, "user-1", 0); !errors.Is(err, ErrDisabled) {
		t.Errorf("RecentCommandsForUser(limit=0) err = %v, want ErrDisabled from the pool "+
			"guard before the limit guard is reached", err)
	}

	// The limit guard itself is reached only with a pool, which needs a database,
	// so the pure half is pinned as SOURCE SHAPE — the funcBody precedent
	// store_test.go's TestOpenPoolAppliesTheStatementTimeout uses. A text
	// assertion over the production source is honest about being one: it sees no
	// runtime call chain.
	src, err := os.ReadFile("store_control.go")
	if err != nil {
		t.Fatalf("read store_control.go: %v", err)
	}
	body, ok := funcBody(string(src), "func (p *PG) RecentCommandsForUser(")
	if !ok {
		t.Fatal("store_control.go has no RecentCommandsForUser method")
	}
	if !strings.Contains(body, "if limit <= 0 {") {
		t.Errorf("RecentCommandsForUser does not refuse a non-positive limit, so LIMIT 0 "+
			"would answer an empty slice for a misconfigured caller:\n%s", body)
	}
	// AND THE GUARD'S ERROR NAMES THE CAUSE, because no caller branches on it —
	// it is a programming error, and ClaimNotifications' guard is the same shape.
	if !strings.Contains(body, "limit must be positive") {
		t.Errorf("RecentCommandsForUser's limit guard does not say what was wrong:\n%s", body)
	}
}

// TestCommandSeamSignaturesAreThePinnedThree is the compile-time half of Task 3's
// seam, and it is the same shape TestUserStoreIsSatisfiedStructurally uses: the
// three method TYPES are pinned by reflect identity, so a signature drift fails
// here rather than at the composition root where internal/server declares
// ControlStore. Task 3's interface is EXACTLY these three signatures and *PG
// satisfies it STRUCTURALLY, so the pin belongs on this side of the seam too —
// the method is the half of the contract this package owns.
//
// BE HONEST ABOUT WHAT IT CANNOT DO, the same honesty the users pin gives: reflect
// sees types, not parameter names, and the three strings in CommandIn are
// interchangeable as far as it is concerned — a swapped bind compiles cleanly,
// which is why the bind order has its own statement-shape pin above.
func TestCommandSeamSignaturesAreThePinnedThree(t *testing.T) {
	var p PG

	wantRecord := reflect.TypeOf(func(context.Context, CommandIn) (CommandRow, error) { return CommandRow{}, nil })
	if got := reflect.TypeOf(p.RecordCommand); got != wantRecord {
		t.Errorf("RecordCommand has type %v, want %v", got, wantRecord)
	}
	wantMark := reflect.TypeOf(func(context.Context, string, string, time.Time) error { return nil })
	if got := reflect.TypeOf(p.MarkCommandDelivered); got != wantMark {
		t.Errorf("MarkCommandDelivered has type %v, want %v", got, wantMark)
	}
	wantRecent := reflect.TypeOf(func(context.Context, string, int) ([]CommandRow, error) { return nil, nil })
	if got := reflect.TypeOf(p.RecentCommandsForUser); got != wantRecent {
		t.Errorf("RecentCommandsForUser has type %v, want %v", got, wantRecent)
	}
}

// commandStatements is the ledger's four statements, keyed by constant name, for
// the two whole-file checks above. One map so a fifth statement is added to both
// checks by editing one place.
func commandStatements() map[string]string {
	return map[string]string{
		"recordCommandSQL":         recordCommandSQL,
		"existingCommandSQL":       existingCommandSQL,
		"markCommandDeliveredSQL":  markCommandDeliveredSQL,
		"recentCommandsForUserSQL": recentCommandsForUserSQL,
	}
}

// commandPlaceholderRE matches one $N in a statement's text, the same shape
// store_sql_placeholders_test.go's own regex uses.
var commandPlaceholderRE = regexp.MustCompile(`\$(\d+)`)

// TestCommandStatementsNumberTheirPlaceholdersContiguously is a LOCAL guard beside
// the package-wide one in store_sql_placeholders_test.go, and it is not a
// duplicate: that file's AST walk sees `const NAME = "…"` declarations, and this
// one pins the FOUR ledger statements by name so a future edit that moves one of
// them to a `var` or a concatenation — which takes it off the walk's list
// silently, as that file's own header warns — still gets checked here.
//
// The assertion is the one that matters: the SET of $N values is exactly
// $1..$len, because pgx binds positional arguments by ORDER and a gap asks
// PostgreSQL to type a parameter no caller supplies (SQLSTATE 42P18, at runtime —
// the failure rescheduleNotificationSQL shipped with).
func TestCommandStatementsNumberTheirPlaceholdersContiguously(t *testing.T) {
	for name, sql := range commandStatements() {
		matches := commandPlaceholderRE.FindAllStringSubmatch(sql, -1)
		if len(matches) == 0 {
			t.Errorf("%s binds no parameters, which the ledger's statements never do:\n%s",
				name, sql)
			continue
		}
		seen := map[string]bool{}
		for _, m := range matches {
			seen["$"+m[1]] = true
		}
		for i := 1; i <= len(matches); i++ {
			if !seen["$"+strconv.Itoa(i)] {
				t.Errorf("%s is missing $%d: pgx binds arguments by ORDER, so a gap asks "+
					"PostgreSQL to type a parameter no caller supplies and the statement "+
					"fails with SQLSTATE 42P18 — at runtime:\n%s", name, i, sql)
			}
		}
		// And no $N beyond the highest contiguous one, which is the same defect
		// seen from the other side.
		if seen["$"+strconv.Itoa(len(matches)+1)] {
			t.Errorf("%s binds $%d, so a parameter arrived that the argument list does not "+
				"supply:\n%s", name, len(matches)+1, sql)
		}
	}
}
