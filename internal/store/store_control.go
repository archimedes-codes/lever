// Package store — the remote-control command ledger: one keyed row per command a
// Controller asked lever to accept, and three methods that read and write it.
//
// THE TABLE IS NOT A QUEUE, and the absence behind it is the design rather than a
// gap. There is no worker, no claim, no lease and no retry, because the ladder is
// bounded by the connection: a control session's authority ends with its
// connection, so an unacknowledged command is UNKNOWN rather than pending, and
// nothing here promises it will ever be delivered. 0009_notification_queue.sql is
// the SHAPE precedent for a keyed insert with a conflict arm, but its at-least-once
// semantics do NOT transfer and the handler in Task 4 must not read this table as
// a queue.
//
// EVERY METHOD IS ON *PG AND NOT ON THE FOUR-METHOD store.Store INTERFACE, for the
// rule every method since 0002 follows and store_users.go's header states:
// Disabled gains no stub, so "the server boots with no Postgres" holds by
// construction rather than by an ErrDisabled return someone could forget to write.
// internal/server declares its ControlStore seam itself in
// internal/server/control_seams.go (Task 3), with the three signatures below
// spelled out there, and *PG satisfies it STRUCTURALLY — which is why the seam
// costs no adapter and why these methods keep exactly those signatures. Every
// method guards `p.pool == nil` and returns an ErrDisabled wrap, exactly as the
// pairing and queue methods do.
//
// THE NEVER-STORE RULE, and it belongs in this header rather than in a review
// comment because it is the card's privacy line. The ledger stores identity,
// ordering, provenance, action, status and a normalized outcome code, and it
// NEVER stores prompts, message bodies, tool arguments, tool results,
// attachments, filenames, URLs, command output or raw error text — the same list
// OpenClaw's audit ledger keeps, and the reason `verb` is a fixed vocabulary
// member (`prompt`, `decision`, `start`, `stop`, `status`) rather than a prompt's
// text and `result_code` is one of a small fixed set rather than a message.
// store_notify_queue.go's errorClass rule is the same discipline in the queue: a
// `url.Error` embeds the full request URL, and for Discord and Slack that string
// IS the credential.
//
// THE COST IS STATED RATHER THAN HIDDEN, and a reader is entitled to it before
// they admire the rule: a trail that cannot say what was approved cannot answer
// "did the attacker get to run `rm -rf`?". The design accepts that trade because
// the alternative is a log as sensitive as the transcript, and lever's whole E2EE
// posture — ADR 0007 Decision 1, "the server holds ciphertext and cannot read any
// of it" — does not survive a plaintext command log. A ledger that could hold the
// prompt would be the one table in the tree that could refute that sentence.
//
// WHAT IS NOT HERE: no sweeper, no retention policy and no dispatch. The dispatch
// is Task 4's handler, the audit read is RecentCommandsForUser below, and a
// retention card owns whatever bounds this table's growth — the cascade in
// 0010_control_commands.sql removes a deleted human's rows, and that is the only
// removal the schema does on its own.
package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// ErrCommandConflict means an idempotency key was reused for a DIFFERENT command:
// the stored row carries a different user_id, target_id, controller_id or verb
// from the one just offered.
//
// IT IS A SENTINEL AND NOT A MESSAGE BECAUSE A CALLER MUST BRANCH ON IT. This is
// OpenClaw's same-key-different-content rule, and collapsing it into "accepted"
// would let a Controller replay someone else's verb under a key it already holds:
// the retry that was supposed to be safe would become a second execution of a
// command nobody approved. The handler maps it to its own answer; nothing above
// the HTTP layer may branch on it by string, and every error in this file is
// wrapped with %w so errors.Is stays transparent through every layer.
//
// It is declared HERE and not in store_errors.go for the reason that file's own
// header gives for ErrSettingsConflict's placement — a value a caller above the
// HTTP layer may branch on is declared wherever this package keeps those values —
// and it is a NEW sentinel rather than a reuse of the pairing ones because no
// pairing code is involved in either state it labels.
var ErrCommandConflict = errors.New("store: command id already recorded with different content")

// errCommandNotFound is the not-found sentinel MarkCommandDelivered returns when
// its UPDATE matched no row: the key does not exist, belongs to another user, or
// was already delivered. The three are ONE answer by design — the enumeration
// defence revokeOwnedDeviceSQL states — so the caller branches on this value and
// on nothing else.
//
// IT IS UNEXPORTED BECAUSE NO CALLER ABOVE THE HTTP LAYER BRANCHES ON IT YET:
// Task 4's handler has not been written, and the tree's rule for an unexported
// sentinel is store_device_lookup.go's errDeviceNotRevocable — declared where it
// is returned, exported when a caller above the HTTP layer actually needs the
// identity. Exporting it now would be a second spelling of a value no seam reads.
var errCommandNotFound = errors.New("store: command not found")

// CommandIn is one command as the Controller offered it: the key it issued, the
// three ids the row is about, and the verb. It carries NO payload and no field
// that could hold one — see the file header's never-store rule, which is the
// reason every field below is an id or a vocabulary member.
type CommandIn struct {
	// CommandID is the client-issued idempotency key. It is generated by the
	// Controller BEFORE the POST, is the table's primary key, and must be
	// stable across a retry of the same command — that stability is the whole
	// feature, not a convention.
	CommandID string
	// UserID is the human the command is for: the owner whose audit list
	// RecentCommandsForUser reads, and the row's owner predicate.
	UserID string
	// TargetID is the device the command is addressed to.
	TargetID string
	// ControllerID is the device that issued it — the authenticated one, whose
	// authority is bounded by its connection.
	ControllerID string
	// Verb is a member of the fixed vocabulary (`prompt`, `decision`, `start`,
	// `stop`, `status`) and never a prompt's text. The vocabulary's enforcement
	// is the caller's; this package records what it is told and refuses to store
	// anything shaped like prose in a column it does not have.
	Verb string
}

// CommandRow is one recorded command, as this package sees it: the key, the three
// ids, the verb, and the three stamps that say what is known about it. It mirrors
// CommandIn and adds no field that CommandIn could not carry, which is the
// never-store rule asserted on the type rather than only argued in the header.
//
// THE TWO TIMESTAMPS ARE THE AUDIT TRAIL'S WHOLE CONTENT, and they are different
// facts: AcceptedAt is when lever took the key (the database's clock, never a Go
// one), DeliveredAt is when the Target's stream actually took the command. A row
// with AcceptedAt and no DeliveredAt is a command lever accepted and may never
// have delivered — the unknown state the design leaves visible rather than
// papering over, and the reason conflating the two is the audit trail's whole
// failure mode.
type CommandRow struct {
	// CommandID is the idempotency key, echoed back so a retry path can return
	// the row it found without re-deriving the key it sent.
	CommandID string
	// UserID is the owning human.
	UserID string
	// TargetID is the device the command is addressed to.
	TargetID string
	// ControllerID is the device that issued it.
	ControllerID string
	// Verb is the fixed-vocabulary member the command carries.
	Verb string
	// AcceptedAt is when the key was recorded, stamped by the database's own
	// clock (accepted_at DEFAULT now()).
	AcceptedAt time.Time
	// DeliveredAt is when the Target's stream took the command, or nil for a
	// command that was accepted and never acknowledged. It is a POINTER because
	// the column is nullable and pgx refuses a NULL into a non-nullable target —
	// the rule UpsertUser's own comment states, and DeviceRow.LastUsedAt's shape
	// is the in-repo precedent.
	DeliveredAt *time.Time
	// ResultCode is the normalized outcome code, or nil for a command whose
	// outcome is not yet known.
	//
	// IT IS A POINTER, and the pointer is the defect this field used not to have:
	// result_code is NULL until an outcome is recorded, and pgx refuses a NULL
	// into a plain string, so the FIRST insert of a fresh row — whose RETURNING
	// projects the column as NULL — failed its scan and every new command answered
	// 500 before it could be dispatched. The three projections coalesce the column
	// to '' so the common path never arrives as a NULL, and the pointer is the
	// second half of the fix rather than a duplicate of it: it is correct even if a
	// projection loses its coalesce. Rendering turns nil back into "" so the wire
	// keeps spelling "not known yet" as the empty string — see
	// controlCommandResponsesFor — and a code is never free text, per the file
	// header's never-store rule.
	ResultCode *string
	// Decision is the human's validated answer to a Permission prompt, one of
	// server.DecisionAllow or server.DecisionReject, carried so the relay can put
	// it on the wire as CommandEnvelope.Decision. It is NOT persisted: the ledger
	// keeps metadata only (the file header's never-store rule), so this field is a
	// relay-side value on a row built in memory, never a column. It is empty for
	// every command that is not an answer, and the wire omits it in that case.
	Decision string
}

// recordCommandSQL inserts the key and returns the row if THIS call wrote it.
//
// THE CONFLICT TARGET IS THE PRIMARY KEY AND THE ARM IS DO NOTHING, and the
// zero-rows result is the signal rather than an error: pgx's QueryRow turns a
// zero-row RETURNING into pgx.ErrNoRows, and the method below reads that as "a
// row with this key already exists" and re-reads it. The re-read is the reason
// this is not one statement — Exec discards rows, which is exactly why
// claimPairingCode reads device_name/user_id back out of claimedCodeSQL instead.
//
// DOING NOTHING AND NOT UPDATING IS THE AT-MOST-ONCE HALF. A DO UPDATE arm would
// make a same-key retry REWRITE accepted_at and reset delivered_at, turning the
// retry into a fresh command with the same key — the second shell command
// at-least-once-without-dedupe is warned about, wearing a retry's clothes. The
// arm must stay DO NOTHING.
//
// THE COLUMN LIST NAMES NO DEFAULTED COLUMN, for the reason enqueueNotificationSQL
// gives: accepted_at carries `DEFAULT now()` in 0010 and writing it by hand would
// be a second place the default has to be right — and a Go clock in that column
// would be the disagreement claimPairingCode refuses. delivered_at and
// result_code are NULL for a row nobody has delivered or finished, so neither is
// named.
//
// THE PROJECTION'S COALESCE(result_code, ”) IS NOT A DEFAULT AND NOT A NAME, and
// it is here rather than in the column list: the INSERT still never mentions
// result_code, so the column keeps its NULL, and the coalesce only decides what
// this statement HANDS BACK for a row that was just written. A fresh row's
// result_code is NULL, and pgx refuses a NULL into a plain string — the coalesce
// is the half of the scan fix that a no-database test can see, and the pointer
// CommandRow.ResultCode scans into is the other half.
//
// THE BIND ORDER IS THE OWNER PREDICATE'S, ($1..$5) = (user_id, command_id,
// target_id, controller_id, verb): user_id binds FIRST, per the owner-scoping
// convention store_users.go states and this card's acceptance criterion, and the
// key follows it. Five interchangeable-ish strings, so a swap compiles cleanly —
// the same hazard UpsertUser's doc names, and the bind-order pin in
// store_control_test.go is the guard against it rather than a reviewer's memory.
const recordCommandSQL = `INSERT INTO control_commands
       (user_id, command_id, target_id, controller_id, verb)
     VALUES ($1, $2, $3, $4, $5)
   ON CONFLICT (command_id) DO NOTHING
   RETURNING command_id, user_id, target_id, controller_id, verb,
             accepted_at, delivered_at, COALESCE(result_code, '')`

// existingCommandSQL re-reads the row a conflicting insert left behind.
//
// IT RUNS AFTER recordCommandSQL's zero-row result, not instead of it, and the
// projection is the same eight columns in the same order so one scan shape serves
// both. A missing row here — the key vanished between the two statements, which
// means a cascade removed it — is reported as pgx.ErrNoRows wrapped, never as a
// conflict: "not found" and "conflict" are different answers and the first one
// must not borrow the second's error.
//
// NO `AND user_id = $1` HERE ON PURPOSE, and the reason is the card's own conflict
// rule rather than an omission: a key held by ANOTHER user's row is the
// same-key-different-content conflict this file exists to report, and filtering
// the re-read by the caller would turn that into a bare miss. The owner-scoping
// convention — store_users.go's rule, `AND user_id = $n` first — binds the
// statements that READ or WRITE a caller's own rows, and this one exists to prove
// a key is NOT the caller's.
const existingCommandSQL = `SELECT command_id, user_id, target_id, controller_id, verb,
             accepted_at, delivered_at, COALESCE(result_code, '')
        FROM control_commands
       WHERE command_id = $1`

// markCommandDeliveredSQL stamps delivered_at on one row the caller owns.
//
// THE OWNER PREDICATE IS THE STATEMENT'S SECURITY BOUNDARY AND `user_id = $1` IS
// ITS FIRST PREDICATE, per the owner-scoping convention store_users.go states and
// every scoped statement in the tree follows — the same reasoning
// revokeOwnedDeviceSQL gives: the route that reaches this carries a COMMAND id, so
// without that clause any authenticated human could stamp delivered_at on another
// human's row. "Not yours" and "not found" are ONE answer here too, and it is the
// not-found sentinel the method returns rather than a distinguishable row count.
//
// `AND delivered_at IS NULL` MAKES THE STAMP FIRST-WINS. Two streams taking the
// same command (a reconnect, a duplicate delivery) both run this; the second
// matches nothing, so delivered_at keeps the timestamp of the first handover
// rather than being clobbered by the second. That is the same zero-rows-is-the-
// signal mechanism completeNotificationSQL documents, read from the other side.
//
// `at` IS $2 AND IT IS THE CALLER'S, the one deliberate difference from the
// queue's timestamps: the moment of handover is a fact about the Target's stream,
// which the caller observed, and the queue's `now()` columns are facts about the
// database's own commits. The caller supplies a time.Time it already has; there
// is no Go clock invented here.
//
// NO RETURNING, for the reason the four row-count statements in
// store_notify_queue_rows.go give: the row count is the whole answer and a
// RETURNING would invite a caller to branch on a returned value its contract says
// to ignore.
const markCommandDeliveredSQL = `UPDATE control_commands
     SET delivered_at = $2
   WHERE user_id = $1
     AND command_id = $3
     AND delivered_at IS NULL`

// recentCommandsForUserSQL reads one user's audit rows, newest first.
//
// THE OWNER PREDICATE IS FIRST AND IT IS THE ONLY FILTER, per the convention
// store_users.go states: the user id comes from an authenticated session, never
// from a URL, so the scoping is by construction and there is no second predicate
// to get wrong. `ORDER BY accepted_at DESC` is the audit order — the ledger is
// read as "what did this human approve, most recent first" — and the index
// control_commands_user_idx in 0010 covers exactly this (user_id, accepted_at
// DESC).
//
// THE PROJECTION IS THE EIGHT COLUMNS OF CommandRow AND NOTHING ELSE, which is
// the shape the never-store rule takes in SQL: there is no payload column to
// project, so no future edit can widen this read into a leak by adding one to
// the list without also adding a column to the table — and the table's columns
// are pinned by 0010_control_commands_test.go. TestRecentCommandsForUserSQLSelectsNoPayloadColumn
// is the pin on this side of the seam.
const recentCommandsForUserSQL = `SELECT command_id, user_id, target_id, controller_id, verb,
             accepted_at, delivered_at, COALESCE(result_code, '')
        FROM control_commands
       WHERE user_id = $1
       ORDER BY accepted_at DESC
       LIMIT $2`

// scanCommandRows is the one scan shape for the eight-column projection both read
// statements share: command_id, user_id, target_id, controller_id, verb,
// accepted_at, delivered_at, result_code, in that order, into a CommandRow.
//
// result_code is NULLABLE and IS COALESCED IN THE PROJECTIONS, and the reason is a
// pgx rule rather than a preference: a SQL NULL cannot be scanned into a plain Go
// string, so a row that has never been delivered — result_code is NULL until an
// outcome is recorded — would fail its scan and turn every dispatch into a 500.
// Two halves fix that and BOTH are load-bearing. The COALESCE(result_code, ”) in
// the three projections is the half a no-database test can pin; the pointer
// CommandRow.ResultCode scans into is the half that is correct even if a projection
// ever loses its coalesce, because a pointer is the shape DeliveredAt already wears
// for exactly this reason. Scanning a coalesced empty string into a pointer would
// be fine too (non-NULL text always scans), so the two halves are not in tension.
//
// It is a FUNCTION because the two reads project the same eight columns and a
// duplicated scan target list is a second place the column order has to be right
// — the same class of mistake the placeholder guard in
// store_sql_placeholders_test.go exists to catch, one language over. The scan
// targets are the types the columns are: accepted_at is NOT NULL and scans into
// time.Time; delivered_at is nullable and scans into *time.Time, a POINTER
// because "never delivered" is a fact the column has to be able to hold (pgx
// refuses a NULL into a non-nullable target, the rule UpsertUser's comment
// states); result_code is nullable and scans into *string for the same reason,
// coalesced to ” in the projection so the common path arrives as a non-NULL
// empty string rather than as a NULL.
func scanCommandRows(rows pgx.Rows) ([]CommandRow, error) {
	out := []CommandRow{}
	for rows.Next() {
		var row CommandRow
		if err := rows.Scan(&row.CommandID, &row.UserID, &row.TargetID, &row.ControllerID,
			&row.Verb, &row.AcceptedAt, &row.DeliveredAt, &row.ResultCode); err != nil {
			return nil, fmt.Errorf("store: scan control command row: %w", err)
		}
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate control command rows: %w", err)
	}
	return out, nil
}

// scanOneCommand re-reads ONE row by key, with the eight-column projection both
// read statements share, and returns it or a wrapped error.
//
// It is a FUNCTION rather than an inline QueryRow at the one call site because
// its two failure shapes have to be told apart by the caller — a miss is
// pgx.ErrNoRows and a real failure is not — and because the scan target list is
// the same eight targets scanCommandRows walks per row. A third read that wants
// the same projection reaches for this rather than copying the list a third time.
func scanOneCommand(ctx context.Context, p *PG, commandID string) (CommandRow, error) {
	var row CommandRow
	err := p.pool.QueryRow(ctx, existingCommandSQL, commandID).
		Scan(&row.CommandID, &row.UserID, &row.TargetID, &row.ControllerID,
			&row.Verb, &row.AcceptedAt, &row.DeliveredAt, &row.ResultCode)
	if err != nil {
		return CommandRow{}, fmt.Errorf("store: re-read control command: %w", err)
	}
	return row, nil
}

// RecordCommand inserts a command's key BEFORE the relay dispatches it, so a
// crash between the two leaves a recorded-but-undelivered key rather than a
// silently re-runnable one. A duplicate key with identical content is a retry and
// returns the ORIGINAL row with no error; a duplicate whose user_id, target_id,
// controller_id or verb differ is ErrCommandConflict.
//
// THE ORDER IS THE AT-MOST-ONCE GUARANTEE, and it is the caller's half of the
// contract as much as this method's: the key is recorded HERE, and the dispatch
// happens after this method returns. A crash in between leaves a row with
// accepted_at and no delivered_at — the unknown state, visible rather than
// silently re-runnable — and never auto-retries an irreversible command, because
// nothing in this package retries anything.
//
// THE RE-READ IS WHY THIS IS TWO STATEMENTS, and the citation is
// claimPairingCode's claimedCodeSQL: Exec discards rows, and an INSERT … ON
// CONFLICT DO NOTHING … RETURNING returns ZERO rows on a conflict, so a one-
// statement version cannot tell "I wrote it" from "it was already there" and
// cannot return the original row either way. recordCommandSQL's zero-row result
// arrives as pgx.ErrNoRows, and scanOneCommand reads the row back.
//
// THE CONFLICT ARM IS THE CARD'S CENTRAL RULE. OpenClaw's idempotencyKey conflicts
// on same-key-different-content, and collapsing a conflict into "accepted" would
// let a Controller replay someone else's verb under a key it already holds — the
// retry that was supposed to be safe becomes a second command nobody approved.
// The re-read compares all four content fields and returns ErrCommandConflict on
// any difference; a duplicate whose content matches returns the stored row, which
// is a retry answering "this already happened, here is the record of it".
//
// WHAT A DUPLICATE DOES NOT MEAN, stated because the caveat travels with the
// feature: a duplicate acknowledgment confirms ACCEPTANCE, not successful
// completion. The returned row's delivered_at and result_code say what is known
// about the command itself, and a Controller reading this method's nil error must
// not read "successfully executed" into it.
//
// The foreign keys are the failure mode a caller must handle: an id with no
// users or devices row is a 23503, reported as a wrapped error rather than as a
// conflict or a miss.
//
// Returns ErrDisabled when no pool exists.
func (p *PG) RecordCommand(ctx context.Context, in CommandIn) (CommandRow, error) {
	if p.pool == nil {
		return CommandRow{}, fmt.Errorf("store: record command: %w", ErrDisabled)
	}

	var row CommandRow
	err := p.pool.QueryRow(ctx, recordCommandSQL,
		in.UserID, in.CommandID, in.TargetID, in.ControllerID, in.Verb,
	).Scan(&row.CommandID, &row.UserID, &row.TargetID, &row.ControllerID,
		&row.Verb, &row.AcceptedAt, &row.DeliveredAt, &row.ResultCode)
	if err == nil {
		// This call wrote the row, and the RETURNING is the whole answer.
		return row, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		// A real failure — a cancelled context, a statement timeout, a broken
		// connection, a foreign-key violation. Not a conflict, and labelling it
		// as one would send the Controller off to retry a key that was never
		// recorded.
		return CommandRow{}, fmt.Errorf("store: record command: %w", err)
	}

	// Zero rows: the key is already recorded. Re-read it, and the comparison
	// against the offered content is the difference between a retry and a
	// replay. Neither id is logged or named in an error beyond the wrap: a
	// command id is a client-issued key and not a secret, and the CONTENT is the
	// part this package refuses to speak about.
	existing, scanErr := scanOneCommand(ctx, p, in.CommandID)
	if scanErr != nil {
		if errors.Is(scanErr, pgx.ErrNoRows) {
			// The key vanished between the two statements, which means a cascade
			// removed it — the owner or one of the two devices was deleted in
			// between. The row is GONE, not conflicting, and saying so is the
			// honest answer: a retry of a command whose ledger row was deleted
			// with its owner is a new command, and the caller hears a miss
			// rather than a conflict. pgx.ErrNoRows is wrapped rather than
			// re-declared because it is the package's existing not-found
			// vocabulary and errors.Is matches it through the wrap.
			return CommandRow{}, fmt.Errorf("store: record command: key %s has no row to "+
				"re-read (deleted between the insert and the re-read): %w",
				in.CommandID, pgx.ErrNoRows)
		}
		return CommandRow{}, fmt.Errorf("store: record command: re-read: %w", scanErr)
	}

	if existing.UserID != in.UserID || existing.TargetID != in.TargetID ||
		existing.ControllerID != in.ControllerID || existing.Verb != in.Verb {
		return CommandRow{}, fmt.Errorf("store: record command: key %s is already recorded "+
			"with different content: %w", in.CommandID, ErrCommandConflict)
	}
	// A duplicate with identical content is a RETRY, and the original row is the
	// answer: the Controller learns what was recorded, when, and whether it was
	// ever delivered — acceptance, not completion, per the caveat on the method.
	return existing, nil
}

// MarkCommandDelivered stamps delivered_at on commandID, and only for a row the
// caller owns: the statement carries `AND user_id = $1` beside the key, so a
// command id from another human's ledger matches nothing.
//
// ZERO ROWS AFFECTED IS THE NOT-FOUND SENTINEL AND IT IS NOT AN ERROR FOR THE
// CALLER TO DISCRIMINATE. Three causes reach it — the key does not exist, the key
// is another user's, or the command was already marked delivered — and per the
// enumeration defence revokeOwnedDeviceSQL states, "not yours" and "not found"
// are ONE answer: distinguishing them would let a caller probe which command ids
// exist and which are already delivered. The method returns the not-found
// sentinel for all three, and the sentinel is what the handler maps, never a
// string comparison.
//
// THE STAMP IS FIRST-WINS, `AND delivered_at IS NULL`: two streams taking the
// same command both run this and the second matches nothing, so the timestamp
// stays the first handover's rather than being clobbered — the same
// zero-rows-is-the-signal mechanism completeNotificationSQL documents.
//
// at is the moment the Target's stream took the command, and it is the CALLER'S
// time.Time rather than now() because the handover is a fact the caller observed,
// not the database's commit time — see markCommandDeliveredSQL for the difference
// from the queue's timestamps.
//
// Returns ErrDisabled when no pool exists, and the not-found sentinel when the
// row was not the caller's un-delivered command.
func (p *PG) MarkCommandDelivered(ctx context.Context, userID, commandID string, at time.Time) error {
	if p.pool == nil {
		return fmt.Errorf("store: mark command delivered: %w", ErrDisabled)
	}

	tag, err := p.pool.Exec(ctx, markCommandDeliveredSQL, userID, at, commandID)
	if err != nil {
		return fmt.Errorf("store: mark command delivered %s: %w", commandID, err)
	}
	if tag.RowsAffected() == 0 {
		// Not found, not yours, or already delivered — one answer, by design.
		return fmt.Errorf("store: mark command delivered %s: %w", commandID,
			errCommandNotFound)
	}
	return nil
}

// RecentCommandsForUser returns the audit rows for one user, newest first, capped
// at limit. An empty slice is a real answer — the user has no commands — and it is
// not an error.
//
// IT RETURNS METADATA ONLY, and that is the never-store rule read from the query
// side: the projection is CommandRow's eight columns, which carry ids, a verb and
// two stamps, and no column in the table can hold a prompt, a tool argument,
// command output or raw error text. A future card that wants the outcome DETAIL
// adds it to the vocabulary of result_code, not to a payload column — see the
// file header for what the rule costs and why it is still the right trade.
//
// limit is a BOUND THE CALLER OWNS, refused when non-positive for the reason
// ClaimNotifications states: `LIMIT 0` is a legal statement that returns nothing,
// so a caller passing zero would get an empty slice and no indication its
// configuration was wrong, and a negative limit is a SQL syntax error whose text
// names nothing about the cause.
//
// Returns ErrDisabled when no pool exists.
func (p *PG) RecentCommandsForUser(ctx context.Context, userID string, limit int) ([]CommandRow, error) {
	if p.pool == nil {
		return nil, fmt.Errorf("store: recent commands for user: %w", ErrDisabled)
	}
	if limit <= 0 {
		return nil, fmt.Errorf("store: recent commands for user: limit must be positive, got %d", limit)
	}

	rows, err := p.pool.Query(ctx, recentCommandsForUserSQL, userID, limit)
	if err != nil {
		return nil, fmt.Errorf("store: recent commands for user %s: %w", userID, err)
	}
	defer rows.Close()

	out, err := scanCommandRows(rows)
	if err != nil {
		return nil, fmt.Errorf("store: recent commands for user %s: %w", userID, err)
	}
	return out, nil
}
