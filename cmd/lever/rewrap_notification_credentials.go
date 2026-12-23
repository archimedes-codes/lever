// The notification-credentials half of `lever rewrap`: the composite-cursor
// walk over notification_credentials and the row handler that re-seals each
// credential under the new master key in the notification cipher domain.
//
// THIS FILE IS THE SECOND HALF OF THE TOOL, not a second tool. Both credential
// classes are sealed under the SAME operator master key
// (LEVER_SETTINGS_MASTER_KEY) — the settings cipher in internal/settings and
// the notification cipher in internal/notifycred derive their DEKs from it
// through different HKDF salts, infos and AAD purposes, which is what keeps
// the two domains apart while making rotation ONE operation. ADR 0016 records
// that supersession of ADR 0009 decision 5; the runbook
// docs/runbooks/settings-key-compromise.md now rotates both classes in one
// pass.
//
// THE SHAPE MIRRORS rewrap.go's settings walk, on purpose: the same counters
// (rewrapCounters is shared), the same skip-if-already-current arm, the same
// CAS at the (instance_id, version) snapshot read, the same "never overwrite a row you cannot open"
// refusal, the same summary-on-abort rule, and the same type-only logging
// rule. The differences are the ones the store's API forces:
//
//   - the cursor is COMPOSITE (user_id, channel), because
//     ListNotificationCredentialsAfter is keyset-paged on the pair, not on a
//     single user id;
//   - the write carries the enabled flag, which the re-wrap PRESERVES — a
//     rotation is not a preference change, and flipping a user's channel off
//     during a key rotation would be a delivery outage disguised as
//     maintenance;
//   - the row identity in every log line is user_id AND channel, and nothing
//     else: never the sealed value, never the plaintext, never a credential
//     field. A Discord webhook URL is a bearer credential in URL form, so a
//     log line carrying one is a key leak with extra steps.
//
// THE CURSOR ADVANCE RULE IS THE RESUME SAFETY PROPERTY: the composite cursor
// advances to the last row of every successfully read page, INCLUDING a page
// containing failed or conflicted rows. A resume that re-read the failed page
// would loop on it forever; advancing past it means the operator re-runs from
// the last good position and the failed rows stay visible in the counters.

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"time"

	"github.com/archimedes-codes/lever/internal/notifycred"
	"github.com/archimedes-codes/lever/internal/store"
)

// notificationCredentialReader is the read half of the notification walk's
// store seam: ListNotificationCredentialsAfter's verbatim signature, declared
// here so the walk is testable with no database. *store.PG satisfies it
// structurally, as settingsRowReader does for the settings walk.
type notificationCredentialReader interface {
	ListNotificationCredentialsAfter(ctx context.Context, cursorUserID, cursorChannel string, limit int) ([]store.NotificationCredentialRow, error)
}

// notificationCredentialWriter is the write half of the same seam:
// WriteNotificationCredential's verbatim signature. The enabled flag is part
// of the write because the store's CAS statement rewrites the row — the
// re-wrap passes the flag it READ so a rotation cannot silently disable a
// channel.
type notificationCredentialWriter interface {
	WriteNotificationCredential(ctx context.Context, userID, channel, expectedInstanceID string, expectedVersion int64, enabled bool, sealed json.RawMessage) (instanceID string, version int64, updatedAt time.Time, err error)
}

// notificationRewrapRowHandler is the notification-domain analogue of
// rewrapRowHandler: the two ciphers (now notifycred.Service rather than
// settings.Service), the write seam, the mode and the shared tally.
type notificationRewrapRowHandler struct {
	oldSvc   *notifycred.Service
	newSvc   *notifycred.Service
	writer   notificationCredentialWriter
	dryRun   bool
	counters *rewrapCounters
	logger   *slog.Logger
}

// notificationRewrapWalkResult is the notification walk's result: the shared
// counters, the composite cursor as "user_id/channel", and a hardErr for
// list/setup failures only. Row-level failures stay in the counters and are
// never a hardErr, exactly as on the settings side. A list-failure hardErr is
// a FIXED message, never a wrap of the driver error: main prints the returned
// error with %v, so a wrapped driver error would leak a bound credential
// value (a webhook URL) to process stderr.
type notificationRewrapWalkResult struct {
	counters *rewrapCounters
	cursor   string
	hardErr  error
}

// rewrapNotificationCredentialsWalk is the notification-credentials cursor
// walk. It pages with ListNotificationCredentialsAfter under the strict
// (user_id, channel) keyset ordering, rewrapOneRow every row, advances the
// composite cursor to the last row of every successfully read page — including
// pages containing failed or conflicted rows, so a resume cannot loop — and
// prints its own summary line to stdout at the end (on completion, on abort,
// and on partial failure). Diagnostics go to stderr; stdout carries the
// summary and nothing else.
func rewrapNotificationCredentialsWalk(ctx context.Context, reader notificationCredentialReader, writer notificationCredentialWriter, opts *rewrapOptions, logger *slog.Logger) notificationRewrapWalkResult {
	counters := &rewrapCounters{}
	handler := &notificationRewrapRowHandler{
		oldSvc:   notifycred.New(opts.oldKey),
		newSvc:   notifycred.New(opts.newKey),
		writer:   writer,
		dryRun:   opts.dryRun,
		counters: counters,
		logger:   logger,
	}

	cursorUserID, cursorChannel, err := parseNotificationCursor(opts.notificationCursor)
	if err != nil {
		// parseRewrapFlags already refused a malformed cursor, so this is
		// unreachable through the flag path; a caller that built the options
		// by hand gets the same refusal rather than a half-walked table.
		return notificationRewrapWalkResult{counters: counters, hardErr: err}
	}

	for {
		rows, err := reader.ListNotificationCredentialsAfter(ctx, cursorUserID, cursorChannel, opts.limit)
		if err != nil {
			// Abort with the partial tally printed, exactly as the settings
			// walk does: a redirected stdout is never empty on an abort, and
			// the diagnostic names the cursor position (identity, not a
			// secret) and the error's TYPE — never the error's text, which a
			// driver error could carry a row value inside.
			cursor := formatNotificationCursor(cursorUserID, cursorChannel)
			_, _ = fmt.Fprintf(opts.stderr, "list notification credentials failed at cursor %s after rows=%d: %s\n",
				cursor, counters.rows, rewrapErrorType(err))
			printNotificationRewrapSummary(opts.stdout, opts.dryRun, cursorUserID, cursorChannel, counters)
			// THE HARD ERROR IS A FIXED MESSAGE, NOT A WRAP. main prints the
			// returned error with %v (main.go's dispatch block), so wrapping
			// the driver error here would put its text — potentially a bound
			// credential value such as a webhook URL — on process stderr
			// despite the type-only diagnostic above. The operator gets the
			// failure and the composite cursor; the driver detail stays
			// internal. The hard-error vs row-level distinction is unchanged.
			return notificationRewrapWalkResult{
				counters: counters,
				cursor:   formatNotificationCursor(cursorUserID, cursorChannel),
				hardErr:  fmt.Errorf("list notification credentials after cursor %s failed (error type %s; driver detail withheld to keep credential values out of stderr)", formatNotificationCursor(cursorUserID, cursorChannel), rewrapErrorType(err)),
			}
		}
		if len(rows) == 0 {
			break
		}
		for _, row := range rows {
			handler.rewrapOneRow(ctx, row)
		}
		// THE CURSOR ADVANCE RULE: the last row of the page, failed or not.
		// A page that contained a failed row has still been READ, and the
		// resume must start after it or the walk loops on the same page.
		last := rows[len(rows)-1]
		cursorUserID, cursorChannel = last.UserID, last.Channel
		logger.Info("rewrap notification credentials progress",
			"cursor_user_id", cursorUserID,
			"cursor_channel", cursorChannel,
			"rows_seen", counters.rows,
			"moved", counters.moved,
			"skipped", counters.skipped,
			"conflicted", counters.conflicted,
			"failed", counters.failed,
			"would_move", counters.wouldMove,
		)
	}

	printNotificationRewrapSummary(opts.stdout, opts.dryRun, cursorUserID, cursorChannel, counters)
	return notificationRewrapWalkResult{
		counters: counters,
		cursor:   formatNotificationCursor(cursorUserID, cursorChannel),
	}
}

// printNotificationRewrapSummary is the notification walk's one stdout line,
// a separate summary from the settings walk's so a two-walk run's transcript
// names both credential classes and both cursors. Under -dry-run it reports
// would-move in place of moved, for the same self-describing reason the
// settings summary has.
func printNotificationRewrapSummary(w io.Writer, dryRun bool, cursorUserID, cursorChannel string, c *rewrapCounters) {
	movedField := fmt.Sprintf("moved=%d", c.moved)
	if dryRun {
		movedField = fmt.Sprintf("would-move=%d", c.wouldMove)
	}
	// Best-effort like every other summary write: a write error here cannot
	// change the run's outcome.
	_, _ = fmt.Fprintf(w, "rewrap notification credentials complete: cursor=%s rows=%d %s skipped=%d conflicted=%d failed=%d\n",
		formatNotificationCursor(cursorUserID, cursorChannel), c.rows, movedField, c.skipped, c.conflicted, c.failed)
}

// rewrapOneRow is the notification-domain row handler, and its cases mirror
// the settings handler's exactly:
//
//   - the old key opens → seal under the new key and CAS-write at the (instance_id, version)
//     snapshot READ, preserving the enabled flag (dry-run stops before the write and
//     counts would-move);
//   - the old key REFUSES but the new key opens → the row is already current,
//     an interrupted earlier run: skipped, and the stored bytes are never
//     touched;
//   - neither key opens → failed, the (user, channel) printed to stderr as
//     identity, and the row NEVER overwritten — the same Decision 4 refusal
//     the settings walk makes: an overwrite against a row you cannot open
//     would destroy the one copy a key change might still have made readable;
//   - the CAS loses → conflicted, no retry: the row moved between the read
//     and the write, so it is an UNRESOLVED changed row — the competing
//     writer may have preserved the old-key ciphertext while bumping the
//     version, and the row is not known to be current under either key. The
//     walk counts it and moves on; it never claims the row is current.
//
// THE PLAINTEXT NEVER LEAVES THIS FUNCTION. Every log line carries only the
// user id, the channel and the error's TYPE — never a key, never the
// plaintext, never the sealed value, never a credential field. A Discord or
// Slack webhook URL is a bearer credential in URL form; a Pushover token and
// user key name a human and a credential. None of them may appear in a log
// line, on stderr, or on stdout.
func (h *notificationRewrapRowHandler) rewrapOneRow(ctx context.Context, row store.NotificationCredentialRow) {
	h.counters.rows++
	channel := notifycred.Channel(row.Channel)

	plaintext, err := h.oldSvc.Open(ctx, row.UserID, channel, row.Sealed)
	if err != nil {
		if !errors.Is(err, notifycred.ErrUndecryptable) {
			// Not an "undecryptable" failure at all — a construction fault,
			// say (ErrNotConfigured, an unknown channel). Failed, the type
			// logged, row untouched.
			h.counters.failed++
			h.logger.Error("open with old key failed; row left untouched",
				"user_id", row.UserID, "channel", row.Channel, "error_type", rewrapErrorType(err))
			return
		}
		// The old key refuses. Before declaring failure, try the NEW key: if
		// it opens, the row is ALREADY CURRENT — an interrupted earlier run
		// already re-sealed it — so this is the skip-if-already-current arm,
		// and the stored bytes are never touched.
		if _, probeErr := h.newSvc.Open(ctx, row.UserID, channel, row.Sealed); probeErr == nil {
			h.counters.skipped++
			return
		}
		// Neither key opens it. NEVER overwrite a row you cannot open:
		// failed, the (user, channel) printed (identity, not a secret), row
		// untouched, and the walk continues. No error_type field here, for
		// the same reason the settings handler gives: both failures are the
		// same sentinel on every shape this branch can see, so a type field
		// would carry zero information.
		h.counters.failed++
		h.logger.Error("notification credential is undecryptable under both keys; left untouched",
			"user_id", row.UserID, "channel", row.Channel)
		return
	}

	if h.dryRun {
		// -dry-run stops here: opened and reported, nothing written. The
		// would-move counter is the FIFTH and exists ONLY under -dry-run.
		h.counters.wouldMove++
		return
	}

	sealed, err := h.newSvc.Seal(ctx, row.UserID, channel, plaintext)
	if err != nil {
		// The error's type only — a Seal error's text carries no plaintext
		// today, but the rule does not depend on that holding forever.
		h.counters.failed++
		h.logger.Error("seal under new key failed; row left untouched",
			"user_id", row.UserID, "channel", row.Channel, "error_type", rewrapErrorType(err))
		return
	}

	// THE CAS AT THE (INSTANCE_ID, VERSION) SNAPSHOT READ, WITH THE ENABLED FLAG PRESERVED. The
	// enabled flag is the row's preference, not part of the cipher: a key
	// rotation must not flip a channel off. WriteNotificationCredential's
	// statement rewrites the whole row, so the flag it read is the flag it
	// writes back.
	_, _, _, err = h.writer.WriteNotificationCredential(ctx, row.UserID, row.Channel, row.InstanceID, row.Version, row.Enabled, sealed)
	switch {
	case err == nil:
		h.counters.moved++
	case errors.Is(err, store.ErrNotificationCredentialConflict):
		// The row moved between the read and the write. Counted, NOT
		// retried: a conflict is an UNRESOLVED changed row — the competing
		// writer may have kept the old-key ciphertext while bumping the
		// version, so the row is not known to be current under either key.
		// The composite cursor advances past it; a fresh full walk is the
		// remedy.
		h.counters.conflicted++
		h.logger.Warn("notification credential changed under the re-wrap; conflict unresolved, left for a fresh full walk",
			"user_id", row.UserID, "channel", row.Channel)
	default:
		// A hard error. Type only: a pgx error can carry a row value, and on
		// this route the row value is the sealed credential.
		h.counters.failed++
		h.logger.Error("write failed; row left untouched",
			"user_id", row.UserID, "channel", row.Channel, "error_type", rewrapErrorType(err))
	}
}
