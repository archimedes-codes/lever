// `lever rewrap` — the offline re-wrap: read every user_settings row with the
// OLD master key, seal it again with the NEW one, and write it back at a
// version bump.
//
// THE FLAG AND KEY HALF OF THIS SUBJECT LIVES IN rewrap_keys.go, in the same
// commit: this file crossed AGENTS.md's 600-line tripwire once the tool's
// comments were written, and the split is along the seam the tool already
// has — the WALK and the ROW HANDLING here, the FlagSet and the key
// validation there. runRewrap and rewrapWalk are the only entry points
// between the two. ADR 0006 (0006-settings-sync.md:342-343) predicted this shape
// in one line, and the rotation research measured that it works with today's
// exported API and no new export: open under key A, seal under key B, open
// under B returns the same plaintext, open under A is refused, and the
// keyVersion byte never moved. So the cipher layer is untouched; what this
// file adds is the loop, the two key values, and the reporting.
//
// THE SHAPE IS THE INDUSTRY ONE — cryptbox, autumn-harvest, Overslash,
// cybericebox and cassandra-rekey all land on cursor-paged, skip-if-already-
// current, plus a verification pass before the old key is retired — with two
// levers-specific refusals recorded:
//
//   - NO LOCK. store_settings.go's package-header comment refuses FOR UPDATE
//     because "a lock taken across the client's typing" would be held across a device's
//     network latency; that reason transfers verbatim to this walk.
//   - NO TRANSACTION. internal/store has none for these statements and there
//     is no exported helper to open one, and 2N autocommit statements is the
//     safe direction: a crash between the read and the write leaves the row
//     unchanged, so re-running the walk converges — a row already under the
//     new key is `skipped`, which is what makes a non-zero exit with
//     moved > 0 safe to re-run.
//
// WHAT THIS TOOL MUST NEVER DO: print a key, a plaintext, or a document
// value, ever. stdout carries the final summary and NOTHING else, so
// `lever rewrap > report.txt` is safe; every diagnostic goes to stderr.
// mintpair's leak boundary (internal/cmd/mintpair/main_test.go) is the
// precedent and rewrap_test.go copies its shape.
//
// The "why the keys are read with os.LookupEnv rather than through
// internal/config, and why that is safe rather than a drift risk" argument
// lives at the top of rewrap_keys.go, which owns the key handling.

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"time"

	"github.com/archimedes-codes/lever/internal/config"
	"github.com/archimedes-codes/lever/internal/settings"
	"github.com/archimedes-codes/lever/internal/store"
)

// rewrapWalkTimeout bounds the whole run, the way mintTimeout bounds mintpair:
// a hung database must not leave an operator with no exit. It is generous —
// the walk is per-row work and the operator watches the progress lines.
const rewrapWalkTimeout = 30 * time.Minute

// The two DATABASE variables the -new-key-supplied branch reads with
// os.LookupEnv. They are BOOT variables, so their names are string literals
// in config_load.go's registration sites — but config's keyDatabaseURL /
// keyDatabaseTimeout are unexported, so cmd/lever cannot import them, and
// this file's own convention is named constants (rewrap_keys.go's
// envRewrapOldKey / envRewrapNewKey, used at every site). Spelling a name
// once as a constant keeps the LookupEnv key and the error text in step.
const (
	envRewrapDatabaseURL     = "LEVER_DATABASE_URL"
	envRewrapDatabaseTimeout = "LEVER_DATABASE_TIMEOUT"
)

// settingsRowWriter is the ONE method the re-wrap needs from the store,
// declared here rather than taken as a *store.PG so the row-level semantics
// are testable with no database. *store.PG satisfies it structurally; a test
// fake satisfies it too. Same move cmd/lever/sweeper_claim.go's sweeper
// interface makes for ratelimit.Limiter.Run.
//
// A *store.PG with a nil pool would NOT have served here: every settings
// statement answers ErrDisabled from it (store_settings.go's nil-pool guards),
// so a unit test handed a poolless *PG could never observe a successful
// write, and the "plaintext preserved" assertion would be unreachable without
// Postgres. The signature is WriteUserSettings' verbatim.
type settingsRowWriter interface {
	WriteUserSettings(ctx context.Context, userID string, expectedVersion int64, document json.RawMessage) (int64, time.Time, error)
}

// settingsRowReader is the read half of the same seam: ListUserSettingsAfter,
// store_settings.go's verbatim signature, declared here so the WALK itself is
// testable the same way the row handling is. *store.PG satisfies it
// structurally.
type settingsRowReader interface {
	ListUserSettingsAfter(ctx context.Context, cursor string, limit int) ([]store.UserSettingsRow, error)
}

// rewrapCounters is what the walk tallies, and its fields are the summary
// line's fields. wouldMove is the FIFTH counter and it appears ONLY under
// -dry-run: a real run's summary never names it, which is why the runbook (a
// later task) gates on failed and moved alone and does not quote it.
type rewrapCounters struct {
	rows       int
	moved      int
	skipped    int
	conflicted int
	failed     int
	wouldMove  int
}

// rewrapRowHandler is rewrapOneRow's dependency bundle: the two ciphers, the
// write seam, the mode and the tally. It exists so rewrapOneRow keeps a short
// signature AND so the counters stay one value shared by every row rather
// than six returns threaded through the walk.
type rewrapRowHandler struct {
	oldSvc   *settings.Service
	newSvc   *settings.Service
	writer   settingsRowWriter
	dryRun   bool
	counters *rewrapCounters
	logger   *slog.Logger
}

// runRewrap is the subcommand's entry point, reached from main's dispatch
// BETWEEN flag.Parse() and config.Load(). It RETURNS its error and never
// calls os.Exit or panic — the dispatch block in main() is this tool's one
// exit, per AGENTS.md's "no os.Exit outside main". That contract is why the
// FlagSet is ContinueOnError and not ExitOnError: ExitOnError would os.Exit(2)
// from inside fs.Parse and print flag's own usage text, so the most common
// failure of all — an unset key — would bypass this function's return-the-
// error contract entirely and exit with a code and a message the tool does
// not control.
//
// config.Load() is called INSIDE this call tree and ONLY on the branch that
// needs it (resolveKeys' -new-key-absent case). When that branch is not
// taken, config.Load() is never called and a broken environment cannot block
// the tool.
func runRewrap(args []string) error {
	return runRewrapIO(args, os.Stdout, os.Stderr)
}

// runRewrapIO is runRewrap with its two destinations named — the seam the
// leak-boundary test drives, on mintpair's runWriters precedent
// (internal/cmd/mintpair/main.go).
func runRewrapIO(args []string, stdout, stderr io.Writer) error {
	opts, err := parseRewrapFlags(args)
	if err != nil {
		return err
	}
	opts.stdout = stdout
	opts.stderr = stderr

	// THE LOGGER GOES TO STDERR, NOT STDOUT. newLogger(cfg) in main.go needs
	// cfg and writes JSON to stdout for the server; neither applies here, and
	// this tool's stdout carries the summary and nothing else. mintpair makes
	// the same split (internal/cmd/mintpair/main.go:85).
	logger := slog.New(slog.NewJSONHandler(stderr, nil))

	if err := opts.resolveKeys(); err != nil {
		return err
	}
	// (5) The last validation, after the keys — the card's order.
	if err := opts.checkLimit(); err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), rewrapWalkTimeout)
	defer cancel()

	return runRewrapWalk(ctx, opts, logger)
}

// rewrapWalkResult is the settings walk's internal result: the counters, the
// cursor the walk reached, and a hardErr for SETUP/LIST failures only. The
// split is the card's requirement — a row-level failure (an undecryptable
// row, a lost CAS, a write error) lives in the failed/conflicted counters and
// is NEVER a hardErr, because it does not stop the walk and the operator can
// resume from the cursor. A list-failure hardErr is a FIXED message, never a
// wrap of the driver error: main prints the returned error with %v, so a
// wrapped driver error would leak a bound row value to process stderr.
// rewrapWalkError is the adapter back to an error for the settings-only
// path, which keeps the old exit-status behaviour exactly.
type rewrapWalkResult struct {
	counters *rewrapCounters
	cursor   string
	hardErr  error
}

// rewrapWalkError converts a FINISHED settings walk into the run's error. A
// hardErr is returned as-is (it is already a fixed, secret-free message);
// row-level failures become the partial-run error the walk used to return
// itself, so a settings-only run keeps its old exit status and message
// verbatim.
func rewrapWalkError(r rewrapWalkResult) error {
	if r.hardErr != nil {
		return r.hardErr
	}
	if r.counters.failed > 0 {
		// Non-zero so a script or an operator cannot mistake a partial run
		// for a clean one. Re-running after a partial run is safe: the walk
		// is idempotent, because a row already under the new key is
		// `skipped`.
		return fmt.Errorf("%d row(s) failed; the run is partial (re-running is safe: a row already under the new key is skipped)",
			r.counters.failed)
	}
	return nil
}

// runRewrapWalk is the production binding of the walk: open the store through
// the composition root's own openStore, hand the walk a *store.PG for both
// halves of the seam, and print the summary. It is separate from runRewrapIO
// so the flag-parsing and key-resolution — everything testable with no
// database — never drags a store open.
func runRewrapWalk(ctx context.Context, opts *rewrapOptions, logger *slog.Logger) error {
	// The store's connection settings come from the config resolveKeys
	// already loaded (the -new-key-absent branch), or from a two-field config
	// built here when -new-key was supplied. config.Load() is NEVER called on
	// the -new-key-supplied branch: a re-wrap must not be able to fail for a
	// reason that has nothing to do with keys or rows, and a malformed
	// LEVER_SETTINGS_MASTER_KEY or any other broken-LEVER_ environment is
	// exactly such a reason. That reason does NOT extend to the branch's two
	// database variables: LEVER_DATABASE_URL and LEVER_DATABASE_TIMEOUT are
	// BOOT variables with validators registered in config.Load() — unlike the
	// two master keys, which are tool-only values with no boot validator — so
	// this branch reads them with os.LookupEnv and validates each with the
	// SAME single implementation config.Load() uses (config.ValidateDatabaseURL
	// and config.ParseDatabaseTimeout, both called from config_load.go too),
	// which is why it cannot drift from the boot path. The URL refusal names
	// the variable and never echoes the value: a database URL carries its
	// password in the userinfo. The timeout refusal is worded by
	// config.ParseDatabaseTimeout, which does NOT wrap time's parse error
	// (time.ParseDuration's *time.ParseError would echo its input through
	// the %w here), so this branch never prints the timeout value either;
	// note the BOOT path prints it — loader.field's fallback renders
	// "(got %q)" — which is the boot path's own wording and is not touched
	// here.
	cfg := opts.loadedCfg
	if cfg == nil {
		cfg = &config.Config{DatabaseTimeout: 5 * time.Second}
		if v, ok := os.LookupEnv(envRewrapDatabaseURL); ok && v != "" {
			if err := config.ValidateDatabaseURL(v); err != nil {
				return fmt.Errorf("%s is invalid: %w (the value is not echoed: it carries a password)", envRewrapDatabaseURL, err)
			}
			cfg.DatabaseURL = v
		}
		if v, ok := os.LookupEnv(envRewrapDatabaseTimeout); ok && v != "" {
			d, err := config.ParseDatabaseTimeout(v)
			if err != nil {
				return fmt.Errorf("%s is invalid: %w", envRewrapDatabaseTimeout, err)
			}
			cfg.DatabaseTimeout = d
		}
	}

	st, err := openStore(ctx, cfg, logger)
	if err != nil {
		return err
	}
	defer st.Close()

	pg, ok := st.(*store.PG)
	if !ok {
		// The disabled store: no LEVER_DATABASE_URL. The same answer the
		// migration runner and mintpair give for the same state.
		return fmt.Errorf("need a postgres store, got driver %q: set LEVER_DATABASE_URL",
			st.Driver())
	}

	// The notification-credentials walk runs when EITHER its flag or its
	// composite cursor was given — a cursor without the flag would otherwise
	// be silently ignored, which is the worse operator mistake.

	return runRewrapWalks(ctx, pg, pg, pg, pg, opts, logger)
}

// runRewrapWalks is the two-walk orchestration. The settings walk runs FIRST
// and its behaviour is preserved verbatim when no notification walk is
// requested: the same summary line, the same partial-run error, the same
// exit status. When both walks run:
//
//   - a settings hardErr prints its summary and returns WITHOUT starting the
//     notification walk — there is no point re-wrapping credentials when the
//     settings half could not even list its rows;
//   - settings row-level failures (no hardErr) do NOT stop the notification
//     walk: the two credential classes are independent, and a partial run of
//     one must not strand the other;
//   - a notification hard list/setup error prints its PARTIAL summary and
//     returns the error; row-level failures return a partial-run error.
//
// Both summaries print when both walks run; diagnostics stay on stderr and
// stdout carries the summaries and nothing else, so a redirected stdout is
// never empty on an abort and never carries a diagnostic.
func runRewrapWalks(ctx context.Context,
	settingsReader settingsRowReader, settingsWriter settingsRowWriter,
	credReader notificationCredentialReader, credWriter notificationCredentialWriter,
	opts *rewrapOptions, logger *slog.Logger) error {

	settingsResult := rewrapWalk(ctx, settingsReader, settingsWriter, opts, logger)
	if settingsResult.hardErr != nil {
		// The settings summary already printed inside rewrapWalk. Return the
		// hard error and do NOT start the notification walk.
		return settingsResult.hardErr
	}

	notificationWalk := opts.notificationCredentials || opts.notificationCursor != ""
	if !notificationWalk {
		// SETTINGS-ONLY: the old behaviour, verbatim — the same partial-run
		// error and exit status as before the notification walk existed.
		return rewrapWalkError(settingsResult)
	}

	credResult := rewrapNotificationCredentialsWalk(ctx, credReader, credWriter, opts, logger)
	if credResult.hardErr != nil {
		// The notification walk printed its own partial summary inside
		// rewrapNotificationCredentialsWalk; return the hard error.
		return credResult.hardErr
	}

	// Both walks finished. A failure OR a conflict in EITHER walk makes the
	// run partial and non-zero; a clean run of both returns nil. A conflict
	// is UNRESOLVED — the competing writer may have preserved the old-key
	// ciphertext while bumping the version, so a conflicted row is not known
	// to be current under either key and the run must not report success.
	// The settings partial-run error is preferred when both have row-level
	// failures, so the message names the settings counters the operator
	// reads first.
	if err := rewrapWalkError(settingsResult); err != nil {
		return err
	}
	if settingsResult.counters.conflicted > 0 {
		return fmt.Errorf("%d settings row(s) conflicted; the run is partial (a conflict is unresolved: the row changed under the walk and is not known to be current under either key)",
			settingsResult.counters.conflicted)
	}
	if credResult.counters.failed > 0 {
		return fmt.Errorf("%d notification credential row(s) failed; the run is partial (re-running is safe: a row already under the new key is skipped)",
			credResult.counters.failed)
	}
	if credResult.counters.conflicted > 0 {
		return fmt.Errorf("%d notification credential row(s) conflicted; the run is partial (a conflict is unresolved: the row changed under the walk and is not known to be current under either key)",
			credResult.counters.conflicted)
	}
	return nil
}

// rewrapWalk is the cursor walk proper: page with ListUserSettingsAfter,
// rewrapOneRow every row, advance the cursor, report progress to stderr
// every page, and print the summary to stdout at the end. It RETURNS the
// walk's result struct rather than an error, so the two-walk orchestration
// can tell a hard setup/list error (hardErr) from row-level partial failures
// (the failed/conflicted counters) — the distinction the card requires.
//
// reader and writer are the two halves of the store seam (settingsRowReader
// and settingsRowWriter above), bound to the same *store.PG in production and
// to a test fake's halves in the tests — which is what lets the walk itself
// run with no database.
func rewrapWalk(ctx context.Context, reader settingsRowReader, writer settingsRowWriter, opts *rewrapOptions, logger *slog.Logger) rewrapWalkResult {
	counters := &rewrapCounters{}
	handler := &rewrapRowHandler{
		oldSvc:   settings.New(opts.oldKey),
		newSvc:   settings.New(opts.newKey),
		writer:   writer,
		dryRun:   opts.dryRun,
		counters: counters,
		logger:   logger,
	}

	cursor := opts.cursor
	for {
		rows, err := reader.ListUserSettingsAfter(ctx, cursor, opts.limit)
		if err != nil {
			// Abort, but report how far the run got: the partial tally is
			// what tells the operator whether to re-run from the cursor or
			// start over. Re-running is always safe — the walk is
			// idempotent. The summary still prints, so a redirected stdout
			// is never empty on an abort.
			// The write to stderr is best-effort: a broken stderr must not
			// turn an abort into a second failure. _, _ = is the in-tree
			// precedent (internal/web/middleware.go:178).
			// "rows=" is the tally from the pages ALREADY walked, not a count
			// of the rows that exist: this page's rows never arrived, so
			// rows=0 here means "the first page failed", not "no rows exist".
			// The error's TYPE only, never its text: a driver error can carry
			// a row value inside, and on this route the row value is the
			// sealed document (rewrapErrorType's rule).
			_, _ = fmt.Fprintf(opts.stderr, "list failed at cursor %s after rows=%d (rows walked so far, not rows that exist): %s\n",
				cursor, counters.rows, rewrapErrorType(err))
			printRewrapSummary(opts.stdout, opts.dryRun, cursor, counters)
			// THE HARD ERROR IS A FIXED MESSAGE, NOT A WRAP. main prints the
			// returned error with %v (main.go's dispatch block), so wrapping
			// the driver error here would put its text — potentially a bound
			// row value — on process stderr despite the type-only diagnostic
			// above. The operator gets the failure and the cursor; the driver
			// detail stays internal. The hard-error vs row-level distinction
			// is unchanged: this is still a hardErr, still aborts the walk.
			return rewrapWalkResult{counters: counters, cursor: cursor, hardErr: fmt.Errorf("list rows after cursor %s failed (error type %s; driver detail withheld to keep row values out of stderr)", cursor, rewrapErrorType(err))}
		}
		if len(rows) == 0 {
			break
		}
		for _, row := range rows {
			handler.rewrapOneRow(ctx, row)
		}
		cursor = rows[len(rows)-1].UserID
		// Progress to stderr EVERY PAGE — stdout still carries the summary
		// and nothing else, so a redirected stdout stays safe.
		logger.Info("rewrap progress",
			"cursor", cursor,
			"rows_seen", counters.rows,
			"moved", counters.moved,
			"skipped", counters.skipped,
			"conflicted", counters.conflicted,
			"failed", counters.failed,
			"would_move", counters.wouldMove,
		)
	}

	printRewrapSummary(opts.stdout, opts.dryRun, cursor, counters)
	return rewrapWalkResult{counters: counters, cursor: cursor}
}

// printRewrapSummary is the one thing that ever reaches stdout: the single
// summary line. Under -dry-run it reports would-move in place of moved, so a
// dry-run transcript is self-describing and cannot be mistaken for a real
// run.
func printRewrapSummary(w io.Writer, dryRun bool, cursor string, c *rewrapCounters) {
	movedField := fmt.Sprintf("moved=%d", c.moved)
	if dryRun {
		// The FIFTH counter, appearing ONLY under -dry-run. It is named in
		// the summary block's field list so a dry-run output is
		// self-describing, and it never appears in a real run's summary.
		movedField = fmt.Sprintf("would-move=%d", c.wouldMove)
	}
	// Best-effort like the progress line above: the summary is the one thing
	// stdout carries, but a write error here cannot change the run's outcome.
	_, _ = fmt.Fprintf(w, "rewrap complete: cursor=%s rows=%d %s skipped=%d conflicted=%d failed=%d\n",
		cursor, c.rows, movedField, c.skipped, c.conflicted, c.failed)
}

// rewrapErrorType is the log rule in ONE spelling: the error's TYPE and never
// its text. It restates internal/server's errLogSettingsFailed
// (handlers_settings.go), which is the in-tree precedent the arms below cite —
// it is unexported and in another package, so the rule is re-spelled here
// rather than called, and this is the ONLY place it is spelled in this file.
func rewrapErrorType(err error) string {
	return fmt.Sprintf("%T", err)
}

// rewrapOneRow is the whole of the tool's semantics, and it is its own
// function so the unit tests can drive it with no database. Its cases:
//
//   - the old key opens → seal under the new key and CAS-write at the version
//     READ (dry-run stops before the write and counts would-move);
//   - the old key REFUSES but the new key opens → the row is already current,
//     an interrupted earlier run: skipped, and the stored bytes are never
//     touched;
//   - neither key opens, or any other open failure → failed, the user id
//     printed to stderr, and the row NEVER overwritten — Decision 4, and
//     cmd/lever/web_settings.go:53-58's "AN UNDECRYPTABLE ROW IS AN ERROR,
//     NOT AN EMPTY PAGE" paragraph: an overwrite against such a row would
//     destroy the one copy that a key change might still have made readable;
//   - the CAS loses → conflicted, no retry: the row moved between the read
//     and the write, so it is an UNRESOLVED changed row — the competing
//     writer may have preserved the old-key ciphertext while bumping the
//     version, and the row is not known to be current under either key. The
//     walk counts it and moves on; it never claims the row is current.
//
// WHAT IT DOES NOT DO TO version, AND WHY THAT IS THE WHOLE OF DECISION 3:
// it calls WriteUserSettings(ctx, row.UserID, row.Version, sealed) — the
// version it READ — so writeSQL's `version = version + 1` fires exactly once,
// which is identical to what a device push does. No new concurrency
// semantics, and version stays a usable ETag. Verified against
// store_settings.go: with expectedVersion != 0 and a row at that version,
// writeSQL matches and RETURNING version, updated_at comes back; a zero-row
// result with expectedVersion != 0 is ErrSettingsConflict, which is
// precisely the `conflicted` counter. version is a bigint with no overflow
// guard and 0006:93 discusses overflow as the reason — a re-wrap bumps each
// row by exactly 1, so it is a non-issue, and this sentence is here to stop a
// reader filing it as a finding.
//
// THE PLAINTEXT NEVER LEAVES THIS FUNCTION. internal/settings' package doc
// says the package logs nothing, and errLogSettingsFailed's rule
// (internal/server/handlers_settings.go) is the in-tree precedent followed
// here — via rewrapErrorType below, the one spelling of it in this file: log
// the error's TYPE, never its text, and never the plaintext — not in the log
// line, not in stderr, not anywhere.
func (h *rewrapRowHandler) rewrapOneRow(ctx context.Context, row store.UserSettingsRow) {
	h.counters.rows++

	plaintext, err := h.oldSvc.Open(ctx, row.UserID, row.Document)
	if err != nil {
		if !errors.Is(err, settings.ErrUndecryptable) {
			// Not an "undecryptable" failure at all — a construction fault,
			// say. Failed, the type logged, row untouched.
			h.counters.failed++
			h.logger.Error("open with old key failed; row left untouched",
				"user_id", row.UserID, "error_type", rewrapErrorType(err))
			return
		}
		// The old key refuses. Before declaring failure, try the NEW key: if
		// it opens, the row is ALREADY CURRENT — an interrupted earlier run
		// already re-sealed it — so this is the skip-if-already-current arm,
		// and the stored bytes are never touched.
		if _, probeErr := h.newSvc.Open(ctx, row.UserID, row.Document); probeErr == nil {
			h.counters.skipped++
			return
		}
		// Neither key opens it. NEVER overwrite a row you cannot open:
		// failed, the user id printed (identity, not a secret), row
		// untouched, and the walk continues.
		//
		// This arm deliberately logs NO "error_type", unlike its three
		// siblings: the old key's failure is already errors.Is-checked to
		// settings.ErrUndecryptable above, and the probe's failure is the
		// same sentinel on every shape this branch can see — so a type
		// field would carry zero information. Do not "fix" it by adding one.
		h.counters.failed++
		h.logger.Error("row is undecryptable under both keys; left untouched",
			"user_id", row.UserID)
		return
	}

	if h.dryRun {
		// -dry-run stops here: opened and reported, nothing written. The
		// would-move counter is the FIFTH and exists ONLY under -dry-run.
		h.counters.wouldMove++
		return
	}

	sealed, err := h.newSvc.Seal(ctx, row.UserID, plaintext)
	if err != nil {
		// The error's type only — a Seal error's text carries no plaintext
		// today, but the rule does not depend on that holding forever.
		h.counters.failed++
		h.logger.Error("seal under new key failed; row left untouched",
			"user_id", row.UserID, "error_type", rewrapErrorType(err))
		return
	}

	// THE CAS AT THE VERSION READ — see the doc comment for why this is a
	// device-push-shaped write and not a new concurrency story.
	_, _, err = h.writer.WriteUserSettings(ctx, row.UserID, row.Version, sealed)
	switch {
	case err == nil:
		h.counters.moved++
	case errors.Is(err, store.ErrSettingsConflict):
		// The row moved between the read and the write. Counted, NOT
		// retried: a conflict is an UNRESOLVED changed row — the competing
		// writer may have kept the old-key ciphertext while bumping the
		// version, so the row is not known to be current under either key.
		// The cursor advances past it; a fresh full walk is the remedy.
		h.counters.conflicted++
		h.logger.Warn("row changed under the re-wrap; conflict unresolved, left for a fresh full walk",
			"user_id", row.UserID)
	default:
		// A hard error. Type only, per errLogSettingsFailed's rule: a pgx
		// error can carry a row value, and on this route the row value is
		// the sealed document.
		h.counters.failed++
		h.logger.Error("write failed; row left untouched",
			"user_id", row.UserID, "error_type", rewrapErrorType(err))
	}
}
