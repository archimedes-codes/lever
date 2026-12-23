// The flag and key half of `lever rewrap`: the FlagSet, the two env
// fallbacks, and the five validations the card orders. It is a file of its
// own because rewrap.go crossed AGENTS.md's 600-line tripwire once the
// tool's comments were written, and the split is along the seam the tool
// already had — the walk and the row handling on rewrap.go's side, the
// argument surface here. The full split rationale lives at the top of
// rewrap.go; this file does not restate it. Nothing here touches the
// database or the cipher; everything here is testable with no database,
// which is what rewrap_keys_test.go's table-driven refusal tests drive.
//
// WHY THE KEYS ARE READ WITH os.LookupEnv AND NOT THROUGH internal/config.
// internal/config is "env parsing only; a leaf package everything may import"
// — a QUOTATION of AGENTS.md:15, and three Go files quote it the same way:
// cmd/lever/settings.go:184, internal/config/config_validate.go:169,
// internal/config/config_settings_agreement_test.go:8. A value that is
// optional, read by ONE subcommand, and validated by settings.DecodeMasterKey
// does not belong among config_load.go's 28 `l.field` registration sites or
// in Config.Safe()'s boot line.
//
// WHY THAT IS SAFE RATHER THAN A DRIFT RISK — the next reader will wonder.
// config_settings_agreement_test.go's TestConfigAndSettingsAgreeOnEveryMaster
// KeyShape pins that validateSettingsMasterKey and settings.DecodeMasterKey
// agree on every shape. This tool is on the DecodeMasterKey SIDE of that
// agreement, so it cannot drift from it: bypassing config here removes a
// dependency rather than creating one. That is why internal/config's code and
// that test are untouched by this whole card.

package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/archimedes-codes/lever/internal/config"
)

// The two env fallbacks. They are TOOL flags' env fallbacks, not boot
// variables: neither is registered in internal/config, neither appears in
// Config.Safe(), and a later card documents them in the runbook and in the
// inventory's "not a boot variable" section rather than in README.md's env
// table.
const (
	envRewrapOldKey = "LEVER_SETTINGS_PREVIOUS_MASTER_KEY"
	envRewrapNewKey = "LEVER_SETTINGS_REWRAP_NEW_KEY"
)

// rewrapOptions is the parsed FlagSet plus the raw key values, resolved into
// decoded keys by resolveKeys.
type rewrapOptions struct {
	// oldRaw/oldPresent are the -old-key flag-or-env value and whether either
	// was present; newRaw/newPresent the same for -new-key. Raw values live
	// here (not decoded) so resolveKeys' three distinct "not present" states
	// can be told apart, and the decoded keys land in oldKey/newKey.
	oldRaw     string
	oldPresent bool
	newRaw     string
	newPresent bool
	oldKey     []byte
	newKey     []byte
	limit      int
	cursor     string
	dryRun     bool
	// notificationCursor is the composite "user_id/channel" resume point for
	// the notification-credentials walk, and notificationCredentials requests
	// that walk explicitly. The two are independent of the settings -cursor:
	// the settings walk keeps its own resume point verbatim, and the
	// notification walk runs when EITHER flag is present (a cursor without
	// the flag would otherwise be silently ignored, which is the worse
	// operator mistake).
	notificationCursor      string
	notificationCredentials bool
	loadedCfg               *config.Config // non-nil once resolveKeys called config.Load()
	stdout                  io.Writer
	stderr                  io.Writer
}

// parseRewrapFlags parses the subcommand's flags into rewrapOptions, with the
// raw key values resolved flag-then-env.
//
// THE FLAGSET IS ContinueOnError, NOT ExitOnError, and the reason is a hard
// constraint from main's dispatch: ExitOnError calls os.Exit(2) from inside
// fs.Parse and prints flag's own usage text, so the most common failure of
// all — an unset key — would bypass runRewrap's "return the error" contract
// entirely. flag.CommandLine keeps its default ExitOnError for -migrate, and
// that is deliberate and needs no change.
//
// fs.SetOutput(io.Discard) so flag's usage cannot reach STDOUT, which carries
// the summary and nothing else.
func parseRewrapFlags(args []string) (*rewrapOptions, error) {
	fs := flag.NewFlagSet("rewrap", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	oldKeyFlag := fs.String("old-key", "",
		"the master key existing rows are sealed under (normally the outgoing "+
			"LEVER_SETTINGS_MASTER_KEY, read before the operator overwrites it); "+
			"env: "+envRewrapOldKey)
	newKeyFlag := fs.String("new-key", "",
		"the master key every row is re-sealed under; env: "+envRewrapNewKey+
			"; when absent, defaults to the currently configured "+
			"LEVER_SETTINGS_MASTER_KEY")
	limit := fs.Int("limit", 500, "rows per page")
	cursor := fs.String("cursor", "",
		"resume point: the last user_id fully processed")
	dryRun := fs.Bool("dry-run", false,
		"open and report, write nothing")
	notificationCredentials := fs.Bool("notification-credentials", false,
		"also re-wrap the per-user notification credentials (notification_credentials), "+
			"sealed under the same master key in the notification cipher domain")
	notificationCursor := fs.String("notification-cursor", "",
		"resume point for the notification-credentials walk: the last row fully processed, "+
			"as user_id/channel (the empty value starts the walk)")

	if err := fs.Parse(args); err != nil {
		// The error is flag's own and carries no flag VALUE (a parse error
		// never echoes one), and it RETURNS to main rather than exiting —
		// the ContinueOnError contract.
		return nil, err
	}

	// -limit is the FIFTH validation, checked after the keys in runRewrapIO
	// (checkLimit), per the card's order. The parsed value rides on opts.
	// The raw key values: the flag wins when set, the env var is the fallback.
	// An EXPLICITLY EMPTY flag (-old-key="") is treated as absent rather than
	// as a value — an operator who typos an empty flag into the command line
	// has not configured anything — but the env var set to "" IS a present-
	// but-empty value: config.load reads it as absent, which is a distinct
	// operator mistake that gets its own message in resolveKeys' first check.
	oldRaw, oldPresent := lookupRewrapKey(*oldKeyFlag, envRewrapOldKey)
	newRaw, newPresent := lookupRewrapKey(*newKeyFlag, envRewrapNewKey)

	// A malformed composite cursor is refused HERE, at parse time: before any
	// key resolution and before any store open, which is the cheapest possible
	// failure and the one that cannot echo a secret. The refusal names the
	// flag and never the value — a resume point is operator input, and echoing
	// it into an error is how a secret could ride into a log line.
	notificationWalkRequested := *notificationCredentials || *notificationCursor != ""
	if _, _, err := parseNotificationCursor(*notificationCursor); err != nil {
		return nil, err
	}

	return &rewrapOptions{
		oldRaw:                  oldRaw,
		oldPresent:              oldPresent,
		newRaw:                  newRaw,
		newPresent:              newPresent,
		limit:                   *limit,
		cursor:                  *cursor,
		dryRun:                  *dryRun,
		notificationCursor:      *notificationCursor,
		notificationCredentials: notificationWalkRequested,
	}, nil
}

// parseNotificationCursor splits the composite "user_id/channel" resume point
// into its two halves. The empty value is the start of the walk and is not an
// error. Every other shape — no separator, an empty half, a second slash — is
// refused with a message that names the FLAG and never echoes the value.
//
// The channel half is NOT validated against notifycred.Channel here: the
// cursor is a resume point, and the store's keyset comparison is lexicographic
// over whatever the operator typed. Rejecting a channel the cipher does not
// know would be a second rule that could drift from the store's CHECK, and
// the walk itself counts an unopenable row as failed anyway. The SHAPE is the
// only thing parse time owns.
func parseNotificationCursor(value string) (userID, channel string, err error) {
	if value == "" {
		return "", "", nil
	}
	if strings.Count(value, "/") != 1 {
		return "", "", fmt.Errorf("-notification-cursor must be a composite user_id/channel value with exactly one slash; the value is not echoed")
	}
	userID, channel, _ = strings.Cut(value, "/")
	if userID == "" || channel == "" {
		return "", "", fmt.Errorf("-notification-cursor must name both a user_id and a channel around the slash; the value is not echoed")
	}
	return userID, channel, nil
}

// formatNotificationCursor renders a parsed composite cursor for summaries and
// diagnostics. The empty cursor is the start of the walk, so it must remain an
// empty field rather than acquiring a slash that names neither half.
func formatNotificationCursor(userID, channel string) string {
	if userID == "" && channel == "" {
		return ""
	}
	return userID + "/" + channel
}

// lookupRewrapKey resolves one key value: the flag when it is non-empty,
// otherwise the env var. The bool reports whether EITHER source supplied a
// non-empty value. A flag set to "" with no env value is "absent" here —
// the empty-value state resolveKeys diagnoses is the env var set to "".
func lookupRewrapKey(flagValue, envName string) (raw string, present bool) {
	if flagValue != "" {
		return flagValue, true
	}
	if v, ok := os.LookupEnv(envName); ok && v != "" {
		return v, true
	}
	return "", false
}

// resolveKeys performs the card's validations 1–4 IN ORDER, each one naming a
// flag or a variable and NEVER a value — not the key, not a prefix of it, not
// its length in a form that helps an attacker (the length of a value the
// operator just typed IS reported, because that is the operator's own
// diagnosis input and not an oracle: a wrong-length value fails for its own
// reason, and knowing "44 characters" narrows nothing an attacker did not
// already choose). The card orders FIVE validations and checkLimit is the
// fifth — it lives in runRewrap, called after this method returns, not here.
//
//  1. -old-key (or envRewrapOldKey) must be present, and its three failure
//     states — absent, present-but-empty, whitespace-only — get THREE
//     DISTINCT messages, because collapsing them costs the operator the
//     diagnosis. None echoes the value.
//  2. Each key must decode: decodeMasterKey (cmd/lever/settings.go:191-197)
//     is the thin caller of settings.DecodeMasterKey, the single
//     implementation of the {32 raw | 44 base64 → 32} rule, and it must not
//     be forked. A nil result means "not a key": the flag name and the
//     length only are reported.
//  3. -new-key handling: with flag and env both absent, this is the branch
//     that calls config.Load() and takes cfg.SettingsMasterKey. If that load
//     FAILS, its error is returned — the one case where a broken environment
//     is genuinely the operator's problem, because the tool cannot know what
//     the configured key is without it.
//  4. The two decoded keys must not be equal, compared on the DECODED BYTES
//     (two spellings of one key are one key), and the message is specific to
//     how the collision arose.
func (o *rewrapOptions) resolveKeys() error {
	// (1) Present, non-empty, non-blank — three states, three messages.
	// None of them echoes the value.
	//
	// The three states and where each arrives from:
	//   - ABSENT: neither source supplied anything.
	//   - EMPTY: the env var set to "". config.load reads an empty value as
	//     absent (config_load.go's loader.field skips !present || raw == ""),
	//     so an operator who set the variable to "" believes they have
	//     configured something and have not — which is exactly why this
	//     state gets its own message rather than the absent one.
	//   - BLANK: the value is whitespace only, from either source.
	if !o.oldPresent {
		if raw, ok := os.LookupEnv(envRewrapOldKey); ok {
			if raw == "" {
				return fmt.Errorf("%s is set to an empty value, which config.Load reads as absent — unset it or set a key",
					envRewrapOldKey)
			}
		}
		return fmt.Errorf("set -old-key or %s to the key existing rows are sealed under",
			envRewrapOldKey)
	}
	if strings.TrimSpace(o.oldRaw) == "" {
		return fmt.Errorf("%s is blank (whitespace only): unset it or set a key",
			envRewrapOldKey)
	}

	// (2) The old key must decode. Length only is reported.
	oldKey := decodeMasterKey(o.oldRaw)
	if oldKey == nil {
		return fmt.Errorf("-old-key / %s (%d characters) is not a master key: want 32 raw bytes or 44 base64 characters decoding to 32 bytes",
			envRewrapOldKey, len(o.oldRaw))
	}

	// (3) The new key: flag or env when present, otherwise the configured
	// master key via config.Load() — the ONLY call to config.Load() in the
	// tool, and only on this branch.
	var (
		newKey       []byte
		newDefaulted bool
	)
	switch {
	case o.newPresent:
		var err error
		newKey, err = decodeRewrapKey(o.newRaw)
		if err != nil {
			return err
		}
	default:
		// THE -new-key-ABSENT BRANCH. Its config.Load() failure is returned:
		// this is the one case where a broken environment is genuinely the
		// operator's problem, because the tool cannot know what the
		// configured key is without it. When this branch is NOT taken,
		// config.Load() is never called and a broken environment cannot
		// block the tool.
		cfg, err := config.Load()
		if err != nil {
			return fmt.Errorf("-new-key absent, and loading the configured master key failed: %w", err)
		}
		o.loadedCfg = cfg
		if !cfg.SettingsConfigured() {
			return fmt.Errorf("-new-key absent and LEVER_SETTINGS_MASTER_KEY is not configured: set -new-key or %s to the key you are rotating to",
				envRewrapNewKey)
		}
		newKey, err = decodeRewrapKey(cfg.SettingsMasterKey)
		if err != nil {
			// Unreachable in practice: config.Load validated the shape with
			// the same rule decodeMasterKey implements (the two are pinned
			// equal by config_settings_agreement_test.go). The branch keeps
			// the guarantee local rather than trusting it across packages.
			return fmt.Errorf("LEVER_SETTINGS_MASTER_KEY is configured but does not decode; config and settings have drifted")
		}
		newDefaulted = true
	}

	// (4) The two decoded keys must differ, compared on the DECODED BYTES.
	if string(oldKey) == string(newKey) {
		if newDefaulted {
			// THE EXPECTED OUTCOME of the spelling
			// LEVER_SETTINGS_PREVIOUS_MASTER_KEY=<old> lever rewrap run
			// BEFORE the env file is swapped, and refusing it is CORRECT —
			// do not "fix" the check. A no-op re-wrap that bumped every
			// version and 412'd every client is the failure it prevents.
			return fmt.Errorf("the new key defaults to the configured master key (LEVER_SETTINGS_MASTER_KEY), which IS the old key — set %s explicitly to the key you are rotating to",
				envRewrapNewKey)
		}
		return fmt.Errorf("-old-key and -new-key are the same key: the re-wrap would be a no-op that bumps every row's version")
	}

	o.oldKey = oldKey
	o.newKey = newKey
	return nil
}

// checkLimit is the FIFTH validation, checked after the keys per the card's
// order. The message names the flag and the value it was given — the limit is
// not a secret — and nothing else.
func (o *rewrapOptions) checkLimit() error {
	if o.limit <= 0 {
		return fmt.Errorf("-limit must be positive, got %d", o.limit)
	}
	return nil
}

// decodeRewrapKey decodes one key value, reporting failure by flag name and
// length only — never the value. decodeMasterKey is the single implementation
// of the decode rule (settings.DecodeMasterKey through cmd/lever's thin
// caller); a nil result is the only failure it can report.
func decodeRewrapKey(value string) ([]byte, error) {
	key := decodeMasterKey(value)
	if key == nil {
		return nil, fmt.Errorf("key value (%d characters) is not a master key: want 32 raw bytes or 44 base64 characters decoding to 32 bytes",
			len(value))
	}
	return key, nil
}
