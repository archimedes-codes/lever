// The flag, key-resolution and env-validation unit tests for `lever rewrap`:
// no build tag, no database. This file mirrors rewrap_keys.go (plus the
// -new-key-supplied branch's two-variable validation in rewrap.go), per
// AGENTS.md's "tests mirror their production file".
//
// It is a file of its own because the old single rewrap_test.go crossed
// AGENTS.md's 600-line tripwire while covering three subjects; the row-walk
// tests and the done-when's test stayed in rewrap_test.go, and the database-
// backed walk is rewrap_rows_test.go (//go:build integration). Tests moved
// between files WHOLE: no assertion was rewritten.
//
// rewrapSetEnv lives here because every user of it is in this file (all four
// tests below drive resolveKeys or runRewrapWalk through the entry point with
// a controlled environment). The fixture keys and document it does NOT define
// are in rewrap_test.go — same package, so they are visible here.

package main

import (
	"bytes"
	"os"
	"slices"
	"strings"
	"testing"
)

// rewrapSetEnv applies one test case's env map to the three key variables this
// tool reads, with the process environment restored at subtest end either way.
//
// THE ORDER IS THE POINT. t.Setenv runs FIRST for every variable: it records
// the process environment's true original value (whether set, to what, or
// ABSENT) and registers the restore. Only THEN does a variable the case does
// not name get os.Unsetenv, which is safe precisely because the anchor above
// already recorded the original — an os.Unsetenv BEFORE the t.Setenv (the
// pre-split rewrap_test.go's earlier shape) makes t.Setenv record "absent" as
// the original value, and the variable then stays unset for every test that
// runs after it, in a package with ~40 test files that may read these
// variables.
//
// The unset matters for these variables: ABSENT and EMPTY are different,
// pinned states (resolveKeys gives them different messages), and a case that
// names neither means absent — t.Setenv(name, "") alone would silently turn
// the absent cases into the empty ones.
func rewrapSetEnv(t *testing.T, env map[string]string) {
	t.Helper()
	names := []string{"LEVER_SETTINGS_MASTER_KEY", envRewrapOldKey, envRewrapNewKey}
	for _, name := range names {
		t.Setenv(name, "")
	}
	for _, name := range names {
		if v, ok := env[name]; ok {
			t.Setenv(name, v)
		} else {
			os.Unsetenv(name)
		}
	}
	// Any other variable the case names (LEVER_DATABASE_URL,
	// LEVER_DATABASE_TIMEOUT) goes through t.Setenv like the rest.
	for name, v := range env {
		if !slices.Contains(names, name) {
			t.Setenv(name, v)
		}
	}
}

// TestRewrapRefusesIdenticalOldAndNewKeys covers both spellings of the
// collision: the explicit one (both flags, same key) and the defaulted one
// (-new-key absent, the configured master key equal to the old key — the
// expected outcome of running the tool before the env file is swapped, which
// refusing is CORRECT). Neither message may name a key value.
func TestRewrapRefusesIdenticalOldAndNewKeys(t *testing.T) {
	tests := []struct {
		name       string
		args       []string
		env        map[string]string
		wantSubstr []string
		wantWhy    string
	}{
		{
			name:       "explicit same key twice",
			args:       []string{"-old-key", testRewrapOldKey, "-new-key", testRewrapOldKey},
			wantSubstr: []string{"-old-key", "-new-key"},
			wantWhy:    "the message must name both flags so the operator knows which two values collided",
		},
		{
			name: "new key defaults to the configured master key which is the old key",
			args: []string{"-old-key", testRewrapOldKey},
			env: map[string]string{
				"LEVER_SETTINGS_MASTER_KEY": testRewrapOldKey,
			},
			wantSubstr: []string{"LEVER_SETTINGS_REWRAP_NEW_KEY", "configured master key"},
			wantWhy:    "the defaulted collision is the spelling an operator hits when the env file has not been swapped yet, and the message must say the new key DEFAULTED and point at the variable that overrides it",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rewrapSetEnv(t, tc.env)

			var stdout, stderr bytes.Buffer
			err := runRewrapIO(tc.args, &stdout, &stderr)
			if err == nil {
				t.Fatalf("identical old and new keys must be refused, got no error — %s", tc.wantWhy)
			}
			msg := err.Error()
			for _, sub := range tc.wantSubstr {
				if !strings.Contains(msg, sub) {
					t.Errorf("error %q must contain %q — %s", msg, sub, tc.wantWhy)
				}
			}
			// Neither key value may appear: the fixture keys are distinctive.
			if strings.Contains(msg, testRewrapOldKey) {
				t.Errorf("the error must never echo a key value, got %q", msg)
			}
			if stdout.Len() != 0 {
				t.Errorf("a refusal must print NOTHING on stdout, got %q", stdout.String())
			}
		})
	}
}

// TestRewrapNewKeySuppliedBranchDoesNotApplyTheDatabaseTLSRule is the
// REGRESSION TEST for ADR 0013's THIRD LIMIT
// (docs/decisions/0013-database-leg-tls-and-the-prod-refusal.md, "What this
// decision does NOT close" limit 3): the prod database-leg TLS refusal does
// NOT apply on `lever rewrap`'s -new-key-SUPPLIED branch. D4 in this plan
// recorded the same fact from the other side — lever's prod rules are gated on
// cfg.Env, and this branch has no cfg.Env.
//
// WHY IT IS A TEST AND NOT ONLY PROSE. The limit is the kind a later agent
// "fixes" by reflex: someone notices the branch reads LEVER_DATABASE_URL,
// concludes the new rule is missing there, and wires checkDatabaseTLS in —
// which would make a re-wrap fail for a reason that has nothing to do with keys
// or rows, the exact failure rewrap.go:182-186 says this branch exists to avoid.
// This test reddens if that happens, and the reddening is the point: the change
// would be deliberate and must update D7 and ADR 0013's limit 3 with it.
//
// WHY THE ASSERTION IS ON THE MESSAGE AND NOT ON `err == nil`. The branch DOES
// return an error for any URL that cannot resolve — runRewrapWalk reaches
// openStore (rewrap.go:220) -> store.Open -> openPool -> pgxpool.ParseConfig,
// which fails on an unreachable host — so `err != nil` is true whether or not
// the TLS rule ran, and asserting on it proves nothing. The branch has no
// LEVER_ENV to read: it builds &config.Config{DatabaseTimeout: 5 * time.Second}
// at rewrap.go:204, so cfg.Env is "" and `if cfg.Env != EnvProd { return nil }`
// (config_dbtls.go's first statement) can never let a prod refusal through.
// What distinguishes "the TLS rule fired" from "the connection failed" is
// therefore the MESSAGE, and the three strings below are the rule's signature
// as checkDatabaseTLS actually words it ("names no verifying sslmode",
// "LEVER_DATABASE_URL is invalid", "Add sslmode=verify-full"). Their ABSENCE is
// the proof.
//
// LEVER_ENV IS PINNED EXPLICITLY AND THAT IS NOT DECORATION: rewrapSetEnv
// pins only LEVER_SETTINGS_MASTER_KEY and the two key variables, and passes
// every other named variable through t.Setenv, so a case that set only
// LEVER_DATABASE_URL would inherit whatever LEVER_ENV the developer's shell
// happens to carry — and the test would then prove nothing about prod.
//
// The existing table above is NOT extended with a row for this, and could not
// be: its `err == nil -> t.Fatalf` guard is unconditional, so a table row
// cannot express the opposite expectation without failing on a green tree.
func TestRewrapNewKeySuppliedBranchDoesNotApplyTheDatabaseTLSRule(t *testing.T) {
	rewrapSetEnv(t, map[string]string{
		// prod, so that IF the rule were ever wired into this branch it would
		// fire — the strongest form of the claim, not a null test.
		"LEVER_ENV": "prod",
		// A well-formed URL whose posture lever cannot vouch for (sslmode=disable)
		// and whose host cannot resolve (.invalid is reserved, RFC 6761), so the
		// ONLY error available is the connection failure.
		"LEVER_DATABASE_URL": "postgres://lever:s3cret@db.invalid:5432/lever?sslmode=disable",
	})

	var stdout, stderr bytes.Buffer
	err := runRewrapIO([]string{
		"-old-key", testRewrapOldKey,
		"-new-key", testRewrapNewKey,
		"-limit", "10",
	}, &stdout, &stderr)

	// The connection genuinely fails: the store is opened and pinged before any
	// row is read, and db.invalid does not resolve.
	if err == nil {
		t.Fatalf("an unreachable database host must fail the walk, got no error")
	}
	msg := err.Error()

	// THE PROOF. None of the rule's signature strings may appear.
	for _, sig := range []string{"names no verifying", "LEVER_DATABASE_URL is", "verify-full"} {
		if strings.Contains(msg, sig) {
			t.Errorf("the -new-key-supplied branch applied the database TLS rule, but its message contains %q — "+
				"D7 and ADR 0013's third limit say it must NOT; if you wired the rule in on purpose, "+
				"update both records in the same commit, got %q", sig, msg)
		}
	}

	// The leak property TestRewrapValidatesTheDatabaseEnvVarsOnTheNewKeySuppliedBranch
	// pins — the error must never echo the database URL or its password, so that
	// test forbids "s3cret" and its own scheme literal — holds on this path too:
	// the URL carries its password in the userinfo, and the URL is the whole of
	// it.
	if strings.Contains(msg, "s3cret") || strings.Contains(msg, "postgres://") {
		t.Errorf("the error must never echo the database URL or its password, got %q", msg)
	}
	if stdout.Len() != 0 {
		t.Errorf("a failure must print NOTHING on stdout, got %q", stdout.String())
	}
}

// TestRewrapRefusesAMissingOldOrNewKey is the table over the absent-key
// states: each error must name the flag AND the env variable, because the
// operator's next step is always "which of the two do I set". The absent,
// empty and whitespace-only states get three DIFFERENT messages, and this
// test is what pins that they stay different.
func TestRewrapRefusesAMissingOldOrNewKey(t *testing.T) {
	validKey := testRewrapNewKey
	tests := []struct {
		name       string
		args       []string
		env        map[string]string
		wantSubstr []string
		wantWhy    string
	}{
		{
			name:       "old key absent everywhere",
			args:       []string{"-new-key", validKey},
			wantSubstr: []string{"-old-key", envRewrapOldKey},
			wantWhy:    "the absent case must name both the flag and the env fallback",
		},
		{
			name: "old key present but empty via env",
			args: []string{"-new-key", validKey},
			env:  map[string]string{envRewrapOldKey: ""},
			// The empty env value gets its OWN message, not the absent one:
			// config.load reads "" as absent, so the operator believes they
			// configured something and have not — the diagnosis is the
			// whole point of keeping the states apart.
			wantSubstr: []string{"empty value", envRewrapOldKey},
			wantWhy:    "the empty message must say the value is empty and that config.load reads it as absent",
		},
		{
			name:       "new key absent and no configured master key",
			args:       []string{"-old-key", validKey},
			wantSubstr: []string{"LEVER_SETTINGS_MASTER_KEY", envRewrapNewKey},
			wantWhy:    "the defaulted branch must name the variable it tried to load AND the override that replaces it",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rewrapSetEnv(t, tc.env)

			var stdout, stderr bytes.Buffer
			err := runRewrapIO(tc.args, &stdout, &stderr)
			if err == nil {
				t.Fatalf("a missing key must be refused, got no error — %s", tc.wantWhy)
			}
			msg := err.Error()
			for _, sub := range tc.wantSubstr {
				if !strings.Contains(msg, sub) {
					t.Errorf("error %q must contain %q — %s", msg, sub, tc.wantWhy)
				}
			}
			if stdout.Len() != 0 {
				t.Errorf("a refusal must print NOTHING on stdout, got %q", stdout.String())
			}
		})
	}
}

// TestRewrapOldKeyThreeStatesStayThreeMessages pins the card's requirement
// that the absent, empty and whitespace-only states of the old key produce
// THREE DIFFERENT messages — collapsing them would cost the operator the
// diagnosis. The whitespace-only state is reachable only through the env var
// (a whitespace flag value decodes to nothing and fails the decode check,
// which is a fourth, distinct failure).
func TestRewrapOldKeyThreeStatesStayThreeMessages(t *testing.T) {
	validKey := testRewrapNewKey
	tests := []struct {
		name    string
		env     map[string]string
		wantSub string
		wantWhy string
	}{
		{
			name:    "absent",
			wantSub: "set -old-key",
			wantWhy: "the absent message tells the operator to SET something",
		},
		{
			name:    "empty",
			env:     map[string]string{envRewrapOldKey: ""},
			wantSub: "empty value",
			wantWhy: "the empty message must say config.load reads it as absent, because that is the surprise the operator is living",
		},
		{
			name:    "whitespace only",
			env:     map[string]string{envRewrapOldKey: "   "},
			wantSub: "blank",
			wantWhy: "the blank message must say the value is whitespace only, because that is a different typo with a different fix",
		},
	}

	messages := make([]string, 0, len(tests))
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rewrapSetEnv(t, tc.env)

			var stdout, stderr bytes.Buffer
			err := runRewrapIO([]string{"-new-key", validKey}, &stdout, &stderr)
			if err == nil {
				t.Fatalf("the %s state must be refused, got no error", tc.name)
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Errorf("error %q must contain %q — %s", err.Error(), tc.wantSub, tc.wantWhy)
			}
			messages = append(messages, err.Error())
		})
	}

	// The three messages must be pairwise distinct: this is the assertion
	// the sub-tests above cannot make alone.
	for i := 0; i < len(messages); i++ {
		for j := i + 1; j < len(messages); j++ {
			if messages[i] == messages[j] {
				t.Errorf("the %q and %q states must produce DIFFERENT messages, both got %q",
					tests[i].name, tests[j].name, messages[i])
			}
		}
	}
}

// TestRewrapValidatesTheDatabaseEnvVarsOnTheNewKeySuppliedBranch pins B1's
// fix: with -new-key supplied, resolveKeys never calls config.Load(), so the
// branch in runRewrapWalk reads LEVER_DATABASE_URL and LEVER_DATABASE_TIMEOUT
// itself — and it must refuse a malformed value with the SAME rules
// config.Load() would have applied (via config.ValidateDatabaseURL and
// config.ParseDatabaseTimeout, the shared single implementations). The
// refusals must name the variable and NEVER echo the URL: a database URL
// carries its password in the userinfo.
//
// A positive limit keeps checkLimit (which runs BEFORE the walk) out of the
// way, and the branch's own validation refuses before openStore is ever
// reached — so these cases need no database, and a refusal that regressed to
// "pass the variable through unchecked" would surface as a connection error
// naming no variable rather than the refusal this test pins.
func TestRewrapValidatesTheDatabaseEnvVarsOnTheNewKeySuppliedBranch(t *testing.T) {
	tests := []struct {
		name       string
		env        map[string]string
		wantSubstr []string
		wantWhy    string
	}{
		{
			name: "a wrong-scheme database URL is refused without echoing it",
			env: map[string]string{
				"LEVER_DATABASE_URL": "mysql://user:s3cret@db.internal/lever",
			},
			wantSubstr: []string{"LEVER_DATABASE_URL", "postgres://", "postgresql://"},
			wantWhy:    "the refusal must name the variable and the accepted schemes",
		},
		{
			name: "a negative database timeout is refused",
			env: map[string]string{
				"LEVER_DATABASE_TIMEOUT": "-1s",
			},
			wantSubstr: []string{"LEVER_DATABASE_TIMEOUT", "negative"},
			wantWhy:    "config.Load() refuses a negative timeout, so the branch must too",
		},
		{
			name: "a sub-millisecond database timeout is refused",
			env: map[string]string{
				"LEVER_DATABASE_TIMEOUT": "500us",
			},
			wantSubstr: []string{"LEVER_DATABASE_TIMEOUT", "1ms"},
			wantWhy:    "the 1ms floor is part of the one implementation, not just the parse",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rewrapSetEnv(t, tc.env)

			var stdout, stderr bytes.Buffer
			err := runRewrapIO([]string{
				"-old-key", testRewrapOldKey,
				"-new-key", testRewrapNewKey,
				"-limit", "10",
			}, &stdout, &stderr)
			if err == nil {
				t.Fatalf("a malformed database variable must be refused, got no error — %s", tc.wantWhy)
			}
			msg := err.Error()
			for _, sub := range tc.wantSubstr {
				if !strings.Contains(msg, sub) {
					t.Errorf("error %q must contain %q — %s", msg, sub, tc.wantWhy)
				}
			}
			// The URL is a secret: its userinfo carries the password, so neither
			// the whole URL nor its password may appear anywhere.
			if strings.Contains(msg, "s3cret") || strings.Contains(msg, "mysql://") {
				t.Errorf("the error must never echo the database URL, got %q", msg)
			}
			if stdout.Len() != 0 {
				t.Errorf("a refusal must print NOTHING on stdout, got %q", stdout.String())
			}
		})
	}
}

// TestRewrapParsesTheNotificationCursor pins the composite cursor's three
// states: a well-formed "user_id/channel" parses into its two halves, an
// empty value means "start of the walk", and every malformed shape is
// refused with a message that names the FLAG and never echoes the value —
// the value is a resume point, and a malformed one must not be repeated back
// into a log or an error where a secret could ride along in it.
func TestRewrapParsesTheNotificationCursor(t *testing.T) {
	if got := formatNotificationCursor("", ""); got != "" {
		t.Errorf("formatNotificationCursor with an empty cursor = %q, want empty", got)
	}
	if got := formatNotificationCursor("user-123", "discord"); got != "user-123/discord" {
		t.Errorf("formatNotificationCursor with a composite cursor = %q, want user-123/discord", got)
	}

	tests := []struct {
		name        string
		value       string
		wantUser    string
		wantChannel string
		wantErr     bool
		wantSubstr  []string
	}{
		{
			name:  "empty means the start of the walk",
			value: "",
		},
		{
			name:     "a well-formed composite parses",
			value:    "user-123/discord",
			wantUser: "user-123", wantChannel: "discord",
		},
		{
			name:     "a channel containing no slash is the only separator",
			value:    "user-123/pushover",
			wantUser: "user-123", wantChannel: "pushover",
		},
		{
			name:       "a slash but no user is refused",
			value:      "/discord",
			wantErr:    true,
			wantSubstr: []string{"-notification-cursor"},
		},
		{
			name:       "a user but no channel is refused",
			value:      "user-123/",
			wantErr:    true,
			wantSubstr: []string{"-notification-cursor"},
		},
		{
			name:       "no separator at all is refused",
			value:      "user-123",
			wantErr:    true,
			wantSubstr: []string{"-notification-cursor"},
		},
		{
			name:       "a second slash is refused rather than silently split",
			value:      "user-123/discord/extra",
			wantErr:    true,
			wantSubstr: []string{"-notification-cursor"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			user, channel, err := parseNotificationCursor(tc.value)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("the malformed cursor %q must be refused", tc.value)
				}
				for _, sub := range tc.wantSubstr {
					if !strings.Contains(err.Error(), sub) {
						t.Errorf("the refusal must name the flag %q, got %q", sub, err.Error())
					}
				}
				// The value itself must never be echoed: it is an operator
				// resume point, and echoing it is how a secret could ride
				// into a log line.
				if tc.value != "" && strings.Contains(err.Error(), tc.value) {
					t.Errorf("the refusal must never echo the cursor value, got %q", err.Error())
				}
				return
			}
			if err != nil {
				t.Fatalf("the cursor %q must parse, got %v", tc.value, err)
			}
			if user != tc.wantUser || channel != tc.wantChannel {
				t.Errorf("expected %q/%q, got %q/%q", tc.wantUser, tc.wantChannel, user, channel)
			}
		})
	}
}

// TestRewrapFlagSetParsesBothCursors pins that the two cursors are INDEPENDENT
// flags: -cursor keeps the settings walk's resume point verbatim, and
// -notification-cursor is the composite one, and neither one's presence
// switches the other walk on or off. The notification walk runs only when
// -notification-credentials is set.
func TestRewrapFlagSetParsesBothCursors(t *testing.T) {
	opts, err := parseRewrapFlags([]string{
		"-cursor", "user-9",
		"-notification-cursor", "user-9/slack",
		"-notification-credentials",
	})
	if err != nil {
		t.Fatalf("the flags must parse: %v", err)
	}
	if opts.cursor != "user-9" {
		t.Errorf("-cursor must keep the settings resume point verbatim, got %q", opts.cursor)
	}
	if opts.notificationCursor != "user-9/slack" {
		t.Errorf("-notification-cursor must hold the composite value, got %q", opts.notificationCursor)
	}
	if !opts.notificationCredentials {
		t.Errorf("-notification-credentials must be recorded on the options")
	}

	// A malformed composite cursor is refused at PARSE time, before any key
	// resolution or store open — the cheapest possible failure, and the one
	// that cannot echo a secret.
	rewrapSetEnv(t, map[string]string{})
	var stdout, stderr bytes.Buffer
	err = runRewrapIO([]string{
		"-old-key", testRewrapOldKey,
		"-new-key", testRewrapNewKey,
		"-notification-cursor", "not-a-composite-cursor",
	}, &stdout, &stderr)
	if err == nil {
		t.Fatalf("a malformed -notification-cursor must be refused, got no error")
	}
	if !strings.Contains(err.Error(), "-notification-cursor") {
		t.Errorf("the refusal must name the flag, got %q", err.Error())
	}
	if strings.Contains(err.Error(), "not-a-composite-cursor") {
		t.Errorf("the refusal must never echo the cursor value, got %q", err.Error())
	}
	if stdout.Len() != 0 {
		t.Errorf("a refusal must print NOTHING on stdout, got %q", stdout.String())
	}
}
