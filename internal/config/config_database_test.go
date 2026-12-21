// LEVER_DATABASE_TIMEOUT's tests: the statement bound, the keys that gate it, and
// the floor that keeps a typed bound from rendering as none.
//
// WHY A NEW FILE RATHER THAN MORE ROWS IN config_claim_test.go: that file's
// subject is the claim BUDGET — burst, interval, timeout, Safe()'s render of the
// three — and it holds two database-timeout rows today only because the key was
// pinned somewhere. Its own header says the file exists so each key family's pins
// are findable by anyone looking for that key, and the same rule AGENTS.md's
// file-size note is really about applies: a file that holds four subjects is
// four files with one name. config_test.go's TestLoadDefaults and
// TestLoadReadsEveryVariable keep the DATABASE_TIMEOUT rows those two functions
// own, and nothing here duplicates them. TestLoadReadsEveryVariable is now the
// non-SMTP acceptance table: SMTP variables have their own table in
// config_smtp_test.go (TestLoadReadsSMTPVariables).
//
// The database keys are two, and they are one subject because one GATES THE OTHER:
// LEVER_DATABASE_URL decides whether there is a pool at all, and
// LEVER_DATABASE_TIMEOUT is the bound written into it. That pairing is what
// TestTheDatabaseURLGateDecidesWhetherTheStatementBoundMeansAnything asserts.
//
// fakeEnv stays in config_test.go and is shared; nothing here duplicates it.

package config

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// TestDatabaseTimeoutZeroIsUnbounded is the value the floor above deliberately
// leaves alone, and the reason it is a floor rather than a `d <= 0` refusal.
//
// LEVER_DATABASE_TIMEOUT is NOT LEVER_SHUTDOWN_TIMEOUT: a zero there is an error,
// here it means "set no statement_timeout", which leaves lever exactly where
// PostgreSQL's own unbounded default puts it. Both spellings must load, and a
// negative must not. A LITERAL zero is the only value that means that — anything
// positive is a bound the operator asked for, which is what TestDatabaseTimeout-
// RefusesASubMillisecondBound is about.
func TestDatabaseTimeoutZeroIsUnbounded(t *testing.T) {
	for _, v := range []string{"0", "0s"} {
		cfg, err := load(fakeEnv(map[string]string{"LEVER_DATABASE_TIMEOUT": v}))
		if err != nil {
			t.Fatalf("load() with LEVER_DATABASE_TIMEOUT=%q returned an error: %v", v, err)
		}
		if cfg.DatabaseTimeout != 0 {
			t.Errorf("DatabaseTimeout = %v with %q, want 0 (unbounded)", cfg.DatabaseTimeout, v)
		}
	}
}

func TestDatabaseTimeoutRejectsNegative(t *testing.T) {
	// The other half of the pin, and the half the acceptance criterion names on
	// its own: a negative duration must not load, and the message must name the
	// variable so an operator can fix it without reading the source. "hourly" is
	// here for the same reason TestLoadErrors pins "5000" against the claim
	// timeout — it is the spelling that looks like a duration and is not one.
	_, err := load(fakeEnv(map[string]string{"LEVER_DATABASE_TIMEOUT": "-1s"}))
	if err == nil {
		t.Fatal("load() with a negative LEVER_DATABASE_TIMEOUT returned nil error, want one")
	}
	var cfgErr *Error
	if !errors.As(err, &cfgErr) {
		t.Fatalf("load() error %v is not a *config.Error", err)
	}
	if cfgErr.Key != keyDatabaseTimeout {
		t.Errorf("Error.Key = %q, want %q", cfgErr.Key, keyDatabaseTimeout)
	}
	if !strings.Contains(err.Error(), "must not be negative") {
		t.Errorf("error %q does not state the rule", err.Error())
	}

	if _, err := load(fakeEnv(map[string]string{"LEVER_DATABASE_TIMEOUT": "hourly"})); err == nil {
		t.Fatal("load() with LEVER_DATABASE_TIMEOUT=hourly returned nil error, want one")
	} else if !strings.Contains(err.Error(), keyDatabaseTimeout) {
		t.Errorf("error %q does not name the offending variable", err.Error())
	}
}

func TestEmptyDatabaseVariableKeepsTheDefault(t *testing.T) {
	// "" means "leave the default", so an empty env still has the 5s bound on
	// every statement. Only an explicit 0 lifts it — the same distinction the
	// claim budget's empty-value test pins.
	cfg, err := load(fakeEnv(map[string]string{"LEVER_DATABASE_TIMEOUT": ""}))
	if err != nil {
		t.Fatalf("load() returned an unexpected error: %v", err)
	}
	if cfg.DatabaseTimeout != 5*time.Second {
		t.Errorf("DatabaseTimeout = %v with an empty variable, want the default %v",
			cfg.DatabaseTimeout, 5*time.Second)
	}
}

func TestSafeReportsTheDatabaseTimeout(t *testing.T) {
	// Safe() is what the boot log line prints, so the bound has to be visible on
	// it: an operator who set LEVER_DATABASE_TIMEOUT=30s and wonders why nothing
	// is cut off at 5s has to be able to see the effective value in one line.
	//
	// This is also the line the sub-millisecond floor is defending: a value that
	// renders as "0" downstream would be reported here as "500us", so the boot line
	// would assert a bound the pool does not have. Refusing at the boundary is what
	// keeps this render honest.
	cfg, err := load(fakeEnv(map[string]string{"LEVER_DATABASE_TIMEOUT": "30s"}))
	if err != nil {
		t.Fatalf("load() returned an unexpected error: %v", err)
	}
	if got := cfg.Safe()[keyDatabaseTimeout]; got != "30s" {
		t.Errorf("Safe()[%q] = %q, want %q", keyDatabaseTimeout, got, "30s")
	}
}

// TestDatabaseTimeoutRefusesASubMillisecondBound is the floor, and it exists
// because the floor has to be a REFUSAL rather than a clamp.
//
// THE MECHANISM, end to end. store.applyStatementTimeout renders the duration with
// time.Duration.Milliseconds, because that is the unit PostgreSQL's
// statement_timeout takes as a bare number — and Milliseconds TRUNCATES. So
// 500us renders as "0", and PostgreSQL reads statement_timeout = 0 as UNBOUNDED.
// The operator who typed a bound gets no bound, and config.Safe() reports
// "LEVER_DATABASE_TIMEOUT": "500us" on the boot line as though it were set, which
// is worse than no line at all: the one place to look says the bound is there.
//
// The only value that genuinely means "unbounded" is a literal zero, so the
// boundary accepts zero and refuses everything below 1ms above it.
func TestDatabaseTimeoutRefusesASubMillisecondBound(t *testing.T) {
	tests := []struct {
		name  string
		value string
	}{
		// The two the review measured, and they bracket the boundary: 999us is the
		// largest value that still truncates, 1ms is the smallest it does not.
		{"half a millisecond", "500us"},
		{"a microsecond", "1us"},
		{"the largest value that still truncates", "999us"},
		// Sub-nanosecond is the degenerate spelling of the same fact: it is greater
		// than zero, so it passes a `d < 0` refusal, and it truncates to nothing.
		{"a sub-nanosecond value", "1ns"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := load(fakeEnv(map[string]string{"LEVER_DATABASE_TIMEOUT": tc.value}))
			if err == nil {
				t.Fatalf("load() with LEVER_DATABASE_TIMEOUT=%q returned nil error, want a refusal: "+
					"a positive duration below 1ms renders as \"0\", which PostgreSQL reads as "+
					"UNBOUNDED, so the operator's bound is silently not applied", tc.value)
			}
			// The message has to say WHY, not just "must be greater": an operator who
			// typed 500us needs to learn that the unit is milliseconds and that the
			// value they typed became a no-op, or the natural reading of a refusal
			// about a floor is that the floor is arbitrary.
			if !strings.Contains(err.Error(), "1ms") {
				t.Errorf("load() with %q said %q, want it to name the 1ms floor", tc.value, err)
			}
			if !strings.Contains(err.Error(), "unbounded") {
				t.Errorf("load() with %q said %q, want it to say the sub-millisecond value would "+
					"read as unbounded", tc.value, err)
			}
			if !strings.Contains(err.Error(), keyDatabaseTimeout) {
				t.Errorf("load() with %q said %q, want it to name the offending variable", tc.value, err)
			}
		})
	}

	// THE OTHER SIDE OF THE FLOOR, because a floor that also rejects its own edge is
	// a bug in the other direction. 1ms is the smallest bound that renders as "1",
	// which is a real (if useless) bound, so it is accepted — and so is anything
	// above it, including the default.
	for _, v := range []string{"1ms", "2ms", "5s", "30s"} {
		cfg, err := load(fakeEnv(map[string]string{"LEVER_DATABASE_TIMEOUT": v}))
		if err != nil {
			t.Fatalf("load() with LEVER_DATABASE_TIMEOUT=%q returned an error, want it accepted: %v", v, err)
		}
		if cfg.DatabaseTimeout <= 0 {
			t.Errorf("DatabaseTimeout = %v with %q, want a positive bound", cfg.DatabaseTimeout, v)
		}
		if got := cfg.DatabaseTimeout.Milliseconds(); got < 1 {
			t.Errorf("LEVER_DATABASE_TIMEOUT=%q resolved to %dms, want at least 1ms: that is the "+
				"whole point of the floor", v, got)
		}
	}
}

// TestTheDatabaseURLGateDecidesWhetherTheStatementBoundMeansAnything is the one
// cross-field fact about these two keys, and it is the reason the floor above is
// worth a validator rather than a comment.
//
// LEVER_DATABASE_URL is the gate: store.Open builds a *store.Disabled when it is
// unset, and there is no pool for statement_timeout to be written into. So
// LEVER_DATABASE_TIMEOUT is inert without it — and a sub-millisecond bound that
// renders as 0 is not merely inert, it is the opposite of what it says while the
// URL IS set.
//
// This pins the gate from the config side. The other half — that openPool writes
// the value into the config every pooled connection is created from — is pinned by
// internal/store's TestOpenPoolAppliesTheStatementTimeout.
func TestTheDatabaseURLGateDecidesWhetherTheStatementBoundMeansAnything(t *testing.T) {
	// The bound survives parsing with no URL set. It is INERT rather than rejected:
	// config is a leaf that knows nothing about pools, and store.Open is what turns
	// "no URL" into "no pool" — so an operator who set a bound and forgot the URL
	// gets a boot that works and a bound that does nothing, which is what
	// Safe()'s boot line is for.
	cfg, err := load(fakeEnv(map[string]string{"LEVER_DATABASE_TIMEOUT": "30s"}))
	if err != nil {
		t.Fatalf("load() with only LEVER_DATABASE_TIMEOUT set returned an error: %v", err)
	}
	if cfg.DatabaseConfigured() {
		t.Error("DatabaseConfigured() = true with no LEVER_DATABASE_URL, want false")
	}
	if cfg.DatabaseTimeout != 30*time.Second {
		t.Errorf("DatabaseTimeout = %v, want the typed 30s: the bound is parsed either way",
			cfg.DatabaseTimeout)
	}
	if got := cfg.Safe()[keyDatabaseTimeout]; got != "30s" {
		t.Errorf("Safe()[%q] = %q, want %q: the boot line has to show the bound that is NOT "+
			"being applied, or an operator cannot see why nothing is cut off", keyDatabaseTimeout, got, "30s")
	}

	// And with the URL set, the same bound is the one that reaches the pool.
	cfg2, err := load(fakeEnv(map[string]string{
		"LEVER_DATABASE_URL":     "postgres://u:p@127.0.0.1:1/lever?sslmode=disable&connect_timeout=1",
		"LEVER_DATABASE_TIMEOUT": "30s",
	}))
	if err != nil {
		t.Fatalf("load() with both database variables set returned an error: %v", err)
	}
	if !cfg2.DatabaseConfigured() {
		t.Error("DatabaseConfigured() = false with LEVER_DATABASE_URL set, want true")
	}
	if cfg2.DatabaseTimeout != cfg.DatabaseTimeout {
		t.Errorf("DatabaseTimeout = %v with a URL set and %v without, want the same value: the URL "+
			"gates whether the bound is APPLIED, not whether it is parsed",
			cfg2.DatabaseTimeout, cfg.DatabaseTimeout)
	}
}

// TestValidateDatabaseURLRefusesAWrongSchemeWithoutEchoingTheValue pins the
// exported scheme rule `lever rewrap`'s -new-key-supplied branch shares with
// this package's load(). The URL is a secret — its userinfo carries the
// password — so the refusal must name the SHAPE and never the string, in both
// the load() path and the shared validator itself.
func TestValidateDatabaseURLRefusesAWrongSchemeWithoutEchoingTheValue(t *testing.T) {
	const bad = "mysql://user:s3cret@db.internal/lever"

	// The shared validator: shape named, value never echoed.
	err := ValidateDatabaseURL(bad)
	if err == nil {
		t.Fatalf("ValidateDatabaseURL(%q) returned nil, want a scheme refusal", bad)
	}
	if !strings.Contains(err.Error(), "postgres://") || !strings.Contains(err.Error(), "postgresql://") {
		t.Errorf("ValidateDatabaseURL(%q) said %q, want the accepted schemes named", bad, err)
	}
	if strings.Contains(err.Error(), "s3cret") || strings.Contains(err.Error(), bad) {
		t.Errorf("ValidateDatabaseURL(%q) said %q, want the value (password in userinfo) never echoed", bad, err)
	}

	// And the load() path that calls it: the typed *Error must carry no Value,
	// or Error() would render it as "(got %q)".
	_, loadErr := load(fakeEnv(map[string]string{"LEVER_DATABASE_URL": bad}))
	if loadErr == nil {
		t.Fatalf("load() with a mysql:// LEVER_DATABASE_URL returned nil error, want a refusal")
	}
	if strings.Contains(loadErr.Error(), "s3cret") || strings.Contains(loadErr.Error(), bad) {
		t.Errorf("load() with a bad scheme said %q, want the value never echoed", loadErr)
	}
}

// TestParseDatabaseTimeoutIsTheOneImplementation pins the shared timeout rule
// directly: literal zero is unbounded, a positive bound parses, and negative
// and sub-millisecond values are refused — the same decisions the load()
// tests above assert, on the function `lever rewrap` calls.
func TestParseDatabaseTimeoutIsTheOneImplementation(t *testing.T) {
	d, err := ParseDatabaseTimeout("0s")
	if err != nil || d != 0 {
		t.Errorf("ParseDatabaseTimeout(\"0s\") = (%v, %v), want (0, nil): zero means unbounded", d, err)
	}
	d, err = ParseDatabaseTimeout("30s")
	if err != nil || d != 30*time.Second {
		t.Errorf("ParseDatabaseTimeout(\"30s\") = (%v, %v), want (30s, nil)", d, err)
	}
	for _, v := range []string{"-1s", "500us"} {
		if _, err := ParseDatabaseTimeout(v); err == nil {
			t.Errorf("ParseDatabaseTimeout(%q) returned nil, want a refusal: negative or "+
				"sub-millisecond truncates to unbounded", v)
		}
	}
}
