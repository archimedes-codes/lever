package config

import (
	"testing"
	"time"
)

// The claim budget's tests, mirrored to config_load.go's claim registrations the way
// internal/store splits store.go from store_devices.go and store_pairing.go.
//
// Split out of config_test.go in the commit that grew it past 600 lines, which is
// AGENTS.md's rule rather than a preference. fakeEnv stays in config_test.go and is
// shared; nothing here duplicates it.

func TestClaimBudgetZeroDisables(t *testing.T) {
	// Zero is how an operator switches the budget off, so it must be accepted
	// rather than rejected: the design's "zero disables" is unreachable if the
	// loader refuses it. Note that an EMPTY value means the default (the budget
	// is ON at 5/2m), not disabled — loader.field skips "" before it trims.
	tests := []struct {
		name string
		env  map[string]string
	}{
		{"zero burst and zero interval", map[string]string{"LEVER_CLAIM_BURST": "0", "LEVER_CLAIM_INTERVAL": "0s"}},
		{"zero burst spelled without a unit", map[string]string{"LEVER_CLAIM_BURST": "0", "LEVER_CLAIM_INTERVAL": "0"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := load(fakeEnv(tc.env))
			if err != nil {
				t.Fatalf("load() returned an unexpected error: %v", err)
			}
			if cfg.ClaimBurst != 0 {
				t.Errorf("ClaimBurst = %d, want 0 (the budget is disabled)", cfg.ClaimBurst)
			}
			if cfg.ClaimInterval != 0 {
				t.Errorf("ClaimInterval = %v, want 0 (the budget is disabled)", cfg.ClaimInterval)
			}
		})
	}
}

func TestClaimTimeoutZeroIsUnbounded(t *testing.T) {
	// LEVER_CLAIM_TIMEOUT is NOT LEVER_SHUTDOWN_TIMEOUT: a zero there is an
	// error, here it means "no deadline". Both spellings must load, and a
	// negative must not.
	for _, v := range []string{"0", "0s"} {
		cfg, err := load(fakeEnv(map[string]string{"LEVER_CLAIM_TIMEOUT": v}))
		if err != nil {
			t.Fatalf("load() with LEVER_CLAIM_TIMEOUT=%q returned an error: %v", v, err)
		}
		if cfg.ClaimTimeout != 0 {
			t.Errorf("ClaimTimeout = %v with %q, want 0 (unbounded)", cfg.ClaimTimeout, v)
		}
	}
	_, err := load(fakeEnv(map[string]string{"LEVER_CLAIM_TIMEOUT": "-1s"}))
	if err == nil {
		t.Fatal("load() with a negative LEVER_CLAIM_TIMEOUT returned nil error, want one")
	}
}

func TestEmptyClaimVariablesKeepTheDefaults(t *testing.T) {
	// The distinction operators get wrong: "" means "leave the default", so an
	// empty env still has the budget ON. Only an explicit 0 disables it.
	cfg, err := load(fakeEnv(map[string]string{
		"LEVER_CLAIM_BURST":    "",
		"LEVER_CLAIM_INTERVAL": "",
		"LEVER_CLAIM_TIMEOUT":  "",
	}))
	if err != nil {
		t.Fatalf("load() returned an unexpected error: %v", err)
	}
	if cfg.ClaimBurst != 5 || cfg.ClaimInterval != 2*time.Minute || cfg.ClaimTimeout != 5*time.Second {
		t.Errorf("empty claim variables changed the defaults: burst=%d interval=%v timeout=%v",
			cfg.ClaimBurst, cfg.ClaimInterval, cfg.ClaimTimeout)
	}
}

// THE FOUR LEVER_DATABASE_TIMEOUT TESTS THIS FILE USED TO HOLD — the zero-is-
// unbounded pair, the negative rejection, the empty-keeps-the-default case and
// Safe()'s render — moved to config_database_test.go, the file named for the
// database keys. The move was not about length alone: those four are the statement
// bound, and this file's subject is the claim BUDGET. The one row that stays is
// TestClaimTimeoutZeroIsUnbounded above, because LEVER_CLAIM_TIMEOUT is genuinely
// one of the three.
//
// THE CLAIM IS NOT THE DATABASE. The two keys read the same shape — accept zero as
// "unbounded", refuse a negative — and a reader comparing them should know where
// the difference starts: LEVER_DATABASE_TIMEOUT now ALSO refuses a positive
// duration below 1ms, because store renders it as a whole number of milliseconds
// and a sub-millisecond bound would render as "0", which PostgreSQL reads as
// UNBOUNDED. TestClaimTimeoutZeroIsUnbounded above has no such floor and must not
// grow one: ClaimTimeout is a Go context deadline, which carries nanoseconds, so
// 500us there is a real bound and nothing truncates it.

func TestSafeReportsTheClaimBudget(t *testing.T) {
	// The point of putting the budget in Safe() is that an operator can see the
	// effective budget in the startup line (design:279-281). None of the three is
	// a secret, so all three render their value, and Duration.String() is what
	// renders — "2m0s", not "2m".
	cfg, err := load(fakeEnv(map[string]string{
		"LEVER_CLAIM_BURST":    "25",
		"LEVER_CLAIM_INTERVAL": "90s",
		"LEVER_CLAIM_TIMEOUT":  "15s",
	}))
	if err != nil {
		t.Fatalf("load() returned an unexpected error: %v", err)
	}
	safe := cfg.Safe()
	for key, want := range map[string]string{
		"LEVER_CLAIM_BURST":    "25",
		"LEVER_CLAIM_INTERVAL": "1m30s",
		"LEVER_CLAIM_TIMEOUT":  "15s",
	} {
		if safe[key] != want {
			t.Errorf("Safe()[%q] = %q, want %q", key, safe[key], want)
		}
	}
}
