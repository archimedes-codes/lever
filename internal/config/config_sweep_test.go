package config

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// LEVER_PAIRING_SWEEP_INTERVAL's pins.
//
// WHY A NEW FILE RATHER THAN A ROW IN config_oidc_test.go: those pins belong to
// the front door — the six keys that card added — and a pairing-sweep row buried
// in that file would be unfindable by anyone looking for the sweep. config_test.go
// and config_oidc_test.go are both near AGENTS.md's tripwire, so the key gets its
// own file rather than a longer one; fakeEnv stays in config_test.go and is shared,
// and nothing here duplicates it.
//
// The shape mirrors config_oidc_test.go: a default pin, a read-a-value test, a
// rejection table, a Safe() render and the empty-value-keeps-the-default case.

func TestLoadDefaultsForThePairingSweep(t *testing.T) {
	// THE BOOTS-WITH-NOTHING-CONFIGURED PROPERTY again, for this key: an empty
	// environment must load cleanly and leave the sweep ON. It is on by default
	// rather than off because pairing_codes has no other bound — every code ever
	// minted is in that table forever unless something deletes it.
	cfg, err := load(fakeEnv(map[string]string{}))
	if err != nil {
		t.Fatalf("load() with an empty environment returned an error: %v", err)
	}

	// A DAY, not the session sweeper's hour. auth.PairingCodeTTL is 10 minutes, so
	// an hourly sweep deletes rows an hourly-minted deployment never has; daily
	// keeps the table bounded without a query per hour on a small control plane.
	// If this ever changes to time.Hour, the reason is a measurement, not a habit.
	if cfg.PairingSweepInterval != 24*time.Hour {
		t.Errorf("PairingSweepInterval = %v, want the default 24h", cfg.PairingSweepInterval)
	}
}

func TestLoadReadsThePairingSweepInterval(t *testing.T) {
	cfg, err := load(fakeEnv(map[string]string{"LEVER_PAIRING_SWEEP_INTERVAL": "6h"}))
	if err != nil {
		t.Fatalf("load() returned an unexpected error: %v", err)
	}
	if cfg.PairingSweepInterval != 6*time.Hour {
		t.Errorf("PairingSweepInterval = %v, want 6h", cfg.PairingSweepInterval)
	}

	// The key is INDEPENDENT of the session sweep's: one table's cadence must not
	// move the other's, or an operator tuning the session sweeper would silently
	// change when pairing codes are deleted.
	cfg2, err := load(fakeEnv(map[string]string{"LEVER_PAIRING_SWEEP_INTERVAL": "6h"}))
	if err != nil {
		t.Fatalf("load() returned an unexpected error: %v", err)
	}
	if cfg2.SessionSweepInterval != time.Hour {
		t.Errorf("SessionSweepInterval = %v after setting only the pairing key, want the "+
			"unrelated default 1h: the two sweeps are independent knobs", cfg2.SessionSweepInterval)
	}
}

// TestPairingSweepIntervalMustBePositive is the rejection table, and the row that
// matters is zero.
//
// ZERO IS REJECTED, and the reason is not tidiness: a sweep interval of zero means
// the sweep never runs, which leaves every expired pairing code in the table
// forever — the defect this key exists to close. That is the opposite of
// LEVER_DATABASE_TIMEOUT, whose parser accepts 0 because zero there means
// "unbounded statement", which is PostgreSQL's own default. It is also the
// opposite of LEVER_CLAIM_INTERVAL, where 0 is how an operator switches the budget
// off. Three durations in this package, three different answers to zero, and each
// one is right for its own key.
func TestPairingSweepIntervalMustBePositive(t *testing.T) {
	tests := []struct {
		name  string
		value string
	}{
		{"zero", "0"},
		{"zero spelled with a unit", "0s"},
		{"negative", "-5m"},
		{"not a duration", "hourly"},
		{"blank-ish word", "never"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := load(fakeEnv(map[string]string{"LEVER_PAIRING_SWEEP_INTERVAL": tc.value}))
			if err == nil {
				t.Fatalf("load() with LEVER_PAIRING_SWEEP_INTERVAL=%q returned nil error, want one",
					tc.value)
			}
			// The failure names the variable, which is what an operator needs: this
			// is the typed *Error contract, not a string comparison.
			var cfgErr *Error
			if !errors.As(err, &cfgErr) {
				t.Fatalf("load() returned %T (%v), want a *Error naming the variable", err, err)
			}
			if cfgErr.Key != keyPairingSweepInterval {
				t.Errorf("the error names %q, want %q", cfgErr.Key, keyPairingSweepInterval)
			}
			if !strings.Contains(cfgErr.Error(), keyPairingSweepInterval) {
				t.Errorf("the rendered error does not name the variable: %v", err)
			}
		})
	}
}

func TestSafeRendersThePairingSweepInterval(t *testing.T) {
	// logStartup prints Safe() at Info on every boot, so a deployment's sweep
	// cadence has to be readable there — this is the line an operator pastes into
	// an incident thread, and "how often does the table get pruned" belongs in it.
	//
	// The rendered value is time.Duration's String() output, "12h0m0s" rather than
	// "12h", which is exactly how the front door's own two durations render (see
	// TestSafeRendersTheFrontDoorKeys). Safe() is a startup record, not a config
	// file an operator feeds back in.
	cfg, err := load(fakeEnv(map[string]string{"LEVER_PAIRING_SWEEP_INTERVAL": "12h"}))
	if err != nil {
		t.Fatalf("load() returned an unexpected error: %v", err)
	}

	safe := cfg.Safe()
	got, ok := safe["LEVER_PAIRING_SWEEP_INTERVAL"]
	if !ok {
		t.Fatal("Safe() dropped LEVER_PAIRING_SWEEP_INTERVAL, so the startup line cannot show it")
	}
	if got != "12h0m0s" {
		t.Errorf("Safe()[LEVER_PAIRING_SWEEP_INTERVAL] = %q, want %q", got, "12h0m0s")
	}

	// And the default renders the same way an empty environment reads.
	def, err := load(fakeEnv(map[string]string{}))
	if err != nil {
		t.Fatalf("load() returned an unexpected error: %v", err)
	}
	if got := def.Safe()["LEVER_PAIRING_SWEEP_INTERVAL"]; got != "24h0m0s" {
		t.Errorf("Safe()[LEVER_PAIRING_SWEEP_INTERVAL] = %q with an empty environment, want %q", got, "24h0m0s")
	}
}

func TestEmptyPairingSweepIntervalKeepsTheDefault(t *testing.T) {
	// loader.field skips "" before it trims, so a blank line in a systemd
	// EnvironmentFile leaves the default rather than reading as "never sweep".
	// Zero is rejected above; an EMPTY value is not a zero, and the distinction is
	// the difference between a typo'd EnvironmentFile and a control plane that
	// stops pruning its tables.
	cfg, err := load(fakeEnv(map[string]string{"LEVER_PAIRING_SWEEP_INTERVAL": ""}))
	if err != nil {
		t.Fatalf("load() returned an unexpected error: %v", err)
	}
	if cfg.PairingSweepInterval != 24*time.Hour {
		t.Errorf("PairingSweepInterval = %v with an empty value, want the default 24h",
			cfg.PairingSweepInterval)
	}
}
