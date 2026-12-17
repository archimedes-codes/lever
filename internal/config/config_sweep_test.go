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

// LEVER_PRESENCE_TTL's pins, and the two PRESENCE keys' in full.
//
// WHY A NEW FILE, which is this file's own stated ground rather than a new one: these
// two keys belong to the control session, and burying them in config_sweep_test.go --
// the pairing-sweep pins -- or in config_test.go would make them unfindable by anyone
// looking for "what does presence read". config_control_test.go holds the two CONTROL
// keys; fakeEnv stays in config_test.go and is shared, and nothing here duplicates it.
//
// The shape mirrors config_sweep_test.go: a default pin, a read-a-value test per key, a
// must-be-positive rejection table, a Safe() render and the empty-value-keeps-the-default
// case.
//
// THE 45s IS THE PIN THAT MATTERS, and the assertion below says why in as many words as
// the code can afford: it is 1.5x the 30s beat, which is MQTT's keepalive rule, and the
// pair has to move together. A future "optimisation" that sets the TTL to the beat
// evicts a healthy Target on one missed beat and reads as a flapping presence list.
func TestLoadDefaultsForPresence(t *testing.T) {
	// THE BOOTS-WITH-NOTHING-CONFIGURED PROPERTY again, for both keys: an empty
	// environment must load cleanly and leave presence ON.
	cfg, err := load(fakeEnv(map[string]string{}))
	if err != nil {
		t.Fatalf("load() with an empty environment returned an error: %v", err)
	}

	// 45s, NOT the 30s beat. The Target beats every 30s, and a lease that lives exactly
	// one beat dies on the first one the network loses. MQTT's rule is 1.5x the
	// keepalive, so 30s x 1.5 = 45s: one missed beat survives and the second still
	// evicts inside 45s.
	if cfg.PresenceTTL != 45*time.Second {
		t.Errorf("PresenceTTL = %v, want the default 45s (1.5x the 30s beat)", cfg.PresenceTTL)
	}

	// 15s, which happens to be the half of the default TTL -- the figure internal/presence
	// used to derive for itself -- but it is a DEFAULT OF THIS KEY and not a derived one.
	// cmd/lever's sweeper loop drives the exported (*Memory).Sweep at this value, so the
	// two knobs are independent and setting either leaves the other alone; see
	// Config.PresenceSweepInterval.
	if cfg.PresenceSweepInterval != 15*time.Second {
		t.Errorf("PresenceSweepInterval = %v, want the default 15s", cfg.PresenceSweepInterval)
	}
}

func TestLoadReadsThePresenceTTL(t *testing.T) {
	cfg, err := load(fakeEnv(map[string]string{"LEVER_PRESENCE_TTL": "2m"}))
	if err != nil {
		t.Fatalf("load() returned an unexpected error: %v", err)
	}
	if cfg.PresenceTTL != 2*time.Minute {
		t.Errorf("PresenceTTL = %v, want 2m", cfg.PresenceTTL)
	}

	// The two presence keys are INDEPENDENT: turning the TTL up must not move the
	// sweep's cadence, or an operator lengthening a lease would silently change how
	// often the registry is pruned.
	if cfg.PresenceSweepInterval != 15*time.Second {
		t.Errorf("PresenceSweepInterval = %v after setting only the TTL, want the unrelated "+
			"default 15s: the two presence knobs are independent", cfg.PresenceSweepInterval)
	}

	// And NEITHER is the session sweeper's, which is the pair this file already pins:
	// one registry's cadence must not move a table's.
	if cfg.SessionSweepInterval != time.Hour {
		t.Errorf("SessionSweepInterval = %v after setting only the presence keys, want the "+
			"unrelated default 1h", cfg.SessionSweepInterval)
	}
}

func TestLoadReadsThePresenceSweepInterval(t *testing.T) {
	cfg, err := load(fakeEnv(map[string]string{"LEVER_PRESENCE_SWEEP_INTERVAL": "1m"}))
	if err != nil {
		t.Fatalf("load() returned an unexpected error: %v", err)
	}
	if cfg.PresenceSweepInterval != time.Minute {
		t.Errorf("PresenceSweepInterval = %v, want 1m", cfg.PresenceSweepInterval)
	}

	// Setting the sweep does not move the TTL, and the independence is the point rather
	// than an accident of two fields: cmd/lever reads this key as the registry's sweep
	// period and the TTL as the lease lifetime, and an operator who sets only this key
	// must not find their lease lifetime changed with it. (It used to matter more: the
	// package derived its sweep period FROM the TTL, so the two were one number wearing
	// two names.)
	if cfg.PresenceTTL != 45*time.Second {
		t.Errorf("PresenceTTL = %v after setting only the sweep key, want the default 45s",
			cfg.PresenceTTL)
	}
}

// TestPresenceTTLAndSweepIntervalMustBePositive is the rejection table for both
// presence durations, and the row that matters is zero in each.
//
// A ZERO TTL IS REJECTED, and the reading it would get is the opposite of "off":
// presence.Registry.Beat computes ExpiresAt from the TTL it is handed, so zero is a
// lease that has already expired and `GET /v1/control/targets` answers an empty set
// with a Target connected. A ZERO SWEEP IS REJECTED for the pairing sweeper's reason:
// a registry that never sweeps does not fail closed, it fails STALE, reporting as
// online Targets that stopped beating months ago. Neither is the LEVER_CLAIM_INTERVAL
// reading (zero disables a budget) nor LEVER_DATABASE_TIMEOUT's (zero means
// unbounded).
func TestPresenceTTLAndSweepIntervalMustBePositive(t *testing.T) {
	for _, key := range []string{keyPresenceTTL, keyPresenceSweepInterval} {
		t.Run(key, func(t *testing.T) {
			tests := []struct {
				name  string
				value string
			}{
				{"zero", "0"},
				{"zero spelled with a unit", "0s"},
				{"negative", "-45s"},
				{"not a duration", "often"},
				{"blank-ish word", "forever"},
			}
			for _, tc := range tests {
				t.Run(tc.name, func(t *testing.T) {
					_, err := load(fakeEnv(map[string]string{key: tc.value}))
					if err == nil {
						t.Fatalf("load() with %s=%q returned nil error, want one", key, tc.value)
					}
					// The failure names the variable, which is what an operator needs:
					// this is the typed *Error contract, not a string comparison.
					var cfgErr *Error
					if !errors.As(err, &cfgErr) {
						t.Fatalf("load() returned %T (%v), want a *Error naming the variable", err, err)
					}
					if cfgErr.Key != key {
						t.Errorf("the error names %q, want %q", cfgErr.Key, key)
					}
					if !strings.Contains(cfgErr.Error(), key) {
						t.Errorf("the rendered error does not name the variable: %v", err)
					}
				})
			}
		})
	}
}

func TestSafeRendersThePresenceKeys(t *testing.T) {
	// logStartup prints Safe() at Info on every boot, so both presence numbers belong
	// there: "why is a Target showing offline" is answered by the TTL, and "how often
	// does the registry get pruned" by the sweep. A duration must never be masked in
	// the redacted dump -- neither is a secret, and masking one would cost the only
	// line an operator can paste into an incident thread.
	cfg, err := load(fakeEnv(map[string]string{
		"LEVER_PRESENCE_TTL":            "90s",
		"LEVER_PRESENCE_SWEEP_INTERVAL": "45s",
	}))
	if err != nil {
		t.Fatalf("load() returned an unexpected error: %v", err)
	}

	safe := cfg.Safe()
	if got := safe["LEVER_PRESENCE_TTL"]; got != "1m30s" {
		t.Errorf("Safe()[LEVER_PRESENCE_TTL] = %q, want %q", got, "1m30s")
	}
	if got := safe["LEVER_PRESENCE_SWEEP_INTERVAL"]; got != "45s" {
		t.Errorf("Safe()[LEVER_PRESENCE_SWEEP_INTERVAL] = %q, want %q", got, "45s")
	}

	// And the defaults render the same way an empty environment reads.
	def, err := load(fakeEnv(map[string]string{}))
	if err != nil {
		t.Fatalf("load() returned an unexpected error: %v", err)
	}
	if got := def.Safe()["LEVER_PRESENCE_TTL"]; got != "45s" {
		t.Errorf("Safe()[LEVER_PRESENCE_TTL] = %q with an empty environment, want %q", got, "45s")
	}
	if got := def.Safe()["LEVER_PRESENCE_SWEEP_INTERVAL"]; got != "15s" {
		t.Errorf("Safe()[LEVER_PRESENCE_SWEEP_INTERVAL] = %q with an empty environment, want %q",
			got, "15s")
	}
}

// THE STORAGE TRIPWIRE'S KNOB, and it gets a FILE OF ITS OWN's worth of shape inside this
// one rather than a row in the pairing table.
//
// WHY IT SITS IN config_sweep_test.go AND NOT IN config_control_test.go: the file's stated
// ground is the sweep, and this key IS a sweep — the third of the tree's four table-and-
// registry sweeps — even though its subject is a catalog read rather than a row deletion.
// fakeEnv stays in config_test.go and is shared, and nothing here duplicates it.
//
// THE SHAPE MIRRORS the pairing pins above: a default pin, a read-a-value test, a rejection
// table, a Safe() render and the empty-value-keeps-the-default case.
//
// THE DEFAULT IS 1h AND THE REASON IS ARITHMETIC ON THIS FILE'S OWN DEFAULTS: the two TABLE
// sweeps are 1h (SessionSweepInterval) and 24h (PairingSweepInterval), and the two in-memory
// ones are 15s and 5s. A table's byte count moves over hours, so the probe does too.
func TestLoadDefaultsForTheStorageStat(t *testing.T) {
	// THE BOOTS-WITH-NOTHING-CONFIGURED PROPERTY again, for this key: an empty environment
	// must load cleanly and leave the probe ON. It is on by default rather than off because
	// the line it writes is the only place an operator sees the table's size — nothing
	// scrapes it — and a default-off knob is a knob nobody's table is ever measured by.
	cfg, err := load(fakeEnv(map[string]string{}))
	if err != nil {
		t.Fatalf("load() with an empty environment returned an error: %v", err)
	}
	if cfg.StorageStatInterval != 1*time.Hour {
		t.Errorf("StorageStatInterval = %v, want the default 1h", cfg.StorageStatInterval)
	}
}

func TestLoadReadsTheStorageStatInterval(t *testing.T) {
	cfg, err := load(fakeEnv(map[string]string{"LEVER_STORAGE_STAT_INTERVAL": "15m"}))
	if err != nil {
		t.Fatalf("load() returned an unexpected error: %v", err)
	}
	if cfg.StorageStatInterval != 15*time.Minute {
		t.Errorf("StorageStatInterval = %v, want 15m", cfg.StorageStatInterval)
	}

	// THE KEY IS INDEPENDENT of the other three sweeps, and the pair asserted is the
	// session one because it is the neighbour: an operator tuning how often expired
	// sessions are deleted must not silently change how often the table is measured.
	if cfg.SessionSweepInterval != time.Hour {
		t.Errorf("SessionSweepInterval = %v after setting only the storage key, want the "+
			"unrelated default 1h: the sweeps are independent knobs", cfg.SessionSweepInterval)
	}
	if cfg.PresenceSweepInterval != 15*time.Second {
		t.Errorf("PresenceSweepInterval = %v after setting only the storage key, want the "+
			"unrelated default 15s", cfg.PresenceSweepInterval)
	}
}

// TestStorageStatIntervalMustBePositive is the rejection table, and the row that matters
// is zero — for the sweep reason rather than the budget one. Zero here means the table is
// NEVER measured, which is what an operator who set the key did not want; it is not "off",
// because there is no limit to disable the way a zero ClaimBurst is.
func TestStorageStatIntervalMustBePositive(t *testing.T) {
	tests := []struct {
		name  string
		value string
	}{
		{"zero", "0"},
		{"zero spelled with a unit", "0s"},
		{"negative", "-1h"},
		{"not a duration", "hourly"},
		{"blank-ish word", "never"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := load(fakeEnv(map[string]string{"LEVER_STORAGE_STAT_INTERVAL": tc.value}))
			if err == nil {
				t.Fatalf("load() with LEVER_STORAGE_STAT_INTERVAL=%q returned nil error, want one",
					tc.value)
			}
			// The failure names the variable, which is what an operator needs: this is
			// the typed *Error contract, not a string comparison.
			var cfgErr *Error
			if !errors.As(err, &cfgErr) {
				t.Fatalf("load() returned %T (%v), want a *Error naming the variable", err, err)
			}
			if cfgErr.Key != keyStorageStatInterval {
				t.Errorf("the error names %q, want %q", cfgErr.Key, keyStorageStatInterval)
			}
			if !strings.Contains(cfgErr.Error(), keyStorageStatInterval) {
				t.Errorf("the rendered error does not name the variable: %v", err)
			}
		})
	}
}

func TestSafeRendersTheStorageStatInterval(t *testing.T) {
	// logStartup prints Safe() at Info on every boot, and this is the ONLY line that says
	// how often the storage record is written — the record itself is a log line nothing
	// scrapes, so the period is the whole of what an operator can read about the cadence.
	cfg, err := load(fakeEnv(map[string]string{"LEVER_STORAGE_STAT_INTERVAL": "12h"}))
	if err != nil {
		t.Fatalf("load() returned an unexpected error: %v", err)
	}

	safe := cfg.Safe()
	got, ok := safe["LEVER_STORAGE_STAT_INTERVAL"]
	if !ok {
		t.Fatal("Safe() dropped LEVER_STORAGE_STAT_INTERVAL, so the startup line cannot show it")
	}
	if got != "12h0m0s" {
		t.Errorf("Safe()[LEVER_STORAGE_STAT_INTERVAL] = %q, want %q", got, "12h0m0s")
	}

	// And the default renders the same way an empty environment reads.
	def, err := load(fakeEnv(map[string]string{}))
	if err != nil {
		t.Fatalf("load() returned an unexpected error: %v", err)
	}
	if got := def.Safe()["LEVER_STORAGE_STAT_INTERVAL"]; got != "1h0m0s" {
		t.Errorf("Safe()[LEVER_STORAGE_STAT_INTERVAL] = %q with an empty environment, want %q",
			got, "1h0m0s")
	}
}

func TestEmptyStorageStatIntervalKeepsTheDefault(t *testing.T) {
	// loader.field skips "" before it trims, so a blank line in a systemd
	// EnvironmentFile leaves the default rather than reading as "never measure". Zero is
	// rejected above; an EMPTY value is not a zero.
	cfg, err := load(fakeEnv(map[string]string{"LEVER_STORAGE_STAT_INTERVAL": ""}))
	if err != nil {
		t.Fatalf("load() returned an unexpected error: %v", err)
	}
	if cfg.StorageStatInterval != 1*time.Hour {
		t.Errorf("StorageStatInterval = %v with an empty value, want the default 1h",
			cfg.StorageStatInterval)
	}
}

func TestEmptyPresenceKeysKeepTheDefault(t *testing.T) {
	// loader.field skips "" before it trims, so a blank line in a systemd
	// EnvironmentFile leaves the default rather than reading as "expire immediately".
	// Zero is rejected above; an EMPTY value is not a zero.
	//
	// A SLICE rather than a map on purpose: range over a map visits in a random
	// order, and the repo's own map-table precedent (config_claim_test.go,
	// config_oidc_test.go) is ordered precisely so a failure reads the same twice.
	// The key is carried alongside its default so one table covers both keys.
	for _, tc := range []struct {
		key      string
		want     time.Duration
		readFrom func(*Config) time.Duration
	}{
		{"LEVER_PRESENCE_TTL", 45 * time.Second, func(c *Config) time.Duration { return c.PresenceTTL }},
		{"LEVER_PRESENCE_SWEEP_INTERVAL", 15 * time.Second,
			func(c *Config) time.Duration { return c.PresenceSweepInterval }},
	} {
		cfg, err := load(fakeEnv(map[string]string{tc.key: ""}))
		if err != nil {
			t.Fatalf("load() returned an unexpected error for %s=\"\": %v", tc.key, err)
		}
		if got := tc.readFrom(cfg); got != tc.want {
			t.Errorf("%s left %v with an empty value, want the default %v", tc.key, got, tc.want)
		}
	}
}
