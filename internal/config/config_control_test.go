package config

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// LEVER_CONTROL_RECHECK_INTERVAL's, LEVER_CONTROL_COMMAND_BURST's and
// LEVER_CONTROL_COMMAND_WINDOW's pins, the CONTROL knobs ADR 0012 adds.
//
// WHY A NEW FILE, on config_sweep_test.go's stated ground: the re-check interval,
// command burst and command window belong to control sessions, and burying them in
// config_sweep_test.go (the pairing-sweep pins) or config_test.go (the generic load
// and error tests) would make them unfindable by anyone looking for "how long before a
// revoked Target loses its stream" or "how fast may a Controller dispatch commands".
// config_sweep_test.go holds the two PRESENCE keys; fakeEnv stays in
// config_test.go and is shared, and nothing here duplicates it.
//
// The shape mirrors config_notify_test.go, which is the in-tree precedent for an INT
// knob beside durations: a default pin, a read-a-value test, a rejection table, a
// zero-that-disables case, a Safe() render and the empty-value-keeps-the-default case.

func TestLoadDefaultsForControl(t *testing.T) {
	// THE BOOTS-WITH-NOTHING-CONFIGURED PROPERTY again, for both keys: an empty
	// environment must load cleanly, and neither key is required, so AGENTS.md's
	// "the server runs with no Postgres and no SMTP configured" survives this card.
	cfg, err := load(fakeEnv(map[string]string{}))
	if err != nil {
		t.Fatalf("load() with an empty environment returned an error: %v", err)
	}

	// 30s, the same figure as the presence beat, which ADR 0012 calls "a coincidence
	// of shape rather than a rule": one bounds how long a lease survives a silent
	// Target, this one how long a revoked credential keeps a held stream open. It is
	// also the fallback internal/server's ControlDeps.RecheckInterval applies to a
	// zero duration -- a fallback load() can never reach, because zero is refused
	// below. If this ever changes, the reason is a measurement.
	if cfg.ControlRecheckInterval != 30*time.Second {
		t.Errorf("ControlRecheckInterval = %v, want the default 30s", cfg.ControlRecheckInterval)
	}

	// TEN, and it is hardware-shaped rather than measured: a Controller drives one
	// Target, not a fleet.
	if cfg.ControlCommandBurst != 10 {
		t.Errorf("ControlCommandBurst = %d, want the default 10", cfg.ControlCommandBurst)
	}

	// ONE MINUTE, the refill window paired with the default burst. This is the
	// duration half of the command budget: without it the burst has no rate.
	if cfg.ControlCommandWindow != time.Minute {
		t.Errorf("ControlCommandWindow = %v, want the default 1m", cfg.ControlCommandWindow)
	}
}

func TestLoadReadsTheControlRecheckInterval(t *testing.T) {
	cfg, err := load(fakeEnv(map[string]string{"LEVER_CONTROL_RECHECK_INTERVAL": "5m"}))
	if err != nil {
		t.Fatalf("load() returned an unexpected error: %v", err)
	}
	if cfg.ControlRecheckInterval != 5*time.Minute {
		t.Errorf("ControlRecheckInterval = %v, want 5m", cfg.ControlRecheckInterval)
	}

	// The two control keys are INDEPENDENT, and so is neither's neighbour: lengthening
	// the revocation window must not move the command budget, or an operator tuning
	// how fast a revocation lands would silently change how many commands a Controller
	// may queue.
	if cfg.ControlCommandBurst != 10 {
		t.Errorf("ControlCommandBurst = %d after setting only the re-check key, want the unrelated "+
			"default 10", cfg.ControlCommandBurst)
	}
	// And the PRESENCE keys are a separate family again: one lease's TTL must not move
	// a control session's re-check timer.
	if cfg.PresenceTTL != 45*time.Second {
		t.Errorf("PresenceTTL = %v after setting only the control key, want the unrelated default 45s",
			cfg.PresenceTTL)
	}
	if cfg.PresenceSweepInterval != 15*time.Second {
		t.Errorf("PresenceSweepInterval = %v after setting only the control key, want the unrelated "+
			"default 15s", cfg.PresenceSweepInterval)
	}
}

func TestLoadReadsTheControlCommandBurst(t *testing.T) {
	cfg, err := load(fakeEnv(map[string]string{"LEVER_CONTROL_COMMAND_BURST": "3"}))
	if err != nil {
		t.Fatalf("load() returned an unexpected error: %v", err)
	}
	if cfg.ControlCommandBurst != 3 {
		t.Errorf("ControlCommandBurst = %d, want 3", cfg.ControlCommandBurst)
	}

	// INDEPENDENT of the re-check interval, in the other direction too: a burst is a
	// count and an interval is a duration, and neither may move the other.
	if cfg.ControlRecheckInterval != 30*time.Second {
		t.Errorf("ControlRecheckInterval = %v after setting only the burst key, want the unrelated "+
			"default 30s", cfg.ControlRecheckInterval)
	}

	// An empty environment leaves the default rather than a zero, which matters here
	// more than for the two sweeps: a zero burst DISABLES the limiter, so a key that
	// defaulted to zero would ship control sessions unbudgeted.
	def, err := load(fakeEnv(map[string]string{}))
	if err != nil {
		t.Fatalf("load() returned an unexpected error: %v", err)
	}
	if def.ControlCommandBurst != 10 {
		t.Errorf("ControlCommandBurst = %d with an empty environment, want the default 10 rather "+
			"than 0 (a zero disables the budget)", def.ControlCommandBurst)
	}
}

// TestControlCommandIntervalMustBePositive is the rejection table for the one control
// duration, and the row that matters is zero.
//
// ZERO IS REJECTED, and the reading it would get is the fail-open one ADR 0012 argues
// against three times: a re-check that never runs is a revoked device token keeping a
// held control stream open forever. internal/server's ControlDeps.RecheckInterval reads
// a zero duration as "use 30s", which is right for a hand-built Config and wrong for an
// operator's environment -- someone who typed zero meant "never re-check", and this
// package refuses to turn that into the opposite of what they asked for.
func TestControlRecheckIntervalMustBePositive(t *testing.T) {
	tests := []struct {
		name  string
		value string
	}{
		{"zero", "0"},
		{"zero spelled with a unit", "0s"},
		{"negative", "-30s"},
		{"not a duration", "often"},
		{"blank-ish word", "never"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := load(fakeEnv(map[string]string{"LEVER_CONTROL_RECHECK_INTERVAL": tc.value}))
			if err == nil {
				t.Fatalf("load() with LEVER_CONTROL_RECHECK_INTERVAL=%q returned nil error, want one",
					tc.value)
			}
			// The failure names the variable, which is what an operator needs: this is
			// the typed *Error contract, not a string comparison.
			var cfgErr *Error
			if !errors.As(err, &cfgErr) {
				t.Fatalf("load() returned %T (%v), want a *Error naming the variable", err, err)
			}
			if cfgErr.Key != keyControlRecheckInterval {
				t.Errorf("the error names %q, want %q", cfgErr.Key, keyControlRecheckInterval)
			}
			if !strings.Contains(cfgErr.Error(), keyControlRecheckInterval) {
				t.Errorf("the rendered error does not name the variable: %v", err)
			}
		})
	}
}

// TestConfigControlCommandWindowDefault pins the default for the command window's
// refill period. The rejection table for zero, negative and non-numeric values is
// below.
func TestConfigControlCommandWindowDefault(t *testing.T) {
	cfg, err := load(fakeEnv(map[string]string{}))
	if err != nil {
		t.Fatalf("load() with an empty environment returned an error: %v", err)
	}
	if cfg.ControlCommandWindow != time.Minute {
		t.Errorf("ControlCommandWindow = %v, want the default 1m", cfg.ControlCommandWindow)
	}
}

func TestControlCommandWindowValidValue(t *testing.T) {
	cfg, err := load(fakeEnv(map[string]string{"LEVER_CONTROL_COMMAND_WINDOW": "90s"}))
	if err != nil {
		t.Fatalf("load() returned an unexpected error: %v", err)
	}
	if cfg.ControlCommandWindow != 90*time.Second {
		t.Errorf("ControlCommandWindow = %v, want 90s", cfg.ControlCommandWindow)
	}
	if cfg.ControlCommandBurst != 10 {
		t.Errorf("ControlCommandBurst = %d after setting only the window, want the unrelated default 10",
			cfg.ControlCommandBurst)
	}
}

func TestControlCommandWindowRejectsWhatItCannotUse(t *testing.T) {
	tests := []struct {
		name  string
		value string
	}{
		{"zero", "0"},
		{"zero with a unit", "0s"},
		{"negative", "-1m"},
		{"garbage", "often"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := load(fakeEnv(map[string]string{"LEVER_CONTROL_COMMAND_WINDOW": tc.value}))
			if err == nil {
				t.Fatalf("load() with LEVER_CONTROL_COMMAND_WINDOW=%q returned nil error, want one", tc.value)
			}
			var cfgErr *Error
			if !errors.As(err, &cfgErr) {
				t.Fatalf("load() returned %T (%v), want a *Error naming the variable", err, err)
			}
			if cfgErr.Key != keyControlCommandWindow {
				t.Errorf("the error names %q, want %q", cfgErr.Key, keyControlCommandWindow)
			}
		})
	}
}

func TestControlCommandBurstRejectsWhatItCannotUse(t *testing.T) {
	tests := []struct {
		name    string
		value   string
		wantMsg string
	}{
		{"a negative burst", "-1", "negative"},
		{"a non-numeric burst", "many", "number"},
		{"a fractional burst", "1.5", "number"},
		{"an empty-ish word", "unlimited", "number"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := load(fakeEnv(map[string]string{"LEVER_CONTROL_COMMAND_BURST": tc.value}))
			if err == nil {
				t.Fatalf("load() with LEVER_CONTROL_COMMAND_BURST=%q returned no error, want one",
					tc.value)
			}
			var cfgErr *Error
			if !errors.As(err, &cfgErr) {
				t.Fatalf("load() returned %T (%v), want the typed *Error", err, err)
			}
			if cfgErr.Key != keyControlCommandBurst {
				t.Errorf("Error.Key = %q, want %q", cfgErr.Key, keyControlCommandBurst)
			}
			if !strings.Contains(err.Error(), tc.wantMsg) {
				t.Errorf("error %q does not contain %q", err.Error(), tc.wantMsg)
			}
		})
	}
}

// TestControlCommandBurstZeroDisablesIt is the assertion that keeps the zero reading
// honest in BOTH directions, and it is the reason this file exists beside the
// rejection tables.
//
// ZERO IS ACCEPTED AND DISABLES THE LIMITER, matching a zero LEVER_CLAIM_BURST or
// LEVER_LOGIN_BURST. It is safe to accept because internal/ratelimit's New decides its
// own disabled case (Burst <= 0 || Interval <= 0 permits everything) rather than
// delegating to rate.Every(0) -- which is Inf, and rate.Limiter.reserveN returns
// ok = true for any n under an Inf limit. A zero that reached the library as an interval
// would mean "as fast as possible" rather than "no limit", which is precisely the
// failure that package exists to prevent. The load-time rule is the other half: it
// refuses a NEGATIVE, so the only zero a limiter can ever see is the one an operator
// typed on purpose.
func TestControlCommandBurstZeroDisablesIt(t *testing.T) {
	cfg, err := load(fakeEnv(map[string]string{"LEVER_CONTROL_COMMAND_BURST": "0"}))
	if err != nil {
		t.Fatalf("load() with a zero burst returned an unexpected error: %v", err)
	}
	if cfg.ControlCommandBurst != 0 {
		t.Errorf("ControlCommandBurst = %d, want 0 (disabled) rather than an error or a default",
			cfg.ControlCommandBurst)
	}

	// And the zero did not drag the interval with it: the burst and the re-check
	// interval are different knobs, so a disabled command budget leaves the
	// revocation window exactly where the default put it.
	if cfg.ControlRecheckInterval != 30*time.Second {
		t.Errorf("ControlRecheckInterval = %v after setting only the burst to 0, want the default 30s",
			cfg.ControlRecheckInterval)
	}
}

func TestSafeRendersTheControlKeys(t *testing.T) {
	// logStartup prints Safe() at Info on every boot, so the control values belong
	// there: "how long before a revoked Target loses its held stream" is the re-check
	// interval, the burst is the number an operator turns when a Controller is
	// throttled, and the window is the refill period paired with that burst. A duration
	// must never be masked in the redacted dump -- neither is a secret, and masking one
	// would cost the only line an operator can paste into an incident thread.
	cfg, err := load(fakeEnv(map[string]string{
		"LEVER_CONTROL_RECHECK_INTERVAL": "2m",
		"LEVER_CONTROL_COMMAND_BURST":    "3",
		"LEVER_CONTROL_COMMAND_WINDOW":   "90s",
	}))
	if err != nil {
		t.Fatalf("load() returned an unexpected error: %v", err)
	}

	safe := cfg.Safe()
	if got, ok := safe["LEVER_CONTROL_RECHECK_INTERVAL"]; !ok {
		t.Fatal("Safe() dropped LEVER_CONTROL_RECHECK_INTERVAL, so the startup line cannot show it")
	} else if got != "2m0s" {
		t.Errorf("Safe()[LEVER_CONTROL_RECHECK_INTERVAL] = %q, want %q", got, "2m0s")
	}
	if got, ok := safe["LEVER_CONTROL_COMMAND_BURST"]; !ok {
		t.Fatal("Safe() dropped LEVER_CONTROL_COMMAND_BURST, so the startup line cannot show it")
	} else if got != "3" {
		t.Errorf("Safe()[LEVER_CONTROL_COMMAND_BURST] = %q, want %q", got, "3")
	}
	if got, ok := safe["LEVER_CONTROL_COMMAND_WINDOW"]; !ok {
		t.Fatal("Safe() dropped LEVER_CONTROL_COMMAND_WINDOW, so the startup line cannot show it")
	} else if got != "1m30s" {
		t.Errorf("Safe()[LEVER_CONTROL_COMMAND_WINDOW] = %q, want %q", got, "1m30s")
	}

	// And the defaults render the same way an empty environment reads. A zero burst
	// renders as "0" rather than as [unset]: it is not a secret, it is the
	// configuration, and the difference between "no budget" and "not configured" has
	// to be readable in the boot line.
	def, err := load(fakeEnv(map[string]string{}))
	if err != nil {
		t.Fatalf("load() returned an unexpected error: %v", err)
	}
	if got := def.Safe()["LEVER_CONTROL_RECHECK_INTERVAL"]; got != "30s" {
		t.Errorf("Safe()[LEVER_CONTROL_RECHECK_INTERVAL] = %q with an empty environment, want %q",
			got, "30s")
	}
	if got := def.Safe()["LEVER_CONTROL_COMMAND_BURST"]; got != "10" {
		t.Errorf("Safe()[LEVER_CONTROL_COMMAND_BURST] = %q with an empty environment, want %q",
			got, "10")
	}
	if got := def.Safe()["LEVER_CONTROL_COMMAND_WINDOW"]; got != "1m0s" {
		t.Errorf("Safe()[LEVER_CONTROL_COMMAND_WINDOW] = %q with an empty environment, want %q",
			got, "1m0s")
	}
}

func TestEmptyControlKeysKeepTheDefault(t *testing.T) {
	// loader.field skips "" before it trims, so a blank line in a systemd
	// EnvironmentFile leaves the default rather than reading as "re-check never" or
	// "no command budget". Zero is refused and accepted respectively above; an EMPTY
	// value is neither, and the distinction is the difference between a typo'd
	// EnvironmentFile and a control plane that stopped re-checking authority.
	cfg, err := load(fakeEnv(map[string]string{
		"LEVER_CONTROL_RECHECK_INTERVAL": "",
		"LEVER_CONTROL_COMMAND_BURST":    "",
		"LEVER_CONTROL_COMMAND_WINDOW":   "",
	}))
	if err != nil {
		t.Fatalf("load() returned an unexpected error: %v", err)
	}
	if cfg.ControlRecheckInterval != 30*time.Second {
		t.Errorf("ControlRecheckInterval = %v with empty values, want the default 30s",
			cfg.ControlRecheckInterval)
	}
	if cfg.ControlCommandBurst != 10 {
		t.Errorf("ControlCommandBurst = %d with empty values, want the default 10",
			cfg.ControlCommandBurst)
	}
	if cfg.ControlCommandWindow != time.Minute {
		t.Errorf("ControlCommandWindow = %v with empty values, want the default 1m",
			cfg.ControlCommandWindow)
	}
}
