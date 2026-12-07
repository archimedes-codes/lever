package config

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// fakeEnv is a stand-in for the process environment so the loader can be
// exercised exhaustively without mutating global state.
func fakeEnv(vals map[string]string) func(string) (string, bool) {
	return func(key string) (string, bool) {
		v, ok := vals[key]
		return v, ok
	}
}

func TestLoadDefaults(t *testing.T) {
	cfg, err := load(fakeEnv(map[string]string{}))
	if err != nil {
		t.Fatalf("load() with an empty environment returned an error: %v", err)
	}

	if cfg.Address != ":8080" {
		t.Errorf("Address = %q, want %q", cfg.Address, ":8080")
	}
	if cfg.DatabaseURL != "" {
		t.Errorf("DatabaseURL = %q, want empty (the store stays disconnected)", cfg.DatabaseURL)
	}
	if cfg.Env != EnvDev {
		t.Errorf("Env = %q, want %q", cfg.Env, EnvDev)
	}
	if cfg.LogLevel != "info" {
		t.Errorf("LogLevel = %q, want %q", cfg.LogLevel, "info")
	}
	if cfg.ShutdownTimeout != 10*time.Second {
		t.Errorf("ShutdownTimeout = %v, want %v", cfg.ShutdownTimeout, 10*time.Second)
	}
	if cfg.BaseURL != "http://localhost:8080" {
		t.Errorf("BaseURL = %q, want %q", cfg.BaseURL, "http://localhost:8080")
	}
	if cfg.ClaimBurst != 5 {
		t.Errorf("ClaimBurst = %d, want 5", cfg.ClaimBurst)
	}
	if cfg.ClaimInterval != 2*time.Minute {
		t.Errorf("ClaimInterval = %v, want %v", cfg.ClaimInterval, 2*time.Minute)
	}
	if cfg.ClaimTimeout != 5*time.Second {
		t.Errorf("ClaimTimeout = %v, want %v", cfg.ClaimTimeout, 5*time.Second)
	}
	if cfg.SMTP.Configured() {
		t.Error("SMTP.Configured() = true with no SMTP env set, want false")
	}
	if cfg.SMTP.Port != 587 {
		t.Errorf("SMTP.Port = %d, want 587", cfg.SMTP.Port)
	}
}

func TestLoadReadsEveryVariable(t *testing.T) {
	env := map[string]string{
		"LEVER_ADDRESS":          "127.0.0.1:9999",
		"LEVER_DATABASE_URL":     "postgres://user@localhost:5432/lever?sslmode=disable",
		"LEVER_ENV":              "prod",
		"LEVER_LOG_LEVEL":        "debug",
		"LEVER_SHUTDOWN_TIMEOUT": "45s",
		"LEVER_BASE_URL":         "https://lever.example.com",
		"LEVER_SMTP_HOST":        "smtp.example.com",
		"LEVER_SMTP_PORT":        "2525",
		"LEVER_SMTP_USERNAME":    "apikey",
		"LEVER_SMTP_PASSWORD":    "hunter2",
		"LEVER_SMTP_FROM":        "lever@example.com",
		"LEVER_CLAIM_BURST":      "25",
		"LEVER_CLAIM_INTERVAL":   "90s",
		"LEVER_CLAIM_TIMEOUT":    "15s",
	}

	cfg, err := load(fakeEnv(env))
	if err != nil {
		t.Fatalf("load() returned an unexpected error: %v", err)
	}

	checks := []struct {
		name string
		got  any
		want any
	}{
		{"Address", cfg.Address, "127.0.0.1:9999"},
		{"DatabaseURL", cfg.DatabaseURL, "postgres://user@localhost:5432/lever?sslmode=disable"},
		{"Env", cfg.Env, EnvProd},
		{"LogLevel", cfg.LogLevel, "debug"},
		{"ShutdownTimeout", cfg.ShutdownTimeout, 45 * time.Second},
		{"BaseURL", cfg.BaseURL, "https://lever.example.com"},
		{"SMTP.Host", cfg.SMTP.Host, "smtp.example.com"},
		{"SMTP.Port", cfg.SMTP.Port, 2525},
		{"SMTP.Username", cfg.SMTP.Username, "apikey"},
		{"SMTP.Password", cfg.SMTP.Password, "hunter2"},
		{"SMTP.From", cfg.SMTP.From, "lever@example.com"},
		{"ClaimBurst", cfg.ClaimBurst, 25},
		{"ClaimInterval", cfg.ClaimInterval, 90 * time.Second},
		{"ClaimTimeout", cfg.ClaimTimeout, 15 * time.Second},
	}
	for _, c := range checks {
		if c.got != c.want {
			t.Errorf("%s = %v, want %v", c.name, c.got, c.want)
		}
	}
	if !cfg.SMTP.Configured() {
		t.Error("SMTP.Configured() = false with host and from set, want true")
	}
}

func TestLoadErrors(t *testing.T) {
	tests := []struct {
		name       string
		env        map[string]string
		wantKey    string
		wantReason Reason
		wantMsg    string
	}{
		{
			name:       "blank address is rejected",
			env:        map[string]string{"LEVER_ADDRESS": "   "},
			wantKey:    "LEVER_ADDRESS",
			wantReason: ReasonInvalid,
			wantMsg:    "must not be blank",
		},
		{
			name:       "address without a port is rejected",
			env:        map[string]string{"LEVER_ADDRESS": "localhost"},
			wantKey:    "LEVER_ADDRESS",
			wantReason: ReasonInvalid,
			wantMsg:    "must be a host:port",
		},
		{
			name:       "address with a non-numeric port is rejected",
			env:        map[string]string{"LEVER_ADDRESS": "127.0.0.1:http"},
			wantKey:    "LEVER_ADDRESS",
			wantReason: ReasonInvalid,
			wantMsg:    "port is not a number",
		},
		{
			name:       "address with an out-of-range port is rejected",
			env:        map[string]string{"LEVER_ADDRESS": ":70000"},
			wantKey:    "LEVER_ADDRESS",
			wantReason: ReasonInvalid,
			wantMsg:    "port out of range",
		},
		{
			name:       "database url without a postgres scheme is rejected",
			env:        map[string]string{"LEVER_DATABASE_URL": "mysql://localhost/lever"},
			wantKey:    "LEVER_DATABASE_URL",
			wantReason: ReasonInvalid,
			wantMsg:    "must use the postgres:// or postgresql:// scheme",
		},
		{
			name:       "database url that is not a url is rejected",
			env:        map[string]string{"LEVER_DATABASE_URL": "not a url"},
			wantKey:    "LEVER_DATABASE_URL",
			wantReason: ReasonInvalid,
			wantMsg:    "must use the postgres:// or postgresql:// scheme",
		},
		{
			name:       "unknown environment name is rejected",
			env:        map[string]string{"LEVER_ENV": "staging"},
			wantKey:    "LEVER_ENV",
			wantReason: ReasonInvalid,
			wantMsg:    "must be one of",
		},
		{
			name:       "unknown log level is rejected",
			env:        map[string]string{"LEVER_LOG_LEVEL": "shout"},
			wantKey:    "LEVER_LOG_LEVEL",
			wantReason: ReasonInvalid,
			wantMsg:    "must be one of",
		},
		{
			name:       "unparseable shutdown timeout is rejected",
			env:        map[string]string{"LEVER_SHUTDOWN_TIMEOUT": "ten seconds"},
			wantKey:    "LEVER_SHUTDOWN_TIMEOUT",
			wantReason: ReasonInvalid,
			wantMsg:    "must be a Go duration",
		},
		{
			name:       "non-positive shutdown timeout is rejected",
			env:        map[string]string{"LEVER_SHUTDOWN_TIMEOUT": "0s"},
			wantKey:    "LEVER_SHUTDOWN_TIMEOUT",
			wantReason: ReasonInvalid,
			wantMsg:    "must be greater than zero",
		},
		{
			name:       "base url without a scheme is rejected",
			env:        map[string]string{"LEVER_BASE_URL": "lever.example.com"},
			wantKey:    "LEVER_BASE_URL",
			wantReason: ReasonInvalid,
			wantMsg:    "must be an absolute URL",
		},
		{
			name:       "smtp port that is not a number is rejected",
			env:        map[string]string{"LEVER_SMTP_PORT": "twenty-five"},
			wantKey:    "LEVER_SMTP_PORT",
			wantReason: ReasonInvalid,
			wantMsg:    "must be a number",
		},
		{
			name:       "smtp port out of range is rejected",
			env:        map[string]string{"LEVER_SMTP_PORT": "99999"},
			wantKey:    "LEVER_SMTP_PORT",
			wantReason: ReasonInvalid,
			wantMsg:    "must be between 1 and 65535",
		},
		{
			name:       "smtp host without a from address is rejected",
			env:        map[string]string{"LEVER_SMTP_HOST": "smtp.example.com"},
			wantKey:    "LEVER_SMTP_FROM",
			wantReason: ReasonMissing,
			wantMsg:    "is required when LEVER_SMTP_HOST is set",
		},
		{
			name:       "claim burst that is not a number is rejected",
			env:        map[string]string{"LEVER_CLAIM_BURST": "many"},
			wantKey:    "LEVER_CLAIM_BURST",
			wantReason: ReasonInvalid,
			wantMsg:    "must be a whole number",
		},
		{
			name:       "negative claim burst is rejected",
			env:        map[string]string{"LEVER_CLAIM_BURST": "-1"},
			wantKey:    "LEVER_CLAIM_BURST",
			wantReason: ReasonInvalid,
			wantMsg:    "must not be negative",
		},
		{
			name:       "unparseable claim interval is rejected",
			env:        map[string]string{"LEVER_CLAIM_INTERVAL": "ten seconds"},
			wantKey:    "LEVER_CLAIM_INTERVAL",
			wantReason: ReasonInvalid,
			wantMsg:    "must be a Go duration",
		},
		{
			name:       "negative claim interval is rejected",
			env:        map[string]string{"LEVER_CLAIM_INTERVAL": "-2m"},
			wantKey:    "LEVER_CLAIM_INTERVAL",
			wantReason: ReasonInvalid,
			wantMsg:    "must not be negative",
		},
		{
			// The two spellings that parse to exactly math.MaxInt64. Both used
			// to be accepted, and an interval there disables the claim budget
			// entirely -- see internal/ratelimit's overflow regression test.
			name:       "claim interval at math.MaxInt64 nanoseconds is rejected",
			env:        map[string]string{"LEVER_CLAIM_INTERVAL": "9223372036854775807ns"},
			wantKey:    "LEVER_CLAIM_INTERVAL",
			wantReason: ReasonInvalid,
			wantMsg:    "must not exceed",
		},
		{
			name:       "claim interval at math.MaxInt64 as hours is rejected",
			env:        map[string]string{"LEVER_CLAIM_INTERVAL": "2562047h47m16.854775807s"},
			wantKey:    "LEVER_CLAIM_INTERVAL",
			wantReason: ReasonInvalid,
			wantMsg:    "must not exceed",
		},
		{
			// An hour past the ceiling rather than "366d": Go durations have no
			// day unit, and a value that failed to PARSE would pass this test
			// for the wrong reason while proving nothing about the ceiling.
			name:       "claim interval an hour past the ceiling is rejected",
			env:        map[string]string{"LEVER_CLAIM_INTERVAL": "8761h"},
			wantKey:    "LEVER_CLAIM_INTERVAL",
			wantReason: ReasonInvalid,
			wantMsg:    "must not exceed",
		},
		{
			name:       "unparseable claim timeout is rejected",
			env:        map[string]string{"LEVER_CLAIM_TIMEOUT": "5000"},
			wantKey:    "LEVER_CLAIM_TIMEOUT",
			wantReason: ReasonInvalid,
			wantMsg:    "must be a Go duration",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := load(fakeEnv(tc.env))
			if err == nil {
				t.Fatalf("load() returned nil error, want one mentioning %s", tc.wantKey)
			}

			var cfgErr *Error
			if !errors.As(err, &cfgErr) {
				t.Fatalf("load() error %v is not a *config.Error", err)
			}
			if cfgErr.Key != tc.wantKey {
				t.Errorf("Error.Key = %q, want %q", cfgErr.Key, tc.wantKey)
			}
			if cfgErr.Reason != tc.wantReason {
				t.Errorf("Error.Reason = %q, want %q", cfgErr.Reason, tc.wantReason)
			}
			if !strings.Contains(err.Error(), tc.wantMsg) {
				t.Errorf("error %q does not contain %q", err.Error(), tc.wantMsg)
			}
			if !strings.Contains(err.Error(), tc.wantKey) {
				t.Errorf("error %q does not name the offending variable %q", err.Error(), tc.wantKey)
			}
		})
	}
}

func TestLoadTreatsBlankValuesAsUnset(t *testing.T) {
	// An empty environment variable must fall back to the default rather than
	// producing an invalid value; CI and systemd both hand us empty strings.
	cfg, err := load(fakeEnv(map[string]string{
		"LEVER_ADDRESS":    "",
		"LEVER_LOG_LEVEL":  "",
		"LEVER_ENV":        "",
		"DATABASE_URL_TMP": "",
	}))
	if err != nil {
		t.Fatalf("load() returned an unexpected error: %v", err)
	}
	if cfg.Address != ":8080" {
		t.Errorf("Address = %q, want the default %q", cfg.Address, ":8080")
	}
	if cfg.LogLevel != "info" {
		t.Errorf("LogLevel = %q, want the default %q", cfg.LogLevel, "info")
	}
}

func TestLoadIgnoresUnrelatedVariables(t *testing.T) {
	cfg, err := load(fakeEnv(map[string]string{"PATH": "/usr/bin", "HOME": "/root"}))
	if err != nil {
		t.Fatalf("load() returned an unexpected error: %v", err)
	}
	if cfg.Address != ":8080" {
		t.Errorf("Address = %q, want the default", cfg.Address)
	}
}

func TestClaimIntervalAcceptsEveryLegalBudgetValue(t *testing.T) {
	// The other side of the ceiling, and the half that stops the fix from being
	// a one-line rejection of everything large. These are the values real
	// deployments set, and one of them is load-bearing for a test elsewhere:
	// internal/ratelimit's TestRetryAfterIsFiniteEvenForAnAbsurdBudget builds a
	// budget of Burst: 1, Interval: 1000h (~41 days) to pin that a denial always
	// carries an exact wait. That test encodes a decision, so the ceiling has to
	// sit above 1000h or it would break a test that is not this card's to break.
	//
	// 0s is in the table because "zero disables the budget" is a documented
	// feature, not an edge case: TestLoadErrors rejects negatives and this is the
	// counterpart proving the legal end still loads.
	for _, want := range []time.Duration{
		0,                    // 0s: the budget is disabled on purpose
		time.Nanosecond,      // the smallest interval that is not zero
		90 * time.Second,     // what TestLoadReadsEveryVariable sets
		2 * time.Minute,      // the default
		24 * time.Hour,       // the ceiling itself: inclusive
		1000 * time.Hour,     // the absurd-budget test's interval
		365 * 24 * time.Hour, // a year, still comfortably legal
	} {
		cfg, err := load(fakeEnv(map[string]string{
			"LEVER_CLAIM_INTERVAL": want.String(),
		}))
		if err != nil {
			t.Errorf("load() with LEVER_CLAIM_INTERVAL=%q returned an error, want the value accepted: %v",
				want, err)
			continue
		}
		if cfg.ClaimInterval != want {
			t.Errorf("ClaimInterval = %v, want the parsed %v", cfg.ClaimInterval, want)
		}
	}
}

func TestLoadUsesProcessEnvironment(t *testing.T) {
	t.Setenv("LEVER_ADDRESS", "127.0.0.1:1234")
	t.Setenv("LEVER_LOG_LEVEL", "warn")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() returned an unexpected error: %v", err)
	}
	if cfg.Address != "127.0.0.1:1234" {
		t.Errorf("Address = %q, want %q", cfg.Address, "127.0.0.1:1234")
	}
	if cfg.LogLevel != "warn" {
		t.Errorf("LogLevel = %q, want %q", cfg.LogLevel, "warn")
	}
}

func TestLoadReportsProcessEnvironmentError(t *testing.T) {
	t.Setenv("LEVER_ENV", "nope")

	_, err := Load()
	if err == nil {
		t.Fatal("Load() with an invalid LEVER_ENV returned nil error, want one")
	}
	var cfgErr *Error
	if !errors.As(err, &cfgErr) {
		t.Fatalf("Load() error %v is not a *config.Error", err)
	}
	if cfgErr.Key != "LEVER_ENV" {
		t.Errorf("Error.Key = %q, want LEVER_ENV", cfgErr.Key)
	}
}

func TestErrorFormattingAndUnwrap(t *testing.T) {
	cause := errors.New("strconv failed")
	err := &Error{
		Key:    "LEVER_SHUTDOWN_TIMEOUT",
		Value:  "abc",
		Reason: ReasonInvalid,
		Detail: "must be a Go duration",
		Err:    cause,
	}

	msg := err.Error()
	for _, want := range []string{"LEVER_SHUTDOWN_TIMEOUT", "abc", "invalid", "must be a Go duration"} {
		if !strings.Contains(msg, want) {
			t.Errorf("Error() = %q, missing %q", msg, want)
		}
	}
	if !errors.Is(err, cause) {
		t.Error("errors.Is(err, cause) = false, want the wrapped cause to be reachable")
	}
}

func TestSafeMasksSecrets(t *testing.T) {
	cfg, err := load(fakeEnv(map[string]string{
		"LEVER_DATABASE_URL":     "postgres://user:sup3rs3cret@db.internal:5432/lever",
		"LEVER_SMTP_PASSWORD":    "smtp-password",
		"LEVER_SMTP_USERNAME":    "apikey",
		"LEVER_SMTP_HOST":        "smtp.example.com",
		"LEVER_SMTP_FROM":        "lever@example.com",
		"LEVER_LOG_LEVEL":        "debug",
		"LEVER_SHUTDOWN_TIMEOUT": "5s",
		"LEVER_BASE_URL":         "https://lever.example.com",
		"LEVER_ENV":              "prod",
		"LEVER_ADDRESS":          ":8080",
		"LEVER_SMTP_PORT":        "587",
		"LEVER_CLAIM_BURST":      "5",
		"LEVER_CLAIM_INTERVAL":   "2m",
		"LEVER_CLAIM_TIMEOUT":    "5s",
	}))
	if err != nil {
		t.Fatalf("load() returned an unexpected error: %v", err)
	}

	safe := cfg.Safe()
	for _, secret := range []string{"sup3rs3cret", "smtp-password"} {
		for key, val := range safe {
			if strings.Contains(val, secret) {
				t.Errorf("Safe()[%q] = %q leaks the secret %q", key, val, secret)
			}
		}
	}
	if safe["LEVER_SMTP_PASSWORD"] != redacted {
		t.Errorf("Safe()[LEVER_SMTP_PASSWORD] = %q, want %q", safe["LEVER_SMTP_PASSWORD"], redacted)
	}
	if safe["LEVER_DATABASE_URL"] != redacted {
		t.Errorf("Safe()[LEVER_DATABASE_URL] = %q, want %q", safe["LEVER_DATABASE_URL"], redacted)
	}
	if safe["LEVER_ADDRESS"] != ":8080" {
		t.Errorf("Safe()[LEVER_ADDRESS] = %q, want %q", safe["LEVER_ADDRESS"], ":8080")
	}
	if _, ok := safe["LEVER_SMTP_HOST"]; !ok {
		t.Error("Safe() dropped LEVER_SMTP_HOST, want it present (it is not a secret)")
	}
	for _, key := range []string{"LEVER_CLAIM_BURST", "LEVER_CLAIM_INTERVAL", "LEVER_CLAIM_TIMEOUT"} {
		if _, ok := safe[key]; !ok {
			t.Errorf("Safe() dropped %s, want it present (it is not a secret)", key)
		}
	}
}

func TestSMTPConfigured(t *testing.T) {
	tests := []struct {
		name string
		smtp SMTP
		want bool
	}{
		{"nothing set", SMTP{}, false},
		{"host only", SMTP{Host: "smtp.example.com"}, false},
		{"from only", SMTP{From: "lever@example.com"}, false},
		{"host and from", SMTP{Host: "smtp.example.com", From: "lever@example.com"}, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.smtp.Configured(); got != tc.want {
				t.Errorf("Configured() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestIsProd(t *testing.T) {
	cfg, err := load(fakeEnv(map[string]string{"LEVER_ENV": "prod"}))
	if err != nil {
		t.Fatalf("load() returned an unexpected error: %v", err)
	}
	if !cfg.IsProd() {
		t.Error("IsProd() = false with LEVER_ENV=prod, want true")
	}
	if cfg.DatabaseConfigured() {
		t.Error("DatabaseConfigured() = true with no database url, want false")
	}
}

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
