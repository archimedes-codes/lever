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
	if cfg.DatabaseTimeout != 5*time.Second {
		t.Errorf("DatabaseTimeout = %v, want %v (the same bound ClaimTimeout already uses)",
			cfg.DatabaseTimeout, 5*time.Second)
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
		"LEVER_DATABASE_URL":     "postgres://user@localhost:5432/lever?sslmode=verify-full&sslrootcert=/etc/lever/db-ca.pem",
		"LEVER_ENV":              "prod",
		"LEVER_LOG_LEVEL":        "debug",
		"LEVER_SHUTDOWN_TIMEOUT": "45s",
		// MUST stay https. This is prod + a configured base URL, so the
		// prod-exposure guard (config_prod.go) is live here; "cleaning up"
		// the scheme to http would turn this test into a guard refusal, not
		// a loader failure. See also TestSafeMasksSecrets. The database
		// URL's sslmode MUST stay verifying for the same reason: prod +
		// a non-verifying leg is refused by the TLS guard in
		// config_dbtls.go.
		"LEVER_BASE_URL":         "https://lever.example.com",
		"LEVER_SMTP_HOST":        "smtp.example.com",
		"LEVER_SMTP_PORT":        "2525",
		"LEVER_SMTP_USERNAME":    "apikey",
		"LEVER_SMTP_PASSWORD":    "hunter2",
		"LEVER_SMTP_FROM":        "lever@example.com",
		"LEVER_CLAIM_BURST":      "25",
		"LEVER_CLAIM_INTERVAL":   "90s",
		"LEVER_CLAIM_TIMEOUT":    "15s",
		"LEVER_DATABASE_TIMEOUT": "30s",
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
		{"DatabaseURL", cfg.DatabaseURL, "postgres://user@localhost:5432/lever?sslmode=verify-full&sslrootcert=/etc/lever/db-ca.pem"},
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
		{"DatabaseTimeout", cfg.DatabaseTimeout, 30 * time.Second},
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

// The prod-exposure shapes this loader table drives end to end, split into the
// two that must be ACCEPTED (TestLoadAcceptsEveryProdExposureShape) and the one
// that must be REFUSED (TestLoadRefusesEveryProdExposureShape). Both were once a
// single table whose rows carried an `errKey != ""` sentinel meaning "this row
// is a refusal" — the sentinel is load-bearing and a typo'd key silently became
// an acceptance row, so the split gives each direction its own runner instead of
// one runner branching on a string.
//
// prodExposureRow is the shared row type. It carries no wantMsg: the message
// each refusal produces is pinned by config_errors_test.go's TestLoadErrors,
// which is the error-only table for every load() rejection, and repeating it
// here would give the same string two owners.
type prodExposureRow struct {
	name string
	env  map[string]string
}

// TestLoadAcceptsEveryProdExposureShape is the counterpart to the prod
// refusals in config_errors_test.go's TestLoadErrors, and it CANNOT live in
// that table: the runner there t.Fatalf's when err == nil, so that one is an
// error-only table. Every row here is a composition the prod-exposure guard
// (config_prod.go) must let through, driven end to end through load with the
// shared fakeEnv fixture.
func TestLoadAcceptsEveryProdExposureShape(t *testing.T) {
	tests := []prodExposureRow{
		{
			// The encrypted URL: accepted whatever the listener does.
			name: "https base URL on the default listener",
			env: map[string]string{
				"LEVER_ENV":      "prod",
				"LEVER_BASE_URL": "https://lever.example.com",
			},
		},
		{
			// The same-host-proxy topology: the plaintext leg is contained
			// because the listener is loopback, not because the URL is.
			name: "plaintext base URL on a loopback listener",
			env: map[string]string{
				"LEVER_ENV":      "prod",
				"LEVER_ADDRESS":  "127.0.0.1:8080",
				"LEVER_BASE_URL": "http://lever.example.com",
			},
		},
		{
			// A declared proxy is the operator's answer to "is the
			// plaintext leg protected"; lever cannot see the network.
			name: "plaintext base URL with declared trusted proxies",
			env: map[string]string{
				"LEVER_ENV":             "prod",
				"LEVER_BASE_URL":        "http://lever.example.com",
				"LEVER_TRUSTED_PROXIES": "10.0.0.0/8",
			},
		},
		{
			// The documented quickstart: dev, nothing configured, no
			// proxies. Env defaults to dev, so the guard never engages.
			name: "dev with the defaults and no proxies",
			env:  map[string]string{},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := load(fakeEnv(tc.env))
			if err != nil {
				t.Fatalf("load() returned an unexpected error, want the shape accepted: %v", err)
			}
			if cfg == nil {
				t.Fatal("load() returned a nil Config with a nil error")
			}
		})
	}
}

// TestLoadRefusesEveryProdExposureShape is the refusal half, through load
// rather than through checkProdExposure directly (config_prod_test.go covers
// that one field by field). It is NOT in config_errors_test.go's TestLoadErrors
// only by convention — that table pins the message too, and this one's job is
// to prove the guard holds end to end for the shape the removed baseURLSet rule
// used to accept. A nil error here means the guard let the exposure through.
func TestLoadRefusesEveryProdExposureShape(t *testing.T) {
	tests := []prodExposureRow{
		{
			// prod with NOTHING configured and the default listener: REFUSED
			// on LEVER_BASE_URL. An unset LEVER_BASE_URL does not excuse a
			// listener on every interface, and this is the regression test for
			// the guard's removed baseURLSet rule, which accepted exactly this.
			name: "prod with the unconfigured boot and the default listener is refused",
			env:  map[string]string{"LEVER_ENV": "prod"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := load(fakeEnv(tc.env))
			if err == nil {
				t.Fatalf("load() returned no error for %v, want a refusal naming %s",
					tc.env, keyBaseURL)
			}
			var cfgErr *Error
			if !errors.As(err, &cfgErr) {
				t.Fatalf("load() returned %v, want a typed *Error", err)
			}
			if cfgErr.Key != keyBaseURL {
				t.Errorf("Error.Key = %q, want %q", cfgErr.Key, keyBaseURL)
			}
			if !strings.Contains(err.Error(), "must be https://") {
				t.Errorf("error %q does not state the rule", err.Error())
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
		"LEVER_DATABASE_URL":     "postgres://user:sup3rs3cret@db.internal:5432/lever?sslmode=verify-full&sslrootcert=/etc/lever/db-ca.pem",
		"LEVER_SMTP_PASSWORD":    "smtp-password",
		"LEVER_SMTP_USERNAME":    "apikey",
		"LEVER_SMTP_HOST":        "smtp.example.com",
		"LEVER_SMTP_FROM":        "lever@example.com",
		"LEVER_LOG_LEVEL":        "debug",
		"LEVER_SHUTDOWN_TIMEOUT": "5s",
		// MUST stay https. This is prod + a configured base URL, so the
		// prod-exposure guard (config_prod.go) is live here; "cleaning up"
		// the scheme to http would turn this masking test into a guard
		// refusal. See also TestLoadReadsEveryVariable. The database URL's
		// sslmode MUST stay verifying for the same reason (the TLS guard in
		// config_dbtls.go refuses it under prod) — but sup3rs3cret MUST stay
		// in the userinfo, or the test stops proving what it is for.
		"LEVER_BASE_URL":       "https://lever.example.com",
		"LEVER_ENV":            "prod",
		"LEVER_ADDRESS":        ":8080",
		"LEVER_SMTP_PORT":      "587",
		"LEVER_CLAIM_BURST":    "5",
		"LEVER_CLAIM_INTERVAL": "2m",
		"LEVER_CLAIM_TIMEOUT":  "5s",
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
	// Loopback on purpose, and NOT decoration: this test is about IsProd() and
	// the optional database, and the prod-exposure guard (config_prod.go)
	// refuses prod on a listener that is not loopback-bound unless the base URL
	// is https or a proxy is declared. The default LEVER_ADDRESS=:8080 means
	// every interface, so dropping this line turns the test into a guard
	// refusal instead of a pass or a real failure.
	cfg, err := load(fakeEnv(map[string]string{
		"LEVER_ENV":     "prod",
		"LEVER_ADDRESS": "127.0.0.1:9999",
	}))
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
