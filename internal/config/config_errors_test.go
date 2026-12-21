// The loader's refusals: every environment variable load() can reject, and the
// message each one produces — per-variable and cross-field alike.
//
// Split out of config_test.go in the commit that fixed the prod guard's rule 4,
// which grew that file past AGENTS.md's 600-line cap. The seam is "one variable,
// one rejection": this file is error-only by construction (its runner t.Fatalf's
// when load returns nil), so the shapes that must be ACCEPTED live in
// config_test.go — TestLoadDefaults, TestLoadReadsEveryVariable and
// TestLoadAcceptsEveryProdExposureShape — and the guard's own cases, driven
// field by field without load() at all, live in config_prod_test.go.
package config

import (
	"errors"
	"strings"
	"testing"
)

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
			// The at-rest master key, in the loader's own table so the "every
			// variable load() can reject" claim in this file's header stays true.
			// THE FULL TABLE IS config_settings_test.go's
			// TestSettingsMasterKeyMustBe32Bytes, and this row is deliberately the
			// WEAKER of the two: it pins that load() refuses a wrong-length key and
			// names the variable, which is what this table's runner asserts for
			// every key in the tree. The leak half — that the rendered error carries
			// no fragment of the rejected key and that Error.Value stays empty — is
			// asserted there and not here, because this table's runner has no way to
			// express it and duplicating it here would give two places to keep one
			// rule.
			name:       "a wrong-length settings master key is rejected",
			env:        map[string]string{"LEVER_SETTINGS_MASTER_KEY": "too-short"},
			wantKey:    "LEVER_SETTINGS_MASTER_KEY",
			wantReason: ReasonInvalid,
			wantMsg:    "must decode to 32 bytes",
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
			// A missing CA bundle file is a boot error: loader.field attaches
			// the key because the setter returns a plain error. The path does
			// not exist, so loadSMTPCAPool's os.ReadFile fails.
			name:       "smtp CA file that does not exist is rejected",
			env:        map[string]string{"LEVER_SMTP_CA_FILE": "/nonexistent/ca-bundle.pem"},
			wantKey:    "LEVER_SMTP_CA_FILE",
			wantReason: ReasonInvalid,
			wantMsg:    "cannot read CA bundle",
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
		{
			// The prod-exposure guard, end to end: a configured plaintext base
			// URL on the default (every-interface) listener. See config_prod.go
			// for the rule; the accepting shapes are in
			// TestLoadRefusesEveryProdExposureShape, which cannot live in this
			// error-only table (the runner t.Fatalf's when err == nil).
			name: "prod with a plaintext base URL on a public listener is rejected",
			env: map[string]string{
				"LEVER_ENV":      "prod",
				"LEVER_BASE_URL": "http://lever.example.com",
			},
			wantKey:    "LEVER_BASE_URL",
			wantReason: ReasonInvalid,
			wantMsg:    "must be https://",
		},
		{
			// THE REGRESSION TEST FOR THE RULE-4 DEFECT, end to end: prod with
			// NOTHING else set. The guard used to accept this composition
			// because LEVER_BASE_URL had not arrived in the environment and the
			// loopback default was standing in for it — which excused precisely
			// the shape the card's done-when names, so `LEVER_ENV=prod` alone
			// used to boot on :8080, every interface, in plaintext. The base
			// URL is not the exposure; the LISTENER is.
			name:       "prod with nothing else set is rejected on LEVER_BASE_URL",
			env:        map[string]string{"LEVER_ENV": "prod"},
			wantKey:    "LEVER_BASE_URL",
			wantReason: ReasonInvalid,
			wantMsg:    "must be https://",
		},
		{
			// A loopback *base URL* earns no mercy: it does not excuse a listener on
			// every interface, because a client is free to connect to the peer address
			// instead of the URL. LEVER_ADDRESS is stated rather than defaulted so the
			// row says what it means to say — the listener is the exposure, and it is
			// the default one. This row does NOT pin listener-not-base-URL: it refuses
			// under a guard that inspected BaseURL's host too. What does pin the
			// distinction is the one acceptance row whose base URL differs and whose
			// listener is loopback — `plaintext base URL on a loopback listener` in
			// TestLoadAcceptsEveryProdExposureShape — against this row.
			name:       "prod with a loopback base URL on the default listener is rejected",
			env:        map[string]string{"LEVER_ENV": "prod", "LEVER_ADDRESS": ":8080", "LEVER_BASE_URL": "http://127.0.0.1:8080"},
			wantKey:    "LEVER_BASE_URL",
			wantReason: ReasonInvalid,
			wantMsg:    "must be https://",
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
