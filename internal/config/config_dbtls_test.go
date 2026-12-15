// The database-leg TLS guard's tests, mirroring config_dbtls.go: every case
// here drives the three unexported functions directly, exactly as
// config_prod_test.go drives the unexported checkProdExposure. New subject,
// new file — the package's convention for a new subject is a new test file
// rather than growing an existing one (stated at config_oidc_test.go:353-358:
// the sweep there extends rather than editing, "which is already at its line
// budget"). Stdlib testing only, per AGENTS.md.
package config

import (
	"errors"
	"strings"
	"testing"
)

func TestIsVerifyingTLSMode(t *testing.T) {
	// A table over every sslmode value the operator can spell, with and
	// without a root cert. Every row is decided by the (sslmode, sslrootcert)
	// pair exactly as pgx would decide it from those two settings.
	tests := []struct {
		name        string
		sslmode     string
		sslrootcert string
		want        bool
	}{
		// verify-ca and verify-full verify the chain, so a root cert is
		// immaterial to the classification: true either way.
		{name: "verify-ca without a root cert verifies the chain", sslmode: "verify-ca", want: true},
		{name: "verify-ca with a root cert", sslmode: "verify-ca", sslrootcert: "/etc/lever/db-ca.pem", want: true},
		{name: "verify-full without a root cert verifies chain and hostname", sslmode: "verify-full", want: true},
		{name: "verify-full with a root cert", sslmode: "verify-full", sslrootcert: "/etc/lever/db-ca.pem", want: true},
		// require alone encrypts without verifying (InsecureSkipVerify);
		// with a root cert pgx goto nextCases into verify-ca
		// (pgconn/config.go:990-997), so the pair verifies.
		{name: "require alone does not verify", sslmode: "require", want: false},
		{name: "require with a root cert is promoted to verify-ca", sslmode: "require", sslrootcert: "/x", want: true},
		// "" is false BECAUSE PGX DEFAULTS AN ABSENT sslmode TO `prefer`
		// (pgconn/config.go:937-940, :1092-1094) — unverified TLS with a
		// plaintext fallback — not because empty means plaintext. The empty
		// string never reaches pgx as "no TLS"; it reaches it as prefer.
		{name: "absent sslmode is pgx's prefer default, not plaintext", sslmode: "", want: false},
		{name: "absent sslmode with a root cert is still prefer", sslmode: "", sslrootcert: "/x", want: false},
		{name: "disable does not verify", sslmode: "disable", want: false},
		{name: "allow does not verify", sslmode: "allow", want: false},
		{name: "prefer does not verify", sslmode: "prefer", want: false},
		// pgx's literals are case-sensitive and un-normalised:
		// `sslmode=VERIFY-FULL` fails pgx's own parse
		// (pgconn/config.go:1037-1038). false here means "lever will not
		// vouch for it" — the rejection itself is pgx's, at ParseConfig.
		{name: "upper-case VERIFY-FULL is pgx's rejection, not this predicate's", sslmode: "VERIFY-FULL", want: false},
		{name: "an unrecognised value is pgx's rejection, not this predicate's", sslmode: "bogus", want: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := isVerifyingTLSMode(tc.sslmode, tc.sslrootcert); got != tc.want {
				t.Errorf("isVerifyingTLSMode(%q, %q) = %v, want %v", tc.sslmode, tc.sslrootcert, got, tc.want)
			}
		})
	}
}

func TestDatabaseTLSIsVerifyingReadsTheQueryAndExemptsNothing(t *testing.T) {
	// Every case below is decided by the QUERY, because no socket exemption
	// exists: databaseTLSIsVerifying reads u.Query() and nothing else
	// (see its doc comment for why — a URL-shaped predicate CANNOT express
	// pgx's socket rule, because pgx decides socket-vs-TCP from
	// defaultHost()'s os.Stat walk after parsing, not from the URL).
	tests := []struct {
		name string
		url  string
		want bool
	}{
		{
			name: "an explicit disable is refused",
			url:  "postgres://lever@localhost:5432/lever?sslmode=disable",
			want: false,
		},
		{
			name: "verify-full with a root cert is vouched for",
			url:  "postgres://lever@localhost:5432/lever?sslmode=verify-full&sslrootcert=/etc/lever/db-ca.pem",
			want: true,
		},
		{
			name: "require alone is encrypt-only",
			url:  "postgres://lever@localhost:5432/lever?sslmode=require",
			want: false,
		},
		{
			name: "require with a root cert is promoted to verify-ca",
			url:  "postgres://lever@localhost:5432/lever?sslmode=require&sslrootcert=/x",
			want: true,
		},
		{
			// A multi-host URL: u.Hostname() returns "h1,h2" and the query
			// still reads correctly — the classification is the query's, so
			// the comma in the host changes nothing.
			name: "a multi-host URL still reads its query",
			url:  "postgres://h1,h2:5433/db?sslmode=disable",
			want: false,
		},
		{
			// AUTHORITY-LESS, fail-closed. pgx resolves this to a socket
			// directory and DISCARDS TLS ENTIRELY: defaultHost() walks
			// /var/run/postgresql, /private/tmp and /tmp, then localhost
			// (pgconn/defaults.go:92-106, measured at 7054dc0) — so on a box
			// with none of the socket dirs it lands on /tmp. Do NOT
			// hard-code /tmp in an assertion; the resolved host is
			// machine-specific. Assert on the QUERY-decided outcome: the
			// disable is refused. This test pins the CURRENT fail-closed
			// behaviour (a socket-shaped prod URL is refused rather than
			// exempted), it does not endorse it; D4 records why no
			// exemption exists.
			name: "an authority-less URL is refused on its query, not exempted as a socket",
			url:  "postgres://lever@/lever?sslmode=disable",
			want: false,
		},
		{
			// The same authority-less shape, classified TRUE by its query:
			// an operator on a same-host socket who means it sets
			// sslmode=verify-full&sslrootcert=… and boots. Again the
			// assertion is on the query — pgx might or might not have
			// kept these settings after its host resolution, and this
			// predicate deliberately does not find out.
			name: "an authority-less URL with a verifying query is vouched for on its query",
			url:  "postgres:///var/run/postgresql/lever?sslmode=verify-full&sslrootcert=/x",
			want: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := databaseTLSIsVerifying(tc.url); got != tc.want {
				t.Errorf("databaseTLSIsVerifying(%q) = %v, want %v", tc.url, got, tc.want)
			}
		})
	}
}

func TestCheckDatabaseTLS(t *testing.T) {
	tests := []struct {
		name    string
		cfg     *Config
		wantErr bool
	}{
		{
			// The dev exemption falls out of rule 1 exactly as
			// checkProdExposure's does: dev keeps booting with whatever
			// posture it likes, which is what keeps the quickstart alive.
			name:    "dev env with a disable URL is accepted",
			cfg:     &Config{Env: EnvDev, DatabaseURL: "postgres://lever@localhost:5432/lever?sslmode=disable"},
			wantErr: false,
		},
		{
			// AGENTS.md's "runs with no Postgres" invariant (D3): no leg
			// configured, nothing to vouch for, untouched by construction.
			name:    "prod env with no database URL is accepted",
			cfg:     &Config{Env: EnvProd},
			wantErr: false,
		},
		{
			name:    "prod env with verify-full and a root cert is accepted",
			cfg:     &Config{Env: EnvProd, DatabaseURL: "postgres://lever@db.internal:5432/lever?sslmode=verify-full&sslrootcert=/etc/lever/db-ca.pem"},
			wantErr: false,
		},
		{
			name:    "prod env with an explicit disable is refused",
			cfg:     &Config{Env: EnvProd, DatabaseURL: "postgres://lever@db.internal:5432/lever?sslmode=disable"},
			wantErr: true,
		},
		{
			name:    "prod env with no sslmode at all is refused (pgx's prefer default)",
			cfg:     &Config{Env: EnvProd, DatabaseURL: "postgres://lever@db.internal:5432/lever"},
			wantErr: true,
		},
		{
			name:    "prod env with require alone is refused (encrypt-only)",
			cfg:     &Config{Env: EnvProd, DatabaseURL: "postgres://lever@db.internal:5432/lever?sslmode=require"},
			wantErr: true,
		},
		{
			name:    "prod env with require plus a root cert is accepted",
			cfg:     &Config{Env: EnvProd, DatabaseURL: "postgres://lever@db.internal:5432/lever?sslmode=require&sslrootcert=/x"},
			wantErr: false,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := checkDatabaseTLS(tc.cfg)
			if tc.wantErr && err == nil {
				t.Fatal("checkDatabaseTLS = nil, want a refusal")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("checkDatabaseTLS = %v, want nil", err)
			}
		})
	}
}

func TestCheckDatabaseTLSRefusalDoesNotEchoTheURL(t *testing.T) {
	// THE LEAK TEST. The refusal message must contain neither the password,
	// nor the host, nor the scheme — mirroring cmd/lever's
	// TestRewrapValidatesTheDatabaseEnvVarsOnTheNewKeySuppliedBranch, which
	// forbids "s3cret" and its own scheme literal. Cited by NAME, not by line:
	// the assertion moved when a test was inserted above it.
	//
	// SCOPE: the assertion forbids the PASSWORD, the HOST and the SCHEME —
	// never the mode names. The Detail MUST name "verify-full", "verify-ca",
	// "sslrootcert" and the literal "system", because those are the ways out,
	// not the operator's value: a test that forbade mode names would demand a
	// guard that cannot name its own escapes. A reader who greps the message
	// for "sslrootcert" and finds it must read this comment, not file a bug.
	cfg := &Config{
		Env:            EnvProd,
		DatabaseURL:    "postgres://lever:s3cret@db.internal:5432/lever?sslmode=disable",
		TrustedProxies: nil,
	}
	err := checkDatabaseTLS(cfg)
	if err == nil {
		t.Fatal("checkDatabaseTLS = nil, want a refusal")
	}
	msg := err.Error()
	// The URL is a secret: its userinfo carries the password, so neither the
	// password nor the host nor the scheme may appear anywhere in the
	// rendered error.
	if strings.Contains(msg, "s3cret") || strings.Contains(msg, "db.internal") || strings.Contains(msg, "postgres://") {
		t.Errorf("the error must never echo the database URL's password, host or scheme, got %q", msg)
	}
	// Value == "" is asserted EXPLICITLY: that is the field the no-echo
	// discipline actually lives in — Error() renders Value as "(got %q)"
	// (config.go:81-83) — and a Detail-only check would miss a future
	// regression that repopulated it.
	if err.Value != "" {
		t.Errorf("Error.Value = %q, want \"\": the URL is a secret and Value is only ever populated for non-sensitive variables", err.Value)
	}
}

func TestCheckDatabaseTLSNamesEveryEscape(t *testing.T) {
	// Five strings, and they must stay DISTINCT ACTIONS: one clause each, so
	// deleting a clause reddens this slice — config_prod_test.go:31-45's
	// rule. The slice is the plan's, verbatim.
	escapes := []string{
		"verify-full",        // add verify-full ...
		"verify-ca",          // ... or verify-ca ...
		"sslrootcert=system", // ... or the system trust store ...
		keyDatabaseURL,       // ... or name the variable itself ...
		"root certificate",   // ... and name sslrootcert=/path/to/ca.pem as an escape
	}
	// The two properties that make THIS test and the leak test meaningful
	// rather than vacuous: the slice is non-empty AND disjoint from the leak
	// test's forbidden set (s3cret, db.internal, postgres://). One test
	// proves the guard names its escapes; the other proves it does not name
	// the operator's value. An empty or overlapping slice would satisfy both
	// by accident — this asserts the overlap never happens.
	if len(escapes) == 0 {
		t.Fatal("the escapes slice is empty: the assertions below would pass vacuously")
	}
	cfg := &Config{
		Env:         EnvProd,
		DatabaseURL: "postgres://lever:s3cret@db.internal:5432/lever?sslmode=disable",
	}
	err := checkDatabaseTLS(cfg)
	if err == nil {
		t.Fatal("checkDatabaseTLS = nil, want a refusal")
	}
	msg := err.Error()
	for _, escape := range escapes {
		for _, forbidden := range []string{"s3cret", "db.internal", "postgres://"} {
			if strings.Contains(escape, forbidden) {
				t.Fatalf("escape %q overlaps the leak test's forbidden set %q", escape, forbidden)
			}
		}
		if !strings.Contains(msg, escape) {
			t.Errorf("the refusal must contain the escape %q — deleting a clause must redden this test; got %q", escape, msg)
		}
	}
}

func TestCheckDatabaseTLSRefusalNamesTheVariable(t *testing.T) {
	// The operator has to be able to find the variable the refusal is about:
	// Key is LEVER_DATABASE_URL, rendered by Error() into the message.
	cfg := &Config{
		Env:         EnvProd,
		DatabaseURL: "postgres://lever@localhost:5432/lever?sslmode=disable",
	}
	err := checkDatabaseTLS(cfg)
	if err == nil {
		t.Fatal("checkDatabaseTLS = nil, want a refusal")
	}
	if err.Key != keyDatabaseURL {
		t.Errorf("Error.Key = %q, want %q", err.Key, keyDatabaseURL)
	}
	if !strings.Contains(err.Error(), keyDatabaseURL) {
		t.Errorf("the rendered refusal must name %q so the operator can find the variable, got %q", keyDatabaseURL, err.Error())
	}
}

// TestLoadRefusesADatabaseTLSPostureProdCannotVerify is the WIRING test, and
// the whole file above drives the RULE directly. It belongs HERE rather than
// beside its sibling in config_test.go because the wiring of checkDatabaseTLS
// is this rule's subject: its siblings in config_test.go
// (TestLoadAcceptsEveryProdExposureShape and TestLoadRefusesEveryProdExposureShape)
// walk checkProdExposure's compositions the same way, end to end
// through load(), and this is that shape applied to the second guard. Stdlib
// testing only.
//
// WHAT ONLY load() CAN PROVE. Every test above calls checkDatabaseTLS(cfg)
// with a hand-built Config, so all of them would still pass if the call site
// in config_load.go were missing, ran BEFORE cfg.Env was resolved, or were
// overwritten by a later assignment. Three properties are therefore asserted
// here and nowhere else:
//
//  1. the call site is REACHABLE — a prod + https base URL passes
//     checkProdExposure and then still refuses the database leg;
//  2. it runs AFTER cfg.Env is resolved — the refusal names
//     LEVER_DATABASE_URL rather than reporting EnvDev's acceptance, so the
//     rule is not reading the default EnvDev;
//  3. it does not OVERWRITE a refusal already recorded — an earlier failure
//     stays the reported one, so a boot is one refusal at a time. The second
//     subtest pins that; the honest limit on how much it proves is measured
//     and stated in that subtest's own comment rather than left implicit.
func TestLoadRefusesADatabaseTLSPostureProdCannotVerify(t *testing.T) {
	// LEVER_BASE_URL is https://db.example.com so that checkProdExposure's
	// third acceptance (an https base URL) PASSES and the guard hands the boot
	// to the database-leg rule instead of refusing first. The address stays on
	// its default (":8080", every interface), which the https base URL excuses
	// — the same composition TestLoadRefusesEveryProdExposureShape's row
	// asserts is refused for a NON-https base URL.
	const prodWithVerifiedPublicLeg = "https://db.example.com"

	t.Run("a prod boot with a verified public leg still refuses an unverifiable database leg", func(t *testing.T) {
		cfg, err := load(fakeEnv(map[string]string{
			"LEVER_ENV":          "prod",
			"LEVER_BASE_URL":     prodWithVerifiedPublicLeg,
			"LEVER_DATABASE_URL": "postgres://lever:sup3rs3cret@db.internal:5432/lever?sslmode=disable",
		}))
		// The call site is reachable: nothing else in this environment is
		// wrong, so a nil error means the rule never ran at all.
		if err == nil {
			t.Fatalf("load() returned no error for a prod boot whose LEVER_DATABASE_URL names sslmode=disable "+
				"(cfg %#v), want a refusal naming %s — the guard is not wired into load()", cfg, keyDatabaseURL)
		}
		var cfgErr *Error
		if !errors.As(err, &cfgErr) {
			t.Fatalf("load() returned %v, want a typed *Error", err)
		}
		if cfgErr.Key != keyDatabaseURL {
			t.Errorf("Error.Key = %q, want %q", cfgErr.Key, keyDatabaseURL)
		}
		// The refusal must name the posture rule, not merely the variable: a
		// scheme rejection (ValidateDatabaseURL) also names keyDatabaseURL and
		// would satisfy the assertion above while proving nothing about TLS.
		if !strings.Contains(err.Error(), "cannot verify") {
			t.Errorf("error %q does not state the TLS rule", err.Error())
		}
		if cfgErr.Value != "" {
			t.Errorf("Error.Value = %q, want \"\": the URL carries a password and load() must not echo it "+
				"(Error() renders Value as \"(got %%q)\")", cfgErr.Value)
		}
	})

	t.Run("an earlier failure is reported instead, so the two guards keep their order", func(t *testing.T) {
		// LEVER_ADDRESS is validated first (keyAddress's setter precedes every
		// guard in load()), and it fails on a value that is not a host:port
		// pair. The bad database leg is present and would be refused too, so
		// the assertion below is the one config_load.go's comment promises:
		// the reported refusal is the EARLIER one, and a boot is one refusal at
		// a time, naming the listener rather than the database.
		//
		// MEASURED, AND THE MEASUREMENT IS PART OF THE TEST'S HONESTY: today
		// the two guards' relative order is REDUNDANT, because a non-loopback
		// listener with no declared proxy fails checkProdExposure's third
		// acceptance too — so either order reports this same key. What this
		// subtest actually pins is the `l.err == nil` form itself, i.e. "a
		// guard never OVERWRITES a refusal already recorded". Dropping that
		// `if` from either guard is a real reordering of the two refusals, and
		// this is the subtest that notices: measured against a mutant that made
		// checkDatabaseTLS's block unconditional and hoisted it above
		// checkProdExposure, this subtest still passed (both guards then refuse
		// the same composition and the last write wins with the same key), so
		// the redundancy is stated rather than papered over. A future
		// composition where the two guards disagree — a plaintext base URL
		// behind a declared proxy, say — is the case this subtest will catch
		// the moment such a guard is added.
		_, err := load(fakeEnv(map[string]string{
			"LEVER_ENV":          "prod",
			"LEVER_BASE_URL":     prodWithVerifiedPublicLeg,
			"LEVER_ADDRESS":      "not-a-host:port-pair",
			"LEVER_DATABASE_URL": "postgres://lever:sup3rs3cret@db.internal:5432/lever?sslmode=disable",
		}))
		if err == nil {
			t.Fatal("load() returned no error for a malformed LEVER_ADDRESS, want a refusal")
		}
		var cfgErr *Error
		if !errors.As(err, &cfgErr) {
			t.Fatalf("load() returned %v, want a typed *Error", err)
		}
		if cfgErr.Key != keyAddress {
			t.Errorf("Error.Key = %q, want %q: the per-variable setters and the prod-exposure guard run "+
				"BEFORE checkDatabaseTLS, and a guard must not overwrite a refusal already recorded",
				cfgErr.Key, keyAddress)
		}
	})
}
