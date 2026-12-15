// The database-leg TLS guard's CLASSIFICATION tests: isVerifyingTLSMode's
// verdict for an (sslmode, sslrootcert) pair, and databaseTLSIsVerifying's read
// of a URL's query. Split out of config_dbtls_test.go, which had crossed
// AGENTS.md's ~600-line tripwire when the repeated-key and system-trust-store
// cases landed in it; the rule itself is unchanged, and this file's two
// subjects are the two layers below the guard. Its siblings:
// config_dbtls_test.go (the guard and load()'s wiring of it) and
// config_dbtls_message_test.go (the refusal's wording).
//
// Stdlib testing only, per AGENTS.md.
package config

import "testing"

// TestIsVerifyingTLSModeAcceptsTheSystemTrustStore is FINDING 2, and the one
// row of the pair above that was previously WRONG.
//
// The predicate used to answer false for ("", "system"), which contradicted
// two documents that told operators the opposite: checkDatabaseTLS's own
// Detail ("or use sslrootcert=system if the CA is in the system trust store")
// and docs/deployment.md §3's way 2 ("it satisfies the rule on its own"). An
// operator who followed the error message's own advice was refused again.
//
// WHY ACCEPTING IS THE CORRECT ANSWER, and it is a measurement, not a reading:
// inside pgx's configTLS the `if sslrootcert == "system"` branch at
// pgconn/config.go:957 loads x509.SystemCertPool() and then UNCONDITIONALLY
// assigns `sslmode = "verify-full"` at :965 — no guard on the incoming
// sslmode, and it runs BEFORE the switch at :984. So the pair ("", "system")
// reaches that switch as verify-full, i.e. Go's default verifier with
// InsecureSkipVerify left false and ServerName set (config.go:1035-1036).
//
// MEASURED against pgx/v5@v5.13.0 (this repo's pinned version) rather than
// inferred from the source: ParseConfig of
// `postgres://lever@db.internal:5432/lever?sslrootcert=system` (PGSSLMODE,
// PGSSLROOTCERT, PGSSLCERT and PGSERVICE unset, so the URL is the only source)
// yields TLSConfig with InsecureSkipVerify=false, VerifyPeerCertificate=nil
// and ServerName="db.internal" — the SAME shape the control
// `?sslmode=verify-full` yields. The promotion does apply when sslmode is
// ABSENT; :937-940's `prefer` default is applied at :938, before :957, and
// :965 then overwrites it.
//
// The other rows pin the boundary of the same promotion, because a predicate
// that accepted system for every sslmode would be a wider claim than pgx
// makes: `sslmode=disable` returns at :985-986, which is the switch arm
// chosen by the sslmode value :965 just wrote, so `disable` still wins and
// `sslrootcert=system` beside it does NOT verify anything.
func TestIsVerifyingTLSModeAcceptsTheSystemTrustStore(t *testing.T) {
	tests := []struct {
		name        string
		sslmode     string
		sslrootcert string
		want        bool
	}{
		// The exact pair the refusal's Detail recommends. This is the row
		// that was false, and the one whose falsity contradicted the message
		// an operator was told to follow.
		{name: "an absent sslmode with sslrootcert=system is promoted to verify-full", sslmode: "", sslrootcert: "system", want: true},
		// Spelled the way an operator types it: pgx compares the raw string
		// at :957, so only the bare literal promotes.
		{name: "sslrootcert=system with an explicit verify-full", sslmode: "verify-full", sslrootcert: "system", want: true},
		{name: "sslrootcert=system with verify-ca", sslmode: "verify-ca", sslrootcert: "system", want: true},
		{name: "sslrootcert=system with require (both promotions land on verify-full)", sslmode: "require", sslrootcert: "system", want: true},
		// The boundary. `disable` returns from the switch at :985-986, so a
		// root cert of any kind — system or a path — cannot rescue it.
		{name: "sslrootcert=system does not rescue disable", sslmode: "disable", sslrootcert: "system", want: false},
		// And `prefer`/`allow` never reach :957's promotion at all: :965
		// overwrites sslmode with verify-full BEFORE the switch, so they do
		// promote too. Pinned because it is surprising: a `prefer` URL that
		// also names sslrootcert=system is NOT unverified.
		{name: "sslrootcert=system promotes prefer too (the promotion precedes the switch)", sslmode: "prefer", sslrootcert: "system", want: true},
		{name: "sslrootcert=system promotes allow too", sslmode: "allow", sslrootcert: "system", want: true},
		// A file path is NOT `system`, so the require rule (promote to
		// verify-ca only) governs it — asserted here so the two promotions
		// cannot be conflated by a future reader.
		{name: "a CA file path with prefer is not promoted (only the literal system is)", sslmode: "prefer", sslrootcert: "/etc/lever/db-ca.pem", want: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := isVerifyingTLSMode(tc.sslmode, tc.sslrootcert); got != tc.want {
				t.Errorf("isVerifyingTLSMode(%q, %q) = %v, want %v", tc.sslmode, tc.sslrootcert, got, tc.want)
			}
		})
	}
}

// TestDatabaseTLSIsVerifyingRefusesARepeatedKey is FINDING 1, and it is the
// SECURITY half of the pair: the predicate used to read the query with
// url.Values.Get, which returns the FIRST occurrence of a repeated key, while
// pgx honours the LAST (parseURLQueryParams assigns `settings[key] = value`
// once per pair, pgconn/parse_url.go:281, under a comment that says
// "last occurrence wins" at :222). Measured against pgx/v5@v5.13.0 on this
// repo's own module graph:
//
//	?sslmode=verify-full&sslmode=disable    Get -> "verify-full"   pgx -> TLSConfig nil (PLAINTEXT)
//	?sslmode=disable&sslmode=verify-full    Get -> "disable"       pgx -> verify-full
//
// The second row is an over-REFUSAL: safe, merely strict. The FIRST is an
// over-ACCEPT — prod would have booted and talked to the database with no TLS
// at all. This rule may not reimplement pgx's parser to find out which
// occurrence wins, so it refuses either ordering: refusing is the only answer
// that needs no fork of pgx.
//
// The `ssl=true` alias rows are the same defect from the other direction and
// were found by the same measurement rather than by reading. pgx's alias
// (parse_url.go:284-289) rewrites a trailing `ssl=true` to sslmode=require,
// so a URL whose sslmode reads verify-full through Get() can still land pgx in
// require — MEASURED: `?sslmode=verify-full&ssl=true` parses to an
// UNVERIFIED config (InsecureSkipVerify=true, no root CA), while
// `?ssl=true&sslmode=verify-full` parses to verify-full. Same URL text read by
// the same one-key rule, two outcomes, and the ordering decides. The rule
// cannot see the alias in a query read, so a repeated ssl-family key refuses;
// a single `sslmode=verify-full&ssl=true` is a THIRD defect this rule does not
// close, and databaseTLSIsVerifying's doc comment names it as the residual.
func TestDatabaseTLSIsVerifyingRefusesARepeatedKey(t *testing.T) {
	const base = "postgres://lever@db.internal:5432/lever"
	tests := []struct {
		name string
		url  string
		want bool
	}{
		{
			// THE HOLE. pgx connects with TLSConfig == nil — no TLS at all —
			// while a first-occurrence read classifies the URL as verify-full.
			name: "a verify-full-first repeat is refused, not accepted as verify-full",
			url:  base + "?sslmode=verify-full&sslmode=disable",
			want: false,
		},
		{
			// The over-refusal this rule keeps refusing: pgx WOULD have
			// connected verified, and refusing is still the safe answer.
			name: "a disable-first repeat is refused too",
			url:  base + "?sslmode=disable&sslmode=verify-full",
			want: false,
		},
		{
			name: "a require-first repeat is refused",
			url:  base + "?sslmode=require&sslmode=verify-full",
			want: false,
		},
		{
			// A repeat of the SAME verifying value is harmless in pgx, but
			// refusing it costs nothing and keeps the rule to one shape
			// instead of a table of value-aware exceptions.
			name: "a repeated verify-full is refused as ambiguous rather than waved through",
			url:  base + "?sslmode=verify-full&sslmode=verify-full",
			want: false,
		},
		{
			// The same ambiguity in the root cert: a repeated sslrootcert
			// leaves the guard unable to say WHICH CA pgx will read, and a
			// wrong CA is a wrong authority, so it refuses.
			name: "a repeated sslrootcert is refused even with a verifying sslmode",
			url:  base + "?sslmode=verify-full&sslrootcert=/etc/lever/a.pem&sslrootcert=/etc/lever/b.pem",
			want: false,
		},
		{
			name: "a repeated sslrootcert is refused without an sslmode",
			url:  base + "?sslrootcert=/etc/lever/a.pem&sslrootcert=/etc/lever/b.pem",
			want: false,
		},
		{
			name: "a repeated ssl=true alias is refused rather than read as one spelling",
			url:  base + "?ssl=true&ssl=true&sslmode=verify-full",
			want: false,
		},
		{
			// The control, asserted in the same table so a table that
			// refused everything could not pass it.
			name: "a single spelling of a verifying posture is still vouched for",
			url:  base + "?sslmode=verify-full&sslrootcert=/etc/lever/db-ca.pem",
			want: true,
		},
		{
			name: "sslrootcert=system on its own is vouched for",
			url:  base + "?sslrootcert=system",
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
