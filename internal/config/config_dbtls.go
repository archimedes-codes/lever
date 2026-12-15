// The database leg's TLS posture: the prod-only refusal for a
// LEVER_DATABASE_URL whose TLS lever cannot vouch for. One subject,
// mirroring config_dbtls_test.go (AGENTS.md's one-subject-per-file rule).
//
// Why not config_database.go: that file's seam is "a validator another
// package must share" — its two exported functions exist because
// `lever rewrap` calls them from outside this package. All three functions
// here are UNEXPORTED (D5): nothing outside internal/config calls this rule,
// so putting them there would falsify that header's claim about this file's
// exported validators. Keeping them out is what makes that claim stay true.
//
// Why not config_prod.go: checkProdExposure is one subject — the HTTP
// listener's exposure — and this is another. Same guard shape, different
// field, so a separate file rather than a sixth rule bolted onto the
// existing one. The written record is ADR 0013.

package config

import (
	"net/url"
	"strings"
)

// isVerifyingTLSMode classifies an (sslmode, sslrootcert) pair: true only
// when the pair verifies something, false when lever cannot vouch for it.
//
// sslmode is compared case-sensitively against the LOWER-CASE literals pgx
// accepts, because pgx normalises nothing — `sslmode=VERIFY-FULL` hits
// pgx's default arm and fails to parse (pgconn/config.go:1037-1038), so an
// upper-case spelling is a pgx rejection, not a classification.
//
//   - "verify-ca" and "verify-full" verify the chain ("verify-full" also
//     checks the hostname, pgconn/config.go:1035-1036): true with or without
//     a root cert.
//   - "require" is true ONLY when a root cert is present, mirroring pgx's
//     own rule: `require` sets InsecureSkipVerify unless sslrootcert != "",
//     in which case it `goto nextCase`s into verify-ca
//     (pgconn/config.go:989-997). require alone encrypts without verifying.
//   - "" is false because pgx DEFAULTS an absent sslmode to `prefer` —
//     unverified TLS with a plaintext fallback (pgconn/config.go:937-940,
//     :1092-1094) — not because empty means plaintext. "disable", "allow",
//     "prefer", and anything unrecognised are likewise false.
//
// An unrecognised value returning false is NOT a rejection by this
// predicate: pgx refuses it first at ParseConfig, and duplicating that check
// here would fork pgx's validation. false means only "lever will not vouch
// for it", which is why the prod refusal's Detail names LEVER_DATABASE_URL
// rather than any particular sslmode value.
func isVerifyingTLSMode(sslmode, sslrootcert string) bool {
	switch sslmode {
	case "verify-ca", "verify-full":
		return true
	case "require":
		// A root cert promotes require to verify-ca inside pgx
		// (pgconn/config.go:990-997); without one it is encrypt-only.
		return strings.TrimSpace(sslrootcert) != ""
	default:
		return false
	}
}

// databaseTLSIsVerifying reports whether the TLS posture in a connection URL
// is one lever can vouch for, by reading the URL's QUERY alone.
//
// A parse error returns false and is never propagated: ValidateDatabaseURL
// already owns the scheme, and a URL that fails url.Parse here has passed
// that scheme check anyway, so it is a malformed-URL case pgx will name.
//
// THERE IS NO UNIX-SOCKET EXEMPTION HERE, and that is a measured decision
// rather than an oversight. Two candidate implementations were tried and BOTH
// are dead code. (1) strings.HasPrefix(u.Hostname(), "/") cannot fire:
// parseAuthority strips everything from the first / after the @, so
// `postgres://lever@/var/run/postgresql/lever` and `postgres:///var/run/…`
// both give Host == "" and Hostname() == "" (the path lands in u.Path), and a
// percent-encoded socket path (`%2Fvar%2Frun%2F…`) fails url.Parse outright
// with `invalid URL escape "%2F"`. (2) The same test on the authority as
// written also cannot fire, for the opposite reason: the authority ENDS at
// the first /, so a / can never appear at its front. A URL-shaped predicate
// cannot express pgx's socket rule because PGX DOES NOT DECIDE "socket vs
// TCP" FROM THE URL EITHER — it decides from defaultHost()'s os.Stat walk
// (pgconn/defaults.go:92-106) AFTER parsing. Measured against v5.13.0, both
// `postgres://lever@/lever` and `postgres:///var/run/postgresql/lever`
// resolve to Host == "/tmp" and pgx discards every TLS setting; mirroring
// that from a validator would mean os.Stat-ing the filesystem at config
// time, which this plan refuses (D4) — do not "fix" this by resolving an
// empty authority through defaultHost().
//
// CONSEQUENCE: lever's prod rule cannot tell a socket from a TCP connection,
// so it refuses an authority-less or socket-shaped URL in prod rather than
// exempting it. That is fail-closed and it is the honest reading: an
// operator on a same-host socket in prod sets an explicit
// sslmode=verify-full&sslrootcert=… (which classifies true and boots) or
// runs with LEVER_ENV=dev. A reader who expects a socket exemption and does
// not find one should read this paragraph, not file a bug.
//
// THE ssl=true ALIAS: pgx's URI parser rewrites a trailing ssl=true to
// sslmode=require (pgconn/parse_url.go:284-289), but only when ssl is the
// LAST of the two keys. So `?sslmode=verify-full&ssl=true` keeps verify-full,
// while a bare `?ssl=true` leaves settings["sslmode"] unset and pgx falls to
// its prefer default. Either way u.Query().Get("sslmode") reads "" for a bare
// ?ssl=true, which classifies as absent → false → refused in prod. That is
// the right outcome (bare require is refused too), and it falls out of the
// query read with no special case — but the two spellings arriving in the
// other order behave differently inside pgx, so note the asymmetry.
//
// TWO FAIL-CLOSED DIVERGENCES between url.Parse and pgx, both verified:
// (i) where the query REPEATS sslmode, url.Values.Get reads the FIRST
// occurrence while pgx honours the LAST (pgconn/parse_url.go:222, "last
// occurrence wins"), so `?sslmode=require&sslmode=verify-full` classifies as
// refused while pgx would have connected verified; (ii) a percent-encoded
// socket path (sslrootcert=%2Fvar%2Frun%2F…, or a host of %2Fvar/run/…)
// fails url.Parse outright and returns false, which pgx would have accepted.
// Both make lever refuse a URL it might otherwise have allowed — the safe
// direction — and neither needs code, only this comment, so the next reader
// does not "fix" the direction.
//
// THE BLIND SPOT, named not hidden: this reads the URL ONLY. It cannot see
// PGSSLMODE, PGSERVICE, PGSERVICEFILE or ~/.postgresql/root.crt — pgx merges
// defaults < env < service < URL (pgconn/config.go:455, :739-779) and
// discards sslmode after parsing (:543 excludes it from RuntimeParams;
// Config has no field for it). An operator can therefore still defeat the
// rule with PGSSLMODE=disable, and docs/deployment.md says so. This is a
// NAMED LIMIT, not a bug to fix here: closing it needs
// pgxpool.ParseConfigWithOptions and ParseConfigOptions.ConnStringAllowedKeys,
// which is the pool-side placement this plan rejected.
func databaseTLSIsVerifying(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	return isVerifyingTLSMode(u.Query().Get("sslmode"), u.Query().Get("sslrootcert"))
}

// checkDatabaseTLS refuses, in prod only, a configured database URL whose
// TLS lever cannot verify: the cross-field guard for the DATABASE leg, in
// checkProdExposure's exact shape, called from load()'s tail AFTER every
// per-variable setter has run — which is the whole reason the rule is a
// cross-field guard: unlike the l.field(keyDatabaseURL) setter it CAN read
// cfg.Env, whose setter is registered at config_load.go:159 — nine lines after
// LEVER_DATABASE_URL's own, at :150. (Read from here rather than from that
// setter, because a setter would read the default EnvDev and make every prod
// URL look like dev's.)
//
// Three load-bearing sentences:
//
//   - PROD-ONLY (D1/D6): the dev exemption falls out of rule 1 exactly as
//     checkProdExposure's does, so the documented quickstart and the
//     test suite keep booting on EnvDev.
//   - ABSENT COUNTS AS NON-VERIFYING (D3): an empty LEVER_DATABASE_URL is
//     NOT a refusal — the server must run with no Postgres (AGENTS.md's
//     invariant), untouched by construction. It is the CONFIGURED leg whose
//     posture is judged.
//   - THE TWO NAMED LIMITS: lever cannot tell a Unix socket from a TCP
//     connection, so this refuses a socket-shaped or authority-less URL
//     rather than exempting it — fail-closed (D4, see
//     databaseTLSIsVerifying); and the PGSSLMODE blind spot — an operator can
//     still downgrade via the environment, which docs/deployment.md says
//     out loud.
//
// Value is deliberately LEFT EMPTY: the URL carries its password in the
// userinfo, Error() renders Value as "(got %q)" (config.go:81-83), and the
// Value field's rule is that it is only ever populated for NON-SENSITIVE
// variables (config.go:66-68; config_load.go's keyDatabaseURL setter says
// the same about this key).
//
// The Detail names the variable and states the RISK rather than echoing the
// operator's value, then names the escapes as distinct clauses — the pattern
// config_prod.go:110-119 uses. The Detail necessarily contains "verify-full",
// "verify-ca", "sslrootcert" and the literal "system": those are the ways
// out, not the operator's value, and quoting them is the point of naming
// escapes (config_prod.go:85-93's rule). The leak test
// (config_dbtls_test.go) is scoped to the password, host and scheme, never
// the mode names, for exactly this reason.
func checkDatabaseTLS(cfg *Config) *Error {
	if cfg.Env != EnvProd {
		return nil
	}
	if cfg.DatabaseURL == "" {
		// AGENTS.md's "runs with no Postgres" invariant: no leg configured,
		// nothing to vouch for. Untouched by construction (D3).
		return nil
	}
	if databaseTLSIsVerifying(cfg.DatabaseURL) {
		return nil
	}
	return &Error{
		Key:    keyDatabaseURL,
		Reason: ReasonInvalid,
		// No Value: the URL is a secret whose userinfo carries the password.
		Detail: "must not carry a database leg whose TLS lever cannot verify " +
			"when LEVER_ENV=prod, because the leg would cross the network " +
			"unverified: names no verifying sslmode, or names " +
			"require/prefer/allow/disable without a root certificate. " +
			"Add sslmode=verify-full (or verify-ca) plus " +
			"sslrootcert=/path/to/ca.pem to " + keyDatabaseURL + "; or use " +
			"sslrootcert=system if the CA is in the system trust store; or " +
			"leave " + keyDatabaseURL + " empty if this deployment should " +
			"run without a database",
	}
}
