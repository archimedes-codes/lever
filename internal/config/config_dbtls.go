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
// sslrootcert == "system" OVERRIDES all of the above, and that ordering is
// pgx's rather than this file's choice. Inside configTLS the
// `if sslrootcert == "system"` branch at pgconn/config.go:957 loads
// x509.SystemCertPool() and then assigns `sslmode = "verify-full"` at :965
// UNCONDITIONALLY — there is no guard on the incoming sslmode, and the
// assignment happens before the switch at :984 — so the pair reaches the
// switch as verify-full whatever came in. `prefer` is no exception: :938's
// default-to-prefer runs BEFORE :957, and :965 then overwrites it.
// MEASURED against the pinned v5.13.0, not read off the source:
// ParseConfig of `postgres://lever@db.internal:5432/lever?sslrootcert=system`
// (PGSSLMODE / PGSSLROOTCERT / PGSSLCERT / PGSERVICE unset) yields
// InsecureSkipVerify=false, VerifyPeerCertificate=nil, ServerName="db.internal"
// — the identical shape the control `?sslmode=verify-full` yields.
//
// That is why `sslrootcert=system` classifies TRUE on its own, with no
// sslmode: it is the escape the refusal's own Detail names, and a predicate
// that refused it would make the message recommend a URL the rule rejects.
//
// The override has exactly ONE boundary, and it is worth knowing because it
// looks like a bug in pgx rather than in the reading: "disable" returns at
// :985-986 and the switch is entered with the value :965 just wrote, so
// `sslmode=disable&sslrootcert=system` is NOT rescued — the TLS config is nil
// and the connection is plaintext. Verified: pgx leaves TLSConfig nil for that
// URL. The `case "disable"` above therefore stays ahead of the system check
// rather than after it.
//
// An unrecognised value returning false is NOT a rejection by this
// predicate: pgx refuses it first at ParseConfig, and duplicating that check
// here would fork pgx's validation. false means only "lever will not vouch
// for it", which is why the prod refusal's Detail names LEVER_DATABASE_URL
// rather than any particular sslmode value.
func isVerifyingTLSMode(sslmode, sslrootcert string) bool {
	// pgx's promotion, in pgx's own order (pgconn/config.go:957-965): the
	// literal "system" loads the system trust pool and rewrites sslmode to
	// verify-full before the switch below ever runs. Compared as the bare
	// literal, trimmed the way pgx's settings reach it, and NOT case-folded —
	// pgx compares `sslrootcert == "system"` at :957 with no normalisation, so
	// `sslrootcert=SYSTEM` does not promote there either.
	if sslmode != "disable" && strings.TrimSpace(sslrootcert) == "system" {
		return true
	}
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

// sslFamilyKeys are the query keys that decide the leg's TLS posture, checked
// for REPEATS by databaseTLSIsVerifying. Two of them are read by value; the
// third is not read at all.
//
//   - "sslmode" and "sslrootcert" decide the classification above.
//   - "ssl" is checked because pgx's URI parser rewrites it (see
//     databaseTLSIsVerifying), so a query that spells it alongside an explicit
//     sslmode can land pgx somewhere the query read does not predict.
//
// Key spellings are matched EXACTLY as a URL query spells them, and that is
// not an oversight: pgx canonicalises a connection-string key through
// canonicalConnStringKey (pgconn/config.go:141-146) and connStringKeyAliases
// holds exactly ONE entry — "dbname" -> "database" — so no alias can fold a
// differently-spelled `sslmode` or `sslrootcert` into these keys behind this
// rule's back. There is no `SSLMODE` spelling to catch here, in a URL query or
// anywhere else: the PGSSLMODE name is pgx's ENVIRONMENT mapping
// (:739-779), and it is limit 1 in docs/deployment.md, not a query-key alias.
var sslFamilyKeys = [...]string{"sslmode", "sslrootcert", "ssl"}

// databaseTLSIsVerifying reports whether the TLS posture in a connection URL
// is one lever can vouch for, by reading the URL's QUERY alone.
//
// A parse error returns false and is never propagated: ValidateDatabaseURL
// already owns the scheme, and a URL that fails url.Parse here has passed
// that scheme check anyway, so it is a malformed-URL case pgx will name.
//
// A REPEATED KEY IN THE SSL FAMILY REFUSES, fail closed, and the reason is a
// measured divergence in which occurrence wins — see the two-direction table
// below. The rule deliberately does NOT reimplement pgx's parser to find out
// which occurrence pgx will honour: mirroring it would fork pgx's query
// parser into a config validator, which is the same mistake the socket
// paragraph below refuses to make about os.Stat.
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
// THE SSL=true ALIAS, AND THE TWO WAYS IT BITES. pgx's URI parser rewrites a
// `ssl` key whose value is the literal "true" to sslmode=require
// (pgconn/parse_url.go:284-289), but only when ssl is the LAST of the two keys
// in the query. Both orderings were measured against the pinned v5.13.0, and
// the first is an OVER-ACCEPT the rule now refuses:
//
//	?sslmode=verify-full&ssl=true    Get("sslmode")="verify-full"  pgx => UNVERIFIED (require)
//	?ssl=true&sslmode=verify-full    Get("sslmode")="verify-full"  pgx => verify-full
//
// Same key, same read, opposite outcomes, and the ORDER decides which. A
// repeated `ssl` is therefore refused by the repeat rule above.
//
// A SINGLE `?sslmode=verify-full&ssl=true` is a THIRD defect and this rule
// does NOT close it: no key repeats, the query read says verify-full, and pgx
// connects unverified. Closing it means deciding the alias inside a query read
// — i.e. reimplementing parseURLQueryParams — which is the fork this rule
// refuses. So it is a NAMED RESIDUAL rather than a fix: the fail-closed
// posture the rule takes everywhere else, applied to a case where it cannot be
// applied. The honest options left to an operator who hits it are to drop the
// `ssl=` key and name the mode (docs/deployment.md §3), or to close the
// residual the way limit 1 is proposed to be closed — at the pool, with
// pgxpool.ParseConfigWithOptions. Do not "fix" it by parsing `ssl` here
// without re-reading that sentence first.
//
// A bare `?ssl=true` needs no special case at all: the query read gives
// sslmode "", which classifies as pgx's prefer default → false → refused in
// prod, which is the right outcome.
//
// THE REPEAT RULE'S TWO DIRECTIONS, and why both refuse. url.Values.Get
// returns the FIRST occurrence of a repeated key; pgx honours the LAST
// (parseURLQueryParams assigns `settings[key] = value` once per pair,
// pgconn/parse_url.go:281, under the comment "last occurrence wins" at :222).
// Measured against v5.13.0 with PGSSLMODE unset:
//
//	?sslmode=verify-full&sslmode=disable   Get -> "verify-full"   pgx => TLSConfig nil, PLAINTEXT
//	?sslmode=disable&sslmode=verify-full   Get -> "disable"       pgx => verify-full
//
// The FIRST row is the over-ACCEPT — the security hole: the guard says the leg
// is vouched for and prod boots and connects with NO TLS. The second row is an
// over-refusal: the guard says "cannot vouch" about a URL pgx would have
// connected verified, which is merely strict. Only the first row is dangerous,
// and a comment that named only it was half the truth — a reader who tried the
// inverse would have found the comment wrong and "fixed" the direction.
//
// So the rule refuses EITHER ordering. It cannot know which occurrence pgx
// will honour without becoming pgx's parser, and refusing is the answer that
// needs no fork: an operator who means it spells the key once.
//
// TWO FAIL-CLOSED DIVERGENCES between url.Parse and pgx remain, both verified,
// both over-REFUSALS (the safe direction, so neither needs code): (i) a
// percent-encoded socket path (sslrootcert=%2Fvar%2Frun%2F…, or a host of
// %2Fvar/run/…) fails url.Parse outright and returns false, which pgx would
// have accepted; (ii) the repeat rule above, in its over-refusing direction.
// The over-accepting direction of (ii) is closed by refusing.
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
	query := u.Query()
	// Fail closed on a repeated key in the ssl family. len() > 1 covers the
	// over-accept above without reading either value's order, and it covers a
	// repeated sslrootcert for the same reason: a wrong CA is a wrong
	// authority, and the guard cannot say which one pgx reads.
	for _, key := range sslFamilyKeys {
		if len(query[key]) > 1 {
			return false
		}
	}
	return isVerifyingTLSMode(query.Get("sslmode"), query.Get("sslrootcert"))
}

// checkDatabaseTLS refuses, in prod only, a configured database URL whose
// TLS lever cannot verify: the cross-field guard for the DATABASE leg, in
// checkProdExposure's exact shape, called from load()'s tail AFTER every
// per-variable setter has run — which is the whole reason the rule is a
// cross-field guard: unlike the l.field(keyDatabaseURL) setter it CAN read
// cfg.Env, whose setter (l.field(keyEnv, ...)) is registered after
// LEVER_DATABASE_URL's own setter in config_load.go's load() function.
// (Read from here rather than from that setter, because a setter would read
// the default EnvDev and make every prod URL look like dev's.)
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
//   - THE THREE NAMED LIMITS: lever cannot tell a Unix socket from a TCP
//     connection, so this refuses a socket-shaped or authority-less URL
//     rather than exempting it — fail-closed (D4, see
//     databaseTLSIsVerifying); a repeated ssl-family key refuses whatever its
//     values are, because which occurrence pgx honours is not knowable from a
//     query read; and the PGSSLMODE blind spot — an operator can still
//     downgrade via the environment, which docs/deployment.md says out loud.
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
//
// TWO SENTENCES IN THERE ARE LOAD-BEARING AND BOTH WERE WRONG ONCE. The
// "sslrootcert=system … on its own it is enough" clause is now true: the
// predicate accepts it (isVerifyingTLSMode's promotion paragraph), where it
// used to refuse the very URL the message recommended. And the
// "spells one of those keys more than once" clause names the third refusal
// path, so an operator who repeated a key is told why rather than being sent
// back to re-check a posture that was already right.
//
// The Detail MUST stay in sync with docs/deployment.md §2, which quotes it
// verbatim in a fenced block: a wording change that lands only here leaves the
// operator's search-for-the-message-in-journald instruction pointing at text
// that no longer exists.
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
			"require/prefer/allow/disable without a root certificate, or " +
			"spells one of those keys more than once " +
			"(LEVER_DATABASE_URL names sslmode, sslrootcert and ssl once each " +
			"so the posture is unambiguous). " +
			"Add sslmode=verify-full (or verify-ca) plus " +
			"sslrootcert=/path/to/ca.pem to " + keyDatabaseURL + "; or use " +
			"sslrootcert=system if the CA is in the system trust store — on " +
			"its own it is enough, because pgx promotes it to verify-full — " +
			"or leave " + keyDatabaseURL + " empty if this deployment should " +
			"run without a database",
	}
}
