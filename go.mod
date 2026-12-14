module github.com/archimedes-codes/lever

go 1.27.4

// The human front door's identity library (ADR 0003). internal/oidc imports it:
// discovery runs through go-oidc's NewProvider, reached from
// discoverProviderViaLibrary in internal/oidc/discovery_library.go — the one
// place in lever that imports the library, and the only delegation this package
// makes. The signature check, the algorithm allow-list and every claim check
// stay lever's, because go-oidc's allow-list is whatever the provider
// advertises and its doc says Verify does not check the nonce.
//
// The require block above this one is what `go mod tidy` produced: go-oidc is
// DIRECT (internal/oidc imports it), while go-jose/v4 and x/oauth2 are marked
// indirect because no lever package imports them directly — they are go-oidc's
// own dependencies, which the research counted as the library's cost
// (oidc-library-dependency-footprint.md). The direct-dependency count is
// therefore FOUR — chi/v5, pgx/v5, x/time and go-oidc/v3 — as AGENTS.md states;
// the research's five counted go-oidc's own requirements as lever's, and
// `go mod tidy` draws the line the other way.
//
// The second crypto feature lands the same way. internal/sync — the vault key
// derivation and the record seal — adds NO dependency, because every one of its
// imports is the standard library: crypto/aes, crypto/cipher, crypto/pbkdf2,
// crypto/rand, crypto/sha256, encoding/binary, errors, fmt and unicode/utf8.
// PBKDF2-HMAC-SHA-256 is crypto/pbkdf2 and AES-256-GCM is crypto/cipher, so an
// end-to-end encrypted vault costs lever nothing against the settled four, exactly
// as internal/settings' AES-256-GCM over an HKDF-derived key cost nothing. The
// option that WOULD have cost one — the pbkdf2 in golang.org/x/crypto, which takes
// a sixth funckdf argument the stdlib's does not have — is not taken: a fifth
// direct dependency is a board decision, not an implementation one. That module is
// named nowhere else in this file and appears in no require block.
require (
	github.com/coreos/go-oidc/v3 v3.22.0
	// The router. lever is a JSON API and not a browser app, so chi is a
	// router and nothing more: no middleware chain it owns is load-bearing,
	// and the one piece of it lever ever trusted with client identity —
	// chimw.RealIP — was replaced by the hand-written resolver in
	// internal/server/clientip.go precisely because RealIP believes
	// X-Forwarded-For from anybody who sends it.
	//
	// The pin moved off v5.2.3 because FOUR open advisories covered
	// chi/middleware at that version, all re-read from api.osv.dev on
	// 2026-12-12: GHSA-9g5q-2w5x-hmxf and GHSA-rjr7-jggh-pgcp (introduced 0,
	// fixed 5.3.0 — IP spoofing via unvalidated X-Forwarded-For in RemoteAddr
	// resolution and in RealIP), GHSA-3fxj-6jh8-hvhx (5.2.1 → 5.3.0, IP
	// spoofing in middleware.RealIP), and GHSA-j6qf-3m9c-vwj3 (introduced 0,
	// fixed 5.4.0 — client IP spoofing in ClientIPFromXFF). v5.2.3 sat inside
	// all four. The last one is why the FLOOR is v5.4.0 and not v5.3.0: it is
	// what makes chi's own ClientIPFrom* replacement safe at all.
	//
	// v5.5.0 is the pin because it carries no open advisories and needs only
	// go 1.24, below lever's 1.27.4. The bump is a pure pin move and is
	// behaviour-preserving: lever mounts its own resolver
	// (internal/server/middleware.go), not chi's RealIP, so no chi behaviour
	// lever depends on changed underneath it.
	github.com/go-chi/chi/v5 v5.5.0
	github.com/jackc/pgx/v5 v5.13.0
	// The per-address claim budget. lever's third direct dependency, and the
	// design names the reason: rate.Limiter's exported AllowN(t, n) / TokensAt(t)
	// are what make the stdlib-only synthetic-time tests possible, which a
	// hand-rolled fixed-window counter cannot do. Pinned at the version in the
	// module cache; x/time's own go.mod asks for go 1.25.0, below lever's 1.27.4.
	golang.org/x/time v0.15.0
)

require (
	github.com/go-jose/go-jose/v4 v4.1.8 // indirect
	github.com/jackc/pgpassfile v1.0.0 // indirect
	github.com/jackc/pgservicefile v0.0.0-20240606120523-5a60cdf6a761 // indirect
	github.com/jackc/puddle/v2 v2.2.3 // indirect
	golang.org/x/oauth2 v0.36.0 // indirect
	golang.org/x/sync v0.22.0 // indirect
	golang.org/x/text v0.41.0 // indirect
)
