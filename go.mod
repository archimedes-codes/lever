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
require (
	github.com/coreos/go-oidc/v3 v3.22.0
	github.com/go-chi/chi/v5 v5.2.3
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
