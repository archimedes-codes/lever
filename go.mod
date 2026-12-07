module github.com/archimedes-codes/lever

go 1.27.4

require (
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
	github.com/jackc/pgpassfile v1.0.0 // indirect
	github.com/jackc/pgservicefile v0.0.0-20240606120523-5a60cdf6a761 // indirect
	github.com/jackc/puddle/v2 v2.2.3 // indirect
	golang.org/x/sync v0.22.0 // indirect
	golang.org/x/text v0.41.0 // indirect
)
