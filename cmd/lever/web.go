// The website's wiring: the adapters internal/web declares seams for, and the
// builders that turn configuration into collaborators.
//
// WHY THIS IS A FILE OF ITS OWN. main.go is the composition root and it is close
// to AGENTS.md's 600-line breakpoint, so the website's builders live here rather
// than being appended to it — the same instruction that split internal/config's
// config.go and internal/server's claim_budget_test.go. pairing.go is the
// precedent for a composition-root TYPE in its own file, and this file is that
// precedent pointed at five more — three for the website's own seams, one for
// auth.UserStore, and one more for the session store, which session_seam.go pins
// at compile time and needs no adapter.
//
// THE TWO SIBLINGS, AND WHY THE SPLIT IS THERE. login_budget.go holds the second
// attempt budget and the middleware that renders it; sweepers.go holds the session
// sweeper and the one function that owns and JOINS every background goroutine.
// Both were split out of this file when it crossed AGENTS.md's breakpoint, and the
// seam is the subjects: this file is the website's wiring, one is a rate limit, one
// is goroutine ownership. They meet at exactly one place — buildApp builds the
// collaborators and run joins the sweepers.
//
// WHY THE ADAPTERS ARE HERE AND NOT IN internal/web. internal/web may import
// only internal/config and internal/oidc, so it cannot name auth.PairingService,
// *store.PG or auth.UserService — the implementations behind its Minter,
// DeviceLister and Provisioner seams. cmd/lever is the only package that may name
// all of them, which makes it the only place the translations can live. THREE of
// the four are NOT one-liners: the store's device rows are a different TYPE from
// the website's devices, the user service returns a struct where the website wants
// an id, and *store.PG does not satisfy auth.UserStore at all (see userStoreAdapter
// for the measured reason).
//
// THE TWO CONDITIONS, AND WHY THEY MUST NOT BE COLLAPSED. The website is nil
// only when there is no database. It is NOT nil because OIDC is un-configured:
// that case has to produce a real 503 from a real handler, because the
// "never a login page that half-works" criterion has to be VISIBLE and
// ARCHITECTURE.md says a route wired to a seam answers 501 or 503, never a 404.
//
//	No LEVER_DATABASE_URL        -> Deps.Web nil, mount skipped,  /auth/login 404 JSON
//	Database, no LEVER_OIDC_*    -> mounted,                    /auth/login 503 HTML
package main

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"

	"github.com/archimedes-codes/lever/internal/auth"
	"github.com/archimedes-codes/lever/internal/config"
	"github.com/archimedes-codes/lever/internal/oidc"
	"github.com/archimedes-codes/lever/internal/ratelimit"
	"github.com/archimedes-codes/lever/internal/store"
	"github.com/archimedes-codes/lever/internal/web"
)

// --- the four adapters -------------------------------------------------------

// minterAdapter is auth.PairingService seen as web.Minter.
//
// It is the one adapter whose mapping is a pure rename: the website's method is
// MintForUser and the service's is MintPairingCode, and the arguments are the
// same two strings in the same order. It exists anyway, because a rename that
// drops the owner would mint an OWNERLESS code — a supported store state, so
// nothing downstream would notice — and because web.Minter is the seam that lets
// internal/web avoid importing internal/auth at all.
type minterAdapter struct {
	// pairing is the service that mints. It is a concrete pointer rather than an
	// interface for the reason Deps.Pairing is: auth.NewPairingService is the sole
	// constructor, so the nil the website's handler tests for can only ever be a
	// real nil.
	pairing *auth.PairingService
}

// MintForUser mints a one-time code owned by userID for a device named deviceName.
//
// The plaintext code is returned exactly once and never logged: AGENTS.md names
// pairing codes as secrets, and the mint handler renders it into a page the
// human is looking at rather than into a log line.
func (a minterAdapter) MintForUser(ctx context.Context, userID, deviceName string) (string, error) {
	return a.pairing.MintPairingCode(ctx, userID, deviceName)
}

// deviceListAdapter is *store.PG seen as web.DeviceLister, with the row mapping
// that makes the seam hold.
//
// THE METHOD NAMES MATCH AND THAT IS EXACTLY WHY THIS ADAPTER EXISTS.
// store.DevicesForUser returns []store.DeviceRow while web.DeviceLister wants
// []web.Device: same four fields, DIFFERENT TYPES, so Go will not accept *store.PG
// structurally — internal/web's own doc comment records the check, and
// web_test.go asserts it. The mapping is four field copies and nothing else, and
// it belongs here because internal/web may not import internal/store to make the
// types line up.
type deviceListAdapter struct {
	// pg is the store the two methods are forwarded to. A concrete *store.PG for
	// the reason minterAdapter's is.
	pg *store.PG
}

// DevicesForUser returns the devices owned by userID, newest first, mapped from
// the store's rows onto the website's view type.
//
// Revoked devices are INCLUDED, which is the store's contract rather than this
// adapter's: an owner's list is where a retired machine is meant to appear, and
// quietly dropping the one row an owner most wants to see retired would be a
// worse answer than showing it.
func (a deviceListAdapter) DevicesForUser(ctx context.Context, userID string) ([]web.Device, error) {
	rows, err := a.pg.DevicesForUser(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("lever: list devices for user: %w", err)
	}
	devices := make([]web.Device, 0, len(rows))
	for _, row := range rows {
		devices = append(devices, web.Device{
			ID:         row.ID,
			Name:       row.Name,
			CreatedAt:  row.CreatedAt,
			LastUsedAt: row.LastUsedAt,
		})
	}
	return devices, nil
}

// RevokeOwnedDevice forwards the revocation untouched.
//
// No mapping is needed and none is wanted: the ownership predicate is in the
// store's SQL, and "not yours" and "already revoked" are ONE answer there. A
// second policy here would be a second thing to keep in step for no benefit.
func (a deviceListAdapter) RevokeOwnedDevice(ctx context.Context, userID, deviceID string) error {
	return a.pg.RevokeOwnedDevice(ctx, userID, deviceID)
}

// provisionerAdapter is auth.UserService seen as web.Provisioner.
//
// THE MAPPING IS THE ID, AND THE REASON IS THE DEPENDENCY RULE. Provision returns
// (auth.User, error) while the website wants (string, error), so this is not a
// structural match either. What the callback needs from a provisioned user is the
// users.id to mint a session for, and nothing else: auth.User is identity and
// carries no credential, but the website has no use for the issuer label or the
// subject a second time, and passing the struct through would make internal/web
// depend on a type from a package it may not import.
type provisionerAdapter struct {
	// users is the service that upserts the row.
	users *auth.UserService
}

// Provision returns the id of the user for (issuerLabel, subject), creating the
// row on first sight and returning the existing one on every login after.
//
// The two strings arrive from an oidc.Identity the website has already verified:
// Label is the operator-chosen registry key and Subject is the provider's `sub`
// claim verbatim. Neither is logged here — a subject is identity, and AGENTS.md's
// rule is about credentials, but the callback's own audit vocabulary is the place
// that decides what a rejection says, so this adapter adds no record of its own.
func (a provisionerAdapter) Provision(ctx context.Context, issuerLabel, subject string) (string, error) {
	user, err := a.users.Provision(ctx, issuerLabel, subject)
	if err != nil {
		return "", fmt.Errorf("lever: provision user: %w", err)
	}
	return user.ID, nil
}

// Compile-time pins: the three adapters really are the seams internal/web
// declares. A rename or a signature change on either side fails HERE, at the
// composition root, rather than silently at a seam — session_seam.go's pattern
// pointed at the website's own three.
var (
	_ web.Minter       = minterAdapter{}
	_ web.DeviceLister = deviceListAdapter{}
	_ web.Provisioner  = provisionerAdapter{}
)

// --- the builders ------------------------------------------------------------

// buildOIDC builds the provider registry, or nil when no provider is configured.
//
// ctx is the boot context, and it is CONSUMED: buildApp hands it to oidc.New,
// which bounds the discovery fetch every provider performs at boot. Cancelling
// it cancels that fetch, so a shutdown during boot stops the outbound HTTPS
// rather than letting it run to completion against a dead process.
//
// nil is a configuration answer, not a failure, exactly as buildLimiter's is: an
// un-configured deployment is a deployment, and the website answers /auth/login
// with a 503 from inside the router rather than the process refusing to start.
// The registry is built ONCE here, at boot, and every flow's discovery document
// and JWKS are fetched inside oidc.New — so a hit on /auth/login cannot trigger
// an outbound fetch and a provider whose keys cannot be fetched fails at startup
// rather than at the first login.
//
// This is the only place internal/config meets internal/oidc: the registry takes
// []ProviderConfig rather than a *config.Config so that internal/oidc imports
// nothing of ours, which is the same rule internal/auth follows.
func buildOIDC(ctx context.Context, cfg *config.Config, logger *slog.Logger) (*oidc.Registry, error) {
	if len(cfg.OIDCProviders) == 0 {
		logger.Info("OIDC: no providers configured, /auth/login will answer 503")
		return nil, nil
	}

	providers := make([]oidc.ProviderConfig, 0, len(cfg.OIDCProviders))
	for _, provider := range cfg.OIDCProviders {
		providers = append(providers, oidc.ProviderConfig{
			Label:        provider.Label,
			Name:         provider.Name,
			Issuer:       provider.Issuer,
			ClientID:     provider.ClientID,
			ClientSecret: provider.ClientSecret,
		})
	}

	registry, err := oidc.New(ctx, providers, logger)
	if err != nil {
		// The error names a label or an issuer, never a client secret: oidc.New
		// is written that way and this wrapper must not undo it.
		return nil, fmt.Errorf("lever: build OIDC registry: %w", err)
	}
	return registry, nil
}

// buildSessions builds the session service, or nil when there is no database to
// back it — nil together with buildPairing and buildDevices, so the website can
// never disagree with the API about whether a database exists.
//
// THE SIGNATURE TAKES THE FOUR-METHOD store.Store INTERFACE AND THE SESSION
// METHODS ARE NOT ON IT. InsertSession and its four siblings live on *store.PG,
// so this type-asserts to *store.PG and returns nil when that fails, exactly as
// buildPairing and buildDevices already do. The interface parameter is there so
// the "no database" case is a type assertion rather than a nil check: store.Open
// returns store.Disabled exactly when LEVER_DATABASE_URL is unset.
//
// The nil is not logged, for the reason buildPairing's is not: store.Open has
// already warned at Warn level that LEVER_DATABASE_URL is unset.
func buildSessions(st store.Store, cfg *config.Config, logger *slog.Logger) *web.SessionService {
	pg, ok := st.(*store.PG)
	if !ok {
		return nil
	}
	return web.NewSessionService(pg, web.SessionConfig{
		TTL:     cfg.SessionTTL,
		BaseURL: cfg.BaseURL,
		Env:     cfg.Env,
	}, web.WithLogger(logger))
}

// buildUsers builds the provisioning service over the SAME *store.PG, or nil when
// there is no database to back it.
//
// IT IS BUILT OVER AN ADAPTER, AND THE REASON IS A MEASURED FACT ABOUT THE TREE
// RATHER THAN A PREFERENCE. auth.UserStore wants
// UpsertUser(context.Context, string, string) (auth.User, error), while
// *store.PG's method returns (store.User, error). The two types have the same
// three fields and are DIFFERENT TYPES, so *store.PG does not satisfy
// auth.UserStore structurally — the build fails on it, which is the only reason
// this is known rather than assumed. internal/auth's header now records the same
// fact (the METHOD NAMES match and the TYPES do not, so the composition root
// maps between them), and the mapping lives here, in the one package that may
// name both.
func buildUsers(st store.Store, logger *slog.Logger) *auth.UserService {
	pg, ok := st.(*store.PG)
	if !ok {
		return nil
	}
	return auth.NewUserService(userStoreAdapter{pg: pg}, logger)
}

// userStoreAdapter is *store.PG seen as auth.UserStore, with the two row types
// mapped between them.
//
// It is the fifth adapter in this file and the only one whose two sides are both
// of ours: auth declares the interface in the package that consumes it (so auth
// imports nothing of ours) and store returns the row type IT owns (so store never
// imports auth). The two rules meet at a type mismatch, and cmd/lever is the only
// place the mismatch can be resolved.
type userStoreAdapter struct {
	// pg is the store the two methods are forwarded to.
	pg *store.PG
}

// UpsertUser returns the user whose (issuerLabel, subject) pair matches, mapping
// the store's row onto auth's.
//
// The argument ORDER is the thing worth a test rather than a comment: the two
// strings are interchangeable as far as the compiler is concerned, and a swapped
// pair provisions the same human under a different identity. store's own
// integration test owns the data-level proof; this adapter's copy is pinned by
// TestUserStoreAdapterHandsTheStoreTheVerbatimPair.
func (a userStoreAdapter) UpsertUser(ctx context.Context, issuerLabel, subject string) (auth.User, error) {
	row, err := a.pg.UpsertUser(ctx, issuerLabel, subject)
	if err != nil {
		return auth.User{}, fmt.Errorf("lever: upsert user: %w", err)
	}
	return auth.User{ID: row.ID, IssuerLabel: row.IssuerLabel, Subject: row.Subject}, nil
}

// UserByID reads one user back, mapping the row the same way. found is false for
// a user that does not exist, which is the store's answer rather than this
// adapter's.
func (a userStoreAdapter) UserByID(ctx context.Context, id string) (auth.User, bool, error) {
	row, found, err := a.pg.UserByID(ctx, id)
	if err != nil {
		return auth.User{}, false, fmt.Errorf("lever: read user: %w", err)
	}
	if !found {
		return auth.User{}, false, nil
	}
	return auth.User{ID: row.ID, IssuerLabel: row.IssuerLabel, Subject: row.Subject}, true, nil
}

// Compile-time pin: the adapter really is auth.UserStore, so a signature change on
// either side fails here rather than at the wiring site.
var _ auth.UserStore = userStoreAdapter{}

// buildWeb assembles the website handler, or nil when there is nothing to serve.
//
// IT RETURNS NIL ONLY WHEN THERE IS NO DATABASE, and that is narrower than it
// looks on purpose. An un-configured OIDC deployment still gets a real handler,
// because the alternative — leaving the route unmounted — would answer 404 for
// /auth/login, and a 404 is indistinguishable from "lever has no website" while
// a 503 says "the route is real and the collaborator is not". The card's
// done-when wants "never a login page that half-works" to be VISIBLE, and
// ARCHITECTURE.md's taxonomy is that a route wired to a seam answers 501 or 503,
// never a 404.
//
// THE LOGIN BUDGET IS WIRED HERE, THROUGH internal/web's LoginBudget SEAM. The
// budget belongs on the /auth/login LEAF, and that leaf is registered by
// internal/web's route table, so chi's r.With(...) cannot be written from this
// package — and internal/web may not import internal/ratelimit, whose imports
// are internal/config and internal/oidc only. The seam is a plain
// func(http.Handler) http.Handler on WebsiteConfig, which names no type from
// either side, so the routing stays in internal/web and the policy stays here.
//
// A nil loginLimiter means no budget is configured, and the seam is then left
// nil rather than filled with a no-op: a deployment with no login budget pays
// nothing on the leaf, not even a wrapper. The budget is a SECOND ratelimit.New
// instance rather than the claim one — see buildLoginLimiter for why sharing
// would be self-inflicted denial of service.
//
// WHAT CARRIES NO BUDGET: the per-provider start, the callback, logout and every
// signed-in page. Every surveyed source puts the limit on initiation, and
// refusing a human the completion of a flow they already started would be worse
// than the flood it prevents. internal/web's login_budget_test.go and this
// package's login_budget_mount_test.go both pin that scoping.
//
// The Flows seam is left to internal/web: NewRouter builds one over the registry
// when Flows is nil and a Registry is set, so a composition root that configures
// providers does not have to remember the adapter. Passing it explicitly would be
// a second site building the same value.
func buildWeb(
	st store.Store,
	sessions *web.SessionService,
	registry *oidc.Registry,
	pairing *auth.PairingService,
	loginLimiter ratelimit.Limiter,
	cfg *config.Config,
	logger *slog.Logger,
) (http.Handler, error) {
	pg, ok := st.(*store.PG)
	if !ok {
		// No database: the website does not exist, and the mount is skipped. Every
		// path outside /v1 and /healthz then answers the JSON 404, which is what
		// keeps the no-database boot property true.
		return nil, nil
	}

	// The CSRF defence is built over the configured base URL, because that is the
	// origin a browser's requests carry. A failure here is a configuration
	// problem rather than a request-time one, so it fails the boot.
	protection, err := web.NewCrossOriginProtection(cfg.BaseURL)
	if err != nil {
		return nil, fmt.Errorf("lever: build website CSRF protection: %w", err)
	}

	users := buildUsers(st, logger)

	// The login budget's middleware, and nil when no budget is configured so the
	// seam stays nil rather than carrying a no-op wrapper.
	var loginBudget func(http.Handler) http.Handler
	if loginLimiter != nil {
		loginBudget = loginBudgetMiddleware(loginLimiter, logger)
	}

	router := web.NewRouter(web.WebsiteConfig{
		Sessions: sessions,
		Registry: registry,
		// Flows is deliberately nil: NewRouter builds the adapter over Registry.
		Devices:     deviceListAdapter{pg: pg},
		Minter:      minterAdapter{pairing: pairing},
		Users:       provisionerAdapter{users: users},
		Protection:  protection,
		LoginBudget: loginBudget,
		Logger:      logger,
	})
	return router, nil
}
