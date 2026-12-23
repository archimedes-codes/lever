// The website's wiring: the adapters internal/web declares seams for, and the
// builders that turn configuration into collaborators.
//
// WHY THIS IS A FILE OF ITS OWN. main.go is the composition root and it is close
// to AGENTS.md's 600-line breakpoint, so the website's builders live here rather
// than being appended to it — the same instruction that split internal/config's
// config.go and internal/server's claim_budget_test.go. pairing.go is the
// precedent for a composition-root TYPE in its own file, and this file is that
// precedent pointed at more — the website's own seams, one for auth.UserStore, and
// one more for the session store, which session_seam.go pins at compile time and
// needs no adapter. The adapters that outgrew this file live in web_devices.go,
// web_settings.go and web_notification_preferences.go.
//
// IT WAS SPLIT TWICE, AND THE SPLITS ARE web_settings.go AND
// web_notification_preferences.go. This file crossed the tripwire in the commit that
// widened the users seam for users.email (ADR 0008), and AGENTS.md's rule for a file
// about to be grown is a split in the same commit rather than a follow-up card. The
// first seam taken was this file's OWN "--- the five adapters" marker: four adapters
// and every builder stayed, and settingsAdapter — the one whose two halves live in
// different packages and whose argument is the longest in the file — went with its
// own header. The arithmetic, so the next reader does not re-derive it: 585 lines at
// the start of that commit, +38 of doc and code for the widened users seam, which is
// 623 and past 600; moving settingsAdapter's 110 lines out leaves 521 here and 150
// there. The SECOND split is this task's: the notification-preferences adapter and
// its preferencesViewFor builder went to web_notification_preferences.go when the
// preferences seam was added, which took this file back over 600; moving them out
// leaves it under the breakpoint again. The seam is the same one both times — the
// adapters section marker — so no new boundary is invented to make a number work.
//
// THE TWO SIBLINGS, AND WHY THE SPLIT IS THERE. login_budget.go holds the second
// attempt budget and the middleware that renders it; sweepers.go holds the session
// sweeper and the one function that owns and JOINS every background goroutine.
// Both were split out of this file when it crossed AGENTS.md's breakpoint, and the
// seam is the subjects: this file is the website's wiring, one is a rate limit, one
// is goroutine ownership. They meet at exactly one place — buildApp builds the
// collaborators and run joins the sweepers. presence.go is the THIRD such sibling
// and the newest: the presence registry, the sweeper that expires its leases and the
// authorizer a control session re-asks, all three over the one registry buildApp
// builds here and hands to server.Deps.Control at the same time.
//
// WHY THE ADAPTERS ARE HERE AND NOT IN internal/web. internal/web may import
// only internal/config and internal/oidc, so it cannot name auth.PairingService,
// *store.PG or auth.UserService — the implementations behind its Minter,
// DeviceLister and Provisioner seams. cmd/lever is the only package that may name
// all of them, which makes it the only place the translations can live. THREE of
// the six are NOT one-liners: the store's device rows are a different TYPE from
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
	"github.com/archimedes-codes/lever/internal/presence"
	"github.com/archimedes-codes/lever/internal/ratelimit"
	"github.com/archimedes-codes/lever/internal/server"
	"github.com/archimedes-codes/lever/internal/store"
	"github.com/archimedes-codes/lever/internal/web"
)

// --- the website adapters ---------------------------------------------------
//
// FOUR OF THE SIX ARE BELOW, ONE IS IN web_settings.go AND ONE IS IN
// web_notification_preferences.go. That is a FILE-SIZE SPLIT rather than a
// re-organisation: settingsAdapter and notificationPreferencesAdapter are still two
// of the six, their compile-time pins sit with the other four's in the var block
// under these, and what moved is their TYPE and methods — because web.go crossed
// AGENTS.md's 600-line tripwire twice, and the rule for a file about to be grown is
// a split in the same commit rather than a follow-up card. The seam is this
// section marker, so no new boundary is invented to make a number work.

// minterAdapter is auth.PairingService seen as web.Minter.
//
// It is the one adapter whose mapping is a rename PLUS a value: the website's
// method is MintForUser and the service's is MintPairingCode, the arguments are
// the same two strings in the same order, and the scope the service now takes is
// supplied here as "" rather than by the caller. It exists anyway, because a
// rename that drops the owner would mint an OWNERLESS code — a supported store
// state, so nothing downstream would notice — and because web.Minter is the seam
// that lets internal/web avoid importing internal/auth at all.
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
//
// The scope is passed as "", which means THE DEFAULT SCOPE and not "no scope":
// MintPairingCode substitutes auth.ScopeDevice for an empty one before the value
// reaches the store, so a code minted from the website produces a device holding
// the value every route accepts. Widening web.Minter.MintForUser instead would be
// a signature carrying a scope its only caller cannot supply — the website's mint
// form has one input — which is the shape 0005_devices_scope.sql refuses.
func (a minterAdapter) MintForUser(ctx context.Context, userID, deviceName string) (string, error) {
	return a.pairing.MintPairingCode(ctx, userID, deviceName, "")
}

// deviceListAdapter MOVED TO web_devices.go, and the move is a file-size split
// rather than a re-organisation: the type, its two methods and every word of their
// docs went with it, along the same adapters seam that took settingsAdapter out to
// web_settings.go and notificationPreferencesAdapter out to
// web_notification_preferences.go. web.go keeps the other adapters and every
// builder, and the compile-time pin below still names them all — a pin is one line
// per adapter and it belongs with the block that reads as a list.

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
// The four values arrive from an oidc.Identity the website has already verified:
// Label is the operator-chosen registry key, Subject is the provider's `sub` claim
// verbatim, Email is the `email` claim (nil when the provider sent none) and
// EmailVerified is the normalised `email_verified` claim.
//
// IT FORWARDS ALL FOUR VERBATIM AND DOES NO CONVERSION OF ITS OWN, AND THAT IS A
// PROPERTY WORTH A TEST RATHER THAN A COMMENT. There is no `*bool` anywhere in
// this chain — the address became a pointer at the callback in internal/web, and
// the one dereference happens in userStoreAdapter.UpsertUser's literal. An adapter
// that invented a conversion here would be a second place to get nil-versus-empty
// wrong, and the failure is invisible: every acceptance criterion still passes on
// a permanently-NULL users.email column. TestProvisionerAdapterForwardsTheEmailVerbatim
// in web_adapters_test.go is what makes dropping the value a test failure.
//
// None of the four is logged here — a subject is identity, and AGENTS.md's rule is
// about credentials, but the callback's own audit vocabulary is the place that
// decides what a rejection says, so this adapter adds no record of its own. An
// address would not be logged even if it did: it is personal data rather than
// identity, and ADR 0008 records where the line is drawn.
func (a provisionerAdapter) Provision(ctx context.Context, issuerLabel, subject string, email *string, emailVerified bool) (string, error) {
	user, err := a.users.Provision(ctx, issuerLabel, subject, email, emailVerified)
	if err != nil {
		return "", fmt.Errorf("lever: provision user: %w", err)
	}
	return user.ID, nil
}

// Compile-time pins: the website's adapters really are the seams internal/web
// declares. A rename or a signature change on either side fails HERE, at the
// composition root, rather than silently at a seam — session_seam.go's pattern
// pointed at the website's own adapters. settingsAdapter's pin lives in
// web_settings.go and notificationPreferencesAdapter's in
// web_notification_preferences.go, beside the types that moved; this block holds
// the four that stayed.
//
// THE BLOCK IS SEVEN LINES AND ONE OF THEM IS A DIFFERENT SUBJECT, which is worth
// saying before a reader concludes a line was forgotten. The first five are the
// website's ADAPTERS that stayed in this file and they are what this block was for;
// the sixth is the presence registry, which is a SEAM rather than an adapter of this
// file's — the type it adapts lives in presence.go, over a registry buildApp built
// rather than over a store — and it sits here because the point of the block is that
// EVERY seam cmd/lever fills for the website is pinned in one place. A future reader
// adding another website seam adds it here too, and TestPresenceRegistryAdapterIsNot-
// Structural in presence_test.go is the assertion that this one is not satisfied by
// accident the way deviceListAdapter's is.
var (
	_ web.Minter         = minterAdapter{}
	_ web.DeviceLister   = deviceListAdapter{}
	_ web.Provisioner    = provisionerAdapter{}
	_ web.SettingsReader = settingsAdapter{}
	_ web.SyncReader     = syncReaderAdapter{}
	_ web.PresenceReader = presenceRegistryAdapter{}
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
// UpsertUser(context.Context, string, string, *string, bool) (auth.User, error),
// while *store.PG's method returns (store.User, error). The two types are
// FIELD-FOR-FIELD IDENTICAL — ID, IssuerLabel, Subject, Email, EmailVerified — and
// are DIFFERENT TYPES, so *store.PG does not satisfy auth.UserStore structurally:
// the build fails on it, which is the only reason this is known rather than
// assumed. internal/auth's header now records the same fact (the METHOD NAMES match
// and the TYPES do not, so the composition root maps between them), and the mapping
// lives here, in the one package that may name both.
//
// The address widening made the mapping wider and added ONE conversion to it:
// store's row keeps a *bool for the nullable column and auth's User does not, so
// userStoreAdapter.UpsertUser's literal is the only place in the chain that
// dereferences one.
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
// It is one of the five website adapters and the only one whose two sides are both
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
// The argument ORDER is the thing worth a test rather than a comment: three of the
// five arguments are strings and a swapped pair provisions the same human under a
// different identity. store's own integration test owns the data-level proof; this
// adapter's copy is pinned by
// TestUserStoreAdapterHandsTheStoreTheVerbatimPair.
//
// THE LITERAL IS THE ONE `*bool → bool` CONVERSION IN THE CHAIN, and it is here
// rather than in store or in auth because each side needs the shape IT owns:
// store.User keeps a *bool because users.email_verified is a nullable column and
// pgx has to be able to scan a NULL into it, while auth.User's field is a plain
// bool because the claim was already normalised once at the claim boundary in
// internal/oidc. The nil guard is not defensive padding — a row written before
// 0008 existed, or one whose provider sent no `email_verified`, scans as NULL and a
// bare dereference would panic in a login goroutine.
//
// No address is logged here, and the reason is recorded at User.String in
// internal/auth: this is the writer path, and an address in a log line is personal
// data rather than identity.
func (a userStoreAdapter) UpsertUser(ctx context.Context, issuerLabel, subject string, email *string, emailVerified bool) (auth.User, error) {
	row, err := a.pg.UpsertUser(ctx, issuerLabel, subject, email, emailVerified)
	if err != nil {
		return auth.User{}, fmt.Errorf("lever: upsert user: %w", err)
	}
	return auth.User{
		ID:            row.ID,
		IssuerLabel:   row.IssuerLabel,
		Subject:       row.Subject,
		Email:         row.Email,
		EmailVerified: row.EmailVerified != nil && *row.EmailVerified,
	}, nil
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

// settingsViewFor builds the website's settings seam over the two halves, or
// returns nil when either is missing.
//
// WHY IT EXISTS RATHER THAN A LITERAL IN buildWeb. WebsiteConfig.Settings is an
// INTERFACE, and a literal would have to be written as an if/else to keep a nil
// half from becoming a TYPED nil — a non-nil interface holding a nil
// settingsAdapter, which would pass the handler's `cfg.Settings == nil` check and
// panic on the first call instead of answering 503. buildSettingsService's doc
// names that failure mode for server.SettingsService, and this is the same hazard
// one layer down: the fix is one function whose nil branch is the only way to get
// a nil, so the property is visible at the call site rather than assumed.
//
// IT TAKES THE CONCRETE *server.SettingsService AND NOT THE SettingsStore
// INTERFACE, for the same reason: the service is the value that KNOWS whether the
// deployment has a settings collaborator at all, and it is already built with
// buildSettingsService over the same *store.PG. Taking the interface would mean
// re-deriving that fact from a type assertion and re-deciding a decision
// NewSettingsService already made.
//
// THE ADAPTER HOLDS *store.PG AND *settings.Service RATHER THAN THE SERVICE
// ITSELF, and the reason is the document rather than the wiring:
// server.SettingsService.Get opens the document and returns its PLAINTEXT to its
// caller, which is exactly right for PUT's response and exactly wrong for a page
// that must never render it. settings.Service.Open is the same call, so holding
// the cipher means the proof and the discard happen in one place — in this
// adapter, where the value is DROPPED, which means UNREACHABLE rather than
// erased (see SettingsStatusFor's doc) — rather than in a method whose contract is
// to hand the plaintext up. The pair is what Deps.Settings already holds
// internally, and NewSettingsService's nil rule is what makes "either half missing
// means no collaborator" a property rather than a hope.
//
// A nil settings service means one of the two causes Deps.Settings names — no
// database or no LEVER_SETTINGS_MASTER_KEY — and the website's settings view
// answers 503 for both, without distinguishing them: this page has no way to say
// which, and a second message would put a hint about the deployment's key
// configuration in front of a browser.
//
// THE CIPHER IS BUILT HERE RATHER THAN REACHED FOR, and that is the one cost of
// this shape worth naming. server.SettingsService's cipher field is unexported, so
// the only way to hold a *settings.Service beside the *store.PG is to build one —
// and buildSettings is deterministic over the configuration, so the value is the
// SAME key buildSettingsService handed the service: same master key, same key
// version, same derivation. settings.New copies the key
// (append([]byte(nil), masterKey...)), so the two instances share no slice and
// neither can be mutated through the other.
//
// The alternative was an exported accessor on server.SettingsService, which would
// change internal/server's public API to serve a composition-root detail, and the
// other alternative — calling server.SettingsService.Get — would hand this package
// the PLAINTEXT, which is the one thing the settings view is built not to hold.
//
// IT TAKES NO LOGGER, for the reason buildSettings' doc gives: neither this
// function nor the adapter it builds logs anything, so a logger here would be an
// argument with no reader. buildWeb still holds one — the router needs it — and
// simply does not pass it down.
func settingsViewFor(pg *store.PG, svc *server.SettingsService, cfg *config.Config) web.SettingsReader {
	if pg == nil || svc == nil {
		return nil
	}
	// settings.New returns no error and never a nil: a wrong-length key is refused
	// at load time, and a keyless deployment reports Configured() false, so Open
	// answers ErrNotConfigured and the handler logs it and answers 500. That is
	// the same answer a keyless deployment gets on the API's route, which is the
	// point of handing the same buildSettings value to both.
	return settingsAdapter{pg: pg, cipher: buildSettings(cfg)}
}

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
	settings *server.SettingsService,
	presence *presence.Memory,
	streams server.ControlStreams,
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

	// THE PRESENCE READER, over the SAME *presence.Memory buildApp handed
	// server.Deps.Control.Presence. It is a REAL nil rather than an interface holding
	// a nil pointer when there is no registry, which is the hazard settingsViewFor
	// exists to prevent one layer over: the website's nil check is `cfg.Presence ==
	// nil`, and a typed nil would pass it and panic on the first call instead of
	// answering 503.
	//
	// THE TWO CANNOT DISAGREE ABOUT WHICH REGISTRY IS LIVE, and that is the reason
	// this argument exists at all rather than the website building its own: buildApp
	// builds ONE value and hands it to both consumers, the pattern settings and
	// notifyQueue already set. A second registry would mean a Target that beat and
	// appeared online on the API and offline on the page.
	var presenceReader web.PresenceReader
	if presence != nil {
		presenceReader = presenceRegistryAdapter{registry: presence}
	}

	// THE DECISION RELAY, over the SAME open-stream registry buildApp handed
	// server.Deps.Control.Streams, and it is a REAL nil rather than an interface holding a
	// nil pointer when there is no registry — the hazard settingsViewFor's doc names and
	// the one the presence branch above already solved for the website's read side. The
	// website's nil check is `cfg.DecisionRelay == nil`, so a typed nil would pass it and
	// panic on the first answer instead of answering 503.
	//
	// THE TWO CONSUMERS CANNOT DISAGREE ABOUT WHICH REGISTRY IS LIVE, which is the
	// reason this argument exists rather than the adapter building its own: one value,
	// assigned once by buildControlDeps, is what makes the count the shutdown line
	// reports and the stream a human's answer rides in on the same registry.
	var decisionRelay web.DecisionRelayer
	if streams != nil {
		decisionRelay = decisionRelayAdapter{streams: streams}
	}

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
		// Devices and Minter are the two adapters that moved out to web_devices.go
		// and web.go's own header; the literals are unchanged and so is the run of
		// aligned keys they sit in.
		Devices:     deviceListAdapter{pg: pg},
		Minter:      minterAdapter{pairing: pairing},
		Users:       provisionerAdapter{users: users},
		Protection:  protection,
		LoginBudget: loginBudget,
		// Presence is the website's read of the SAME registry Deps.Control.Presence
		// holds, through the adapter in presence.go. Nil when there is no registry,
		// which is the one cause: a Target list that cannot be read answers 503 from
		// the page rather than claiming nothing is online.
		Presence: presenceReader,
		// ControlOwnership is the website's READ of the SAME *store.PG the authorizer
		// adapter and the device adapter read, through deviceOwnershipAdapter in
		// web_decisions.go. It is never nil in this literal: buildWeb has already
		// type-asserted the store down to *store.PG above, and a nil seam would make
		// POST /control/decisions answer 503 for EVERY caller rather than only the
		// unsafe ones.
		ControlOwnership: deviceOwnershipAdapter{pg: pg},
		// DecisionRelay is the website's WRITE into the SAME registry Deps.Control.Streams
		// holds, through decisionRelayAdapter in web_decisions.go. Nil when there is no
		// registry, which is the one cause: a human's answer then answers 503 rather than
		// riding into a stream nobody registered.
		DecisionRelay: decisionRelay,
		Logger:        logger,
		// Settings is nil EXACTLY WHEN the API's settings collaborator is nil,
		// because it is the same value: buildApp builds one
		// *server.SettingsService and hands it to both Deps.Settings and here,
		// and NewSettingsService returns an untyped nil for both of its causes.
		// The adapter is then built over the SAME *store.PG the device adapter
		// has, so the website and the API cannot disagree about whether there is
		// a settings collaborator — which is what the two-cause property in
		// Deps.Settings' doc is about. It sits after the plain collaborators
		// because gofmt aligns a run of keys per comment group: a comment between
		// Devices and Protection splits that run in two and the literal stops
		// reading as one list.
		Settings: settingsViewFor(pg, settings, cfg),
		// Sync is nil EXACTLY WHEN there is no database, because syncViewFor's
		// only nil cause is a nil *store.PG and buildWeb has already asserted the
		// store down to *store.PG above. The same adapter serves the metadata
		// table, the ciphertext export and the wrapped-key delivery route, so the
		// website and the API cannot disagree about whether there is a sync
		// collaborator. It sits after Settings because gofmt aligns a run of keys
		// per comment group: a comment between them splits that run in two.
		Sync: syncViewFor(pg),
		// Preferences is nil EXACTLY WHEN the deployment has no way to manage a
		// per-user notification credential — no database, no settings service, or
		// no notification cipher — because it is built from the SAME values the
		// API's queue resolver is built from: the same *store.PG and the same
		// LEVER_SETTINGS_MASTER_KEY. The website and the queued delivery can
		// therefore never disagree about whether a per-user credential can be
		// sealed. It sits after Settings because gofmt aligns a run of keys per
		// comment group: a comment between them splits that run in two.
		Preferences: preferencesViewFor(pg, settings, cfg),
	})
	return router, nil
}
