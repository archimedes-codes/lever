// Package web — the website's route table: the front door, the pages, and the mounted handler.
//
// The website's route table: the front door, the pages, and the one handler the
// composition root mounts.
//
// This is internal/web's answer to internal/server/routes.go, and the shape
// differs for the reason ADR 0003 records: internal/server's contract is one
// Content-Type for every route (the 404 and the 405 included), so the website
// cannot live there, and these routes answer text/html instead.
//
// WHAT IS NOT HERE, AND WHY. There is no /v1 surface in this package: every
// /v1 route stays in internal/server, JSON-only. And the mint route's NEW HOME
// is here, behind RequireHumanSession, per the orchestrator's Resolution 1 —
// internal/server's pairingCodeHandler is deleted and its route line removed,
// so POST /v1/pairing/code now answers 404 there rather than 501. The route is
// mounted at "/" by the composition root (Task 8); NewRouter returns the
// handler to mount, nothing more.
package web

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"

	"github.com/archimedes-codes/lever/internal/oidc"
	"github.com/go-chi/chi/v5"
)

// The website's fixed paths. They are constants because the login page, the
// middleware's redirect, the templates and the composition root all have to agree
// on them, and a literal repeated in four files is four places to get one wrong.
const (
	// homePath is where a signed-in human lands, and where logout sends them.
	homePath = "/"
	// devicesPath is the devices page.
	devicesPath = "/devices"
	// mintPath is the mint form.
	mintPath = "/mint"
	// settingsPath is the settings view: the signed-in human's last-synced
	// metadata and its reset. The reset POSTS to settingsPath+"/reset", so the
	// pair is declared together rather than as two unrelated literals.
	settingsPath = "/settings"
	// syncPath is the total-sync browser surface: the metadata table of the
	// signed-in human's sealed records.
	//
	// syncExportPath IS WRITTEN OUT RATHER THAN BUILT AS syncPath+"/export", and
	// that is deliberate: chi panics at boot if a pattern is registered twice, so
	// deriving one from the other would put a string operation between two
	// registrations and turn a typo into a startup failure. They are declared
	// adjacent instead, which is the same protection the comment above gives for
	// keeping them together.
	syncPath = "/sync"
	// syncExportPath is the download: JSON Lines of the caller's own CIPHERTEXT,
	// saved to the caller's own disk. It is a GET because it changes nothing
	// server-side, so it carries no CSRF token — see handlers_sync.go's header.
	syncExportPath = "/sync/export"
	// staticPath is the one same-origin JavaScript asset, served from the embedded
	// tree by writeStaticJS.
	//
	// IT IS AN EXACT PATH AND NEVER A PATTERN. `script-src 'self'` forbids an
	// inline script, so the browser surface has to load an external file, and it
	// has to be same-origin or the policy blocks it. writeStaticJS compares the
	// request's path against this constant and answers 404 for anything else, so
	// there is no directory to traverse and no path parameter to resolve.
	staticPath = "/static/sync.js"
	// loginPath is the login page and the prefix of the per-provider start and
	// the callback.
	loginPath = "/auth/login"
	// logoutPath is the sign-out form's POST target.
	logoutPath = "/auth/logout"
	// preLoginCookieName is the cookie the pre-login pending flow is stored in.
	// It is deliberately NOT the session cookie's name: the two carry different
	// credentials with different lifetimes, and CONTEXT.md's Human session entry
	// is the vocabulary both are written against.
	preLoginCookieName = "lever_pre_login"
	// preLoginTTL is how long the pre-login cookie lives. It is SHORT on
	// purpose: a login attempt that is never completed must not leave a
	// credential lying about for a session's lifetime, and a real login takes
	// seconds, not minutes.
	preLoginTTL = 300
)

// WebsiteConfig is what NewRouter needs.
//
// Every collaborator is optional in the same sense internal/server's Deps is:
// the routes that need a missing collaborator answer 503 rather than pretending
// to work, which is what lets the website be mounted before every feature is
// wired. The nil checks are the handlers' FIRST statements, before any body is
// read, per the repo's 503-versus-401 taxonomy.
type WebsiteConfig struct {
	// Sessions authenticates a browser. Nil means every protected route answers
	// 503.
	Sessions *SessionService
	// Registry is the configured OIDC provider registry. Nil, or a registry with
	// no providers, means /auth/login answers 503 with a fixed message and
	// renders no login form.
	Registry *oidc.Registry
	// Flows is the seam over internal/oidc's unexported *flow: the registry's
	// Verifier method exposes only Exchange, while the start route needs Begin
	// and AuthorizeURL and the callback needs Complete. NewRegistryFlows
	// builds one over a registry; a nil Flows means every front-door route
	// answers 503, the same fact as an un-configured deployment.
	Flows flowAdapter
	// Devices lists and revokes the signed-in human's devices. Nil means the
	// devices page answers 503.
	Devices DeviceLister
	// Minter mints pairing codes for the signed-in human. Nil means the mint
	// form answers 503.
	Minter Minter
	// Settings reads and resets the signed-in human's synced settings. Nil means
	// the settings view answers 503 on both of its routes.
	//
	// It is nil in exactly the two configurations the API's settings route is
	// nil in — no database, or no LEVER_SETTINGS_MASTER_KEY — because the
	// composition root builds both from the same buildSettingsService value, so
	// the website and the API can never disagree about whether there is a
	// settings collaborator.
	Settings SettingsReader
	// Sync reads the signed-in human's sealed-record metadata and their ciphertext,
	// for the total-sync browser surface: GET /sync's metadata table and GET
	// /sync/export's ciphertext download. Nil means both answer 503, and the asset
	// route still serves the .js — the script is embedded and needs no
	// collaborator, and a page that answers 503 must still be able to say so in
	// its own status line rather than in a browser console.
	//
	// IT IS NIL IN EXACTLY ONE CONFIGURATION, which is narrower than Settings is:
	// there is no database. Total sync needs no master key and no cipher, because
	// the server holds ciphertext it cannot open — cmd/lever's syncViewFor returns
	// nil for the one cause and needs one argument rather than settings' three.
	Sync SyncReader
	// Users provisions a user from a verified federated identity. Nil means the
	// callback cannot complete a login and answers the indistinguishable
	// failure response.
	Users Provisioner
	// Protection is the CSRF defence mounted on the state-changing routes
	// (logout, revoke, mint). Nil means those routes answer 503 through
	// CrossOriginMiddleware rather than passing everything through.
	Protection *CrossOriginProtection
	// LoginBudget bounds how often one client address may initiate a login, and
	// is mounted on the /auth/login LEAF and on no other route.
	//
	// THE SEAM EXISTS BECAUSE THIS PACKAGE MAY NOT IMPORT THE LIMITER. The
	// budget's policy is internal/ratelimit's, internal/web imports internal/
	// config and internal/oidc only, and chi's r.With(middleware) has to be
	// written at the registration — which is in this package's route table. So
	// the composition root builds the middleware and hands it over as a plain
	// func(http.Handler) http.Handler: one method of the standard library's,
	// which names no type from either side and so costs this package no import.
	//
	// It is a NIL-able field for the same reason every other collaborator is:
	// nil means "no login budget is configured", which is a stated deployment
	// (LEVER_LOGIN_BURST or LEVER_LOGIN_INTERVAL zero) rather than a failure,
	// and the leaf then answers whatever its handler answers.
	//
	// WHAT IT MUST NOT BE USED FOR. The budget bounds INITIATION, and the
	// initiation route is exactly loginPath. It is mounted on that one line and
	// nowhere else: the per-provider start, the callback, logout and the
	// signed-in pages carry none of it, because refusing a human the completion
	// of a flow they already started would be worse than the flood it prevents.
	LoginBudget func(http.Handler) http.Handler
	// Logger records what the handlers did. Nil falls back to slog.Default.
	Logger *slog.Logger
}

// LoggerOr returns the configured logger, falling back to the given one.
func (cfg WebsiteConfig) LoggerOr(fallback *slog.Logger) *slog.Logger {
	if cfg.Logger == nil {
		return fallback
	}
	return cfg.Logger
}

// defaultLogger is the fallback every handler's LoggerOr call falls back to.
var defaultLogger = slog.Default()

// cookieOptions is what this deployment's cookies are built from: the configured
// base URL and environment, and the session TTL.
//
// IT EXISTS BECAUSE THE HANDLERS MUST NOT BUILD A COOKIE THEMSELVES. Every
// Set-Cookie this package writes comes from a builder in session_cookie.go, and
// every one of those builders takes a CookieOptions — so the reduction from a
// WebsiteConfig to one is here, next to the config it reads, rather than a
// literal repeated at three call sites.
//
// The base URL is the composition root's LEVER_BASE_URL, reached through the
// session service rather than through this struct: it is the same value the
// service refuses to issue a session over in production, so the cookie's Secure
// attribute and the refusal can never disagree about what this deployment is.
//
// A nil Sessions leaves the base URL empty, which is NOT secure and therefore
// renders a cookie without Secure — the safe direction, and unreachable in
// practice: every route that writes a session cookie answers 503 first when
// there is no session service to sign in with.
func (cfg WebsiteConfig) cookieOptions() CookieOptions {
	opts := CookieOptions{}
	if cfg.Sessions != nil {
		opts.BaseURL = cfg.Sessions.cfg.BaseURL
		opts.Env = cfg.Sessions.cfg.Env
		opts.TTL = cfg.Sessions.cfg.TTL
	}
	return opts
}

// errNoFlow means no flow exists for the requested provider label.
var errNoFlow = errors.New("web: no flow for that provider")

// registryFlows adapts an *oidc.Registry onto the flowAdapter seam.
//
// THE ADAPTER EXISTS BECAUSE THE REGISTRY'S PUBLIC SURFACE DOES NOT EXPOSE THE
// FLOW. Registry.Verifier returns oidc.Verifier, whose only method is
// Exchange(code); the concrete *flow's Begin, AuthorizeURL and Complete are
// unexported. A website that wants to mint a PendingFlow, build the authorize
// URL, and complete the callback cannot reach them through the registry alone,
// so the composition root hands the website an adapter built over the same
// registry value — and this is the shape it takes.
//
// It is exported so the composition root (Task 8, cmd/lever) can build one
// without re-deriving it, and it is deliberately THIN: it adds no policy, only
// the type assertions. An unknown label answers the registry's own wrapped
// oidc.ErrNotConfigured, so "unknown label" stays the same fact as
// "un-configured deployment" and no caller compares an error by string.
type registryFlows struct {
	registry *oidc.Registry
}

// NewRegistryFlows returns the flowAdapter seam over one registry.
func NewRegistryFlows(registry *oidc.Registry) flowAdapter {
	return &registryFlows{registry: registry}
}

// Starter returns the flow for one provider label, for the start route.
func (a *registryFlows) Starter(label string) (flowStarter, error) {
	verifier, err := a.verifier(label)
	if err != nil {
		return nil, err
	}
	start, ok := verifier.(flowStarter)
	if !ok {
		return nil, fmt.Errorf("web: verifier for %q does not begin flows: %w", label, errNoFlow)
	}
	return start, nil
}

// Completer returns the flow for one provider label, for the callback's half.
func (a *registryFlows) Completer(label string) (flowCompleter, error) {
	verifier, err := a.verifier(label)
	if err != nil {
		return nil, err
	}
	complete, ok := verifier.(flowCompleter)
	if !ok {
		return nil, fmt.Errorf("web: verifier for %q does not complete flows: %w", label, errNoFlow)
	}
	return complete, nil
}

// verifier looks one provider's flow up, tolerating a nil adapter.
func (a *registryFlows) verifier(label string) (oidc.Verifier, error) {
	if a == nil || a.registry == nil {
		return nil, fmt.Errorf("web: flow lookup: %w", oidc.ErrNotConfigured)
	}
	return a.registry.Verifier(label)
}

// NewRouter builds the website's handler.
//
// The returned handler carries the security-header middleware, so EVERY
// response it writes — a rendered page, a fixed message, a 404 — carries the
// header set, which is the point of a router-level middleware rather than a
// per-render helper.
//
// The composition root (Task 8) mounts this at "/". The routes themselves are
// the front door (login, callback, logout), the devices page, and the mint form
// — the mint route's new home, per Resolution 1.
func NewRouter(cfg WebsiteConfig) http.Handler {
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.Flows == nil && cfg.Registry != nil {
		// The common wiring: a registry with no explicit adapter gets the
		// adapter built over it, so a composition root that configures
		// providers does not have to remember the seam.
		cfg.Flows = NewRegistryFlows(cfg.Registry)
	}

	// chi is the router the whole tree already uses (internal/server/routes.go):
	// one router, method-specific routes, a NotFound handler, and no
	// pattern-precedence rules to fight. The website's routes are method-
	// specific because a browser POSTing to a GET-only path must not silently
	// succeed.
	r := chi.NewRouter()

	// The front door. The login page is served by the same handler whether or
	// not providers are configured; the un-configured case answers 503 from
	// inside it, which is the acceptance criterion.
	//
	// The LOGIN BUDGET IS MOUNTED ON THE LEAF AND ON NO OTHER LINE BELOW. It is
	// r.With(...) rather than a group or a router-level Use for the reason
	// internal/server's claim budget gives on its own mount: a group-level
	// middleware wraps every sibling the group gains later, and burning a
	// client's login budget on the per-provider start or on the callback would
	// be self-inflicted denial of service — the callback especially, where the
	// human is mid-flow and has no other way to finish.
	if cfg.LoginBudget != nil {
		r.With(cfg.LoginBudget).Get(loginPath, loginHandler(cfg))
	} else {
		r.Get(loginPath, loginHandler(cfg))
	}
	r.Get(loginPath+"/{label}", startLoginHandler(cfg))
	r.Get(loginPath+"/callback", callbackHandler(cfg))
	r.Post(logoutPath, logoutHandler(cfg))

	// The signed-in pages, behind the session middleware. RequireHumanSession
	// answers 401-with-Location for an unsigned browser and 503 for a missing
	// SessionStore, so the handlers below can rely on a Human being present.
	session := RequireHumanSession(cfg.Sessions, loginPath)
	csrf := CrossOriginMiddleware(cfg.Protection)

	// homePath is the landing page: the devices view for a signed-in human.
	home := devicesHandler(cfg)
	r.With(session).Get(homePath, home)
	r.With(session).Get(devicesPath, home)
	r.With(session, csrf).Post(devicesPath+"/revoke", revokeDeviceHandler(cfg))
	r.With(session).Get(mintPath, mintHandler(cfg))
	r.With(session, csrf).Post(mintPath, mintHandler(cfg))
	// The settings view and its reset. The middleware order is session THEN csrf
	// on the POST, matching the two state-changing routes above: the reset is
	// keyed on the caller's user id, so it must not run for a browser that is not
	// signed in.
	r.With(session).Get(settingsPath, settingsHandler(cfg))
	r.With(session, csrf).Post(settingsPath+"/reset", resetSettingsHandler(cfg))
	// The total-sync browser surface: the metadata table, the ciphertext download,
	// and the one same-origin asset the page loads.
	//
	// THE EXPORT IS A GET WITH NO CSRF MOUNT AND THAT IS CORRECT rather than an
	// omission. It changes nothing server-side — it reads rows the caller owns and
	// writes them to the caller's own disk — so there is no state to forge a request
	// against, and the rule this file states ("any new state-changing route must
	// carry csrf") does not reach it. The asset is a GET for the same reason twice
	// over.
	//
	// ALL THREE SIT BEHIND session: the table is the human's own metadata, the
	// download is the human's own ciphertext, and the script only ever does anything
	// on a page that renders behind the session.
	r.With(session).Get(syncPath, syncHandler(cfg))
	r.With(session).Get(syncExportPath, syncExportHandler(cfg))
	r.With(session).Get(staticPath, syncStaticHandler())

	r.NotFound(notFoundPage)

	return securityHeaders(r)
}
