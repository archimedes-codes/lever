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
//
// POST /control/decisions IS THE EXCEPTION WORTH NAMING IN THE HEADER, because it
// is the one route in lever that ACCEPTS a remote answer to a permission prompt and
// it lives here rather than beside its /v1 sibling for the reason R3 gives: a device
// token proves a machine, not a person. Its path is deliberately NOT under /v1 and
// handlers_control_decisions.go's header carries the silent-shadow hazard between
// the two. render_test.go's TestWebsiteRouteCountIsPinned enumerates every route in
// this table, so the next addition is a deliberate edit rather than a diff line
// nobody counts.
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
	// notificationPreferencesPath is the per-user notification preferences page:
	// one row per channel with its metadata, and the save/disable/clear form. Both
	// the GET and the POST register on this one path — the method-specific routes
	// are what chi uses to tell them apart — so the constant is declared once and
	// both registrations read it.
	notificationPreferencesPath = "/settings/notifications"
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
	// syncVaultKeyPath is the browser vault-unlock delivery: on SUCCESS, JSON of
	// the caller's own wrapped vault key and whether a row exists; on every error
	// arm, the package's fixed HTML message. It is a GET because it changes
	// nothing server-side, so it carries no CSRF token — see
	// handlers_sync_vault_delivery.go's header. It is declared beside the other
	// two sync paths, written out rather than derived, for the reason the
	// comment above syncExportPath gives: chi panics at boot on a duplicate
	// pattern, and a string operation between two registrations would turn a
	// typo into a startup failure rather than a diff line.
	syncVaultKeyPath = "/sync/vault-key"
	// staticPath is one of the same-origin JavaScript assets, served from the
	// embedded tree by writeStaticAsset.
	//
	// IT IS AN EXACT PATH AND NEVER A PATTERN. `script-src 'self'` forbids an
	// inline script, so the browser surface has to load external files, and it
	// has to be same-origin or the policy blocks it. writeStaticAsset compares the
	// request's path against the allowlist of known assets and answers 404
	// for anything else, so there is no directory to traverse and no path
	// parameter to resolve.
	staticPath = "/static/sync.js"
	// staticDOMPath is the second same-origin JavaScript asset: the DOM, fetch and
	// state half of the browser surface, split out of staticPath when the pure
	// crypto half crossed the file-size breakpoint. It is loaded AFTER staticPath
	// by sync.html, both with `defer`, so the pure helpers this file calls are
	// already defined when its bootstrap runs. Declared beside staticPath for the
	// same reason: chi panics at boot on a duplicate pattern, and a string
	// operation between two registrations would turn a typo into a startup
	// failure rather than a diff line.
	staticDOMPath = "/static/sync-dom.js"
	// staticCSSPath is the shared Material 3 Expressive stylesheet. It is public
	// because the login page loads it before a human session exists.
	staticCSSPath = "/static/app.css"
	// controlDecisionPath is the ONE route in lever that accepts a remote answer to
	// a permission prompt: POST /control/decisions, behind RequireHumanSession and
	// the CSRF protection, in handlers_control_decisions.go.
	//
	// IT IS NOT "/v1/control/decisions", AND THE DISTANCE BETWEEN THE TWO IS A
	// SECURITY BOUNDARY rather than a prefix preference. internal/server registers
	// /v1/control/decisions on ITS router and its handler is a deliberate 403
	// (handlers_control_decisions_denied.go): a device token proves a machine, not a
	// person, so R3 forbids it answering a prompt. CHI DOES NOT PANIC WHEN TWO
	// GROUPS REGISTER THE SAME METHOD ON THE SAME PATTERN — the second silently
	// wins — so "tidying" this path would delete that refusal with no error and no
	// test failure, and a device Controller would reach the human-only route.
	// render_test.go's TestWebsiteRouteCountIsPinned asserts this path is
	// registered and that it does not begin with /v1; neither guard can see
	// internal/server, so the literal stays a literal.
	controlDecisionPath = "/control/decisions"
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
	// BaseURL is the deployment's configured public origin. Rendered absolute
	// links use it so a TLS-terminating proxy does not make an HTTPS site emit
	// plaintext links. Empty preserves the request-derived fallback for
	// hand-built configurations and development tests.
	BaseURL string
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
	// Presence reads the live presence leases behind the devices page's Reachable
	// column.
	//
	// NIL MEANS THE DEVICES PAGE SHOWS NO PRESENCE COLUMN AND /control/decisions
	// ANSWERS 503. It is a different fact from a nil Devices and the two must not
	// be conflated: no database means the page cannot list anything and answers 503
	// whole, while no presence registry means the page renders its device list and
	// simply has no reachability evidence to show. The second is the honest
	// deployment for a lever that has never run a Target, and rendering a blank
	// Reachable column is what "there is recent evidence, never proof of absence"
	// looks like on a page.
	Presence PresenceReader
	// DecisionRelay carries a signed-in human's answer to a permission prompt to
	// the Target that asked.
	//
	// NIL MEANS THE DEVICES PAGE SHOWS NO PRESENCE COLUMN AND /control/decisions
	// ANSWERS 503. It is the only collaborator in this struct whose absence closes
	// a route that ACCEPTS something rather than one that reads, which is why the
	// nil check is the first statement in controlDecisionHandler and why the
	// message it answers with names the relay rather than the device list.
	//
	// THERE IS NO DEVICE-TOKEN ARM ON THIS SEAM AND NONE MAY BE ADDED. R3: a device
	// token proves a machine, not a person, so internal/server answers
	// POST /v1/control/decisions 403 and the accepting route is this one. See
	// handlers_control_decisions.go's header for the silent-shadow hazard between
	// the two paths.
	DecisionRelay DecisionRelayer
	// ControlOwnership proves a device belongs to the human who is answering, so
	// POST /control/decisions can refuse an answer for somebody else's Target.
	//
	// IT IS A SEPARATE COLLABORATOR FROM DecisionRelay ON PURPOSE, and the two nil
	// checks are separate for that reason: the relay needs the stream registry and
	// this needs a device row, so a deployment can have one and not the other, and
	// folding them into one seam would mean the route discovering which half was
	// missing after it had already decided to act.
	//
	// NIL MEANS THE DECISION ROUTE ANSWERS 503 AND RELAYS NOTHING. That is the safe
	// direction rather than a convenience: an ownership question that cannot be
	// asked is an ownership question that must not be answered by assumption, so a
	// deployment with no way to check is a deployment that accepts no answers. The
	// message names the collaborator rather than the route, for the reason every
	// other per-handler 503 message in this package states, and the tests tell this
	// 503 apart from the middleware's and from the nil relay's by message rather
	// than by status.
	ControlOwnership ControlOwnership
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
	// Sync reads the signed-in human's sealed-record metadata, their ciphertext,
	// and their wrapped recovery key, for the total-sync browser surface: GET
	// /sync's metadata table, GET /sync/export's ciphertext download and GET
	// /sync/vault-key's wrapped-key delivery. Nil means all three answer 503,
	// and the asset routes still serve the .js files — the scripts are embedded
	// and need no collaborator, and a page that answers 503 must still be able to
	// say so in its own status line rather than in a browser console.
	//
	// IT IS NIL IN EXACTLY ONE CONFIGURATION, which is narrower than Settings is:
	// there is no database. Total sync needs no master key and no cipher, because
	// the server holds ciphertext it cannot open — cmd/lever's syncViewFor returns
	// nil for the one cause and needs one argument rather than settings' three.
	Sync SyncReader
	// Preferences manages the signed-in human's per-user notification channels:
	// the metadata page and the save/disable/clear writes. Nil means both routes
	// answer 503.
	//
	// IT IS NIL IN EXACTLY THE CONFIGURATIONS cmd/lever's preferencesViewFor
	// answers nil for — no database, no settings service, or no notification
	// cipher — and the website answers 503 for all of them without telling them
	// apart: this page has no way to say which, and a second message would put a
	// hint about the deployment's key configuration in front of a browser.
	Preferences NotificationPreferences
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
	// The notification-preferences page and its write route. The middleware order
	// is session THEN csrf on the POST, for the same reason as the reset: every
	// mutation is keyed on the caller's user id, so it must not run for a browser
	// that is not signed in. The GET and the POST share one path; chi's
	// method-specific routes are what tell them apart.
	r.With(session).Get(notificationPreferencesPath, preferencesHandler(cfg))
	r.With(session, csrf).Post(notificationPreferencesPath, preferencesWriteHandler(cfg))
	// The total-sync browser surface: the metadata table, the ciphertext download,
	// the wrapped-key delivery, the JavaScript assets the sync page loads, and the
	// public stylesheet shared by every page.
	//
	// THE EXPORT, THE DELIVERY AND THE ASSETS ARE GETS WITH NO CSRF MOUNT AND THAT
	// IS CORRECT rather than an omission. None changes anything server-side — the
	// export reads rows the caller owns and writes them to the caller's own disk,
	// the delivery reads the caller's own wrapped key, and the assets are public
	// JavaScript — so there is no state to forge a request against, and the rule
	// this file states ("any new state-changing route must carry csrf") does not
	// reach any of them.
	//
	// ALL SIX SIT BEHIND session: the table is the human's own metadata, the
	// download is the human's own ciphertext, the delivery is the human's own
	// wrapped key, and the scripts only ever do anything on a page that renders
	// behind the session.
	//
	// THE DELIVERY ROUTE CARRIES ONE EXTRA MIDDLEWARE, MOUNTED BEFORE session:
	// syncVaultKeyNoStoreMiddleware sets Cache-Control: no-store on every
	// response the route can produce. chi applies r.With's middlewares in the
	// order listed, first listed outermost, so the no-store header is on the
	// response writer before RequireHumanSession answers — which is what covers
	// the 401 redirect, the 503 unavailable and the 500 misconfiguration the
	// middleware writes itself, arms a handler-first statement can never reach.
	// No other route carries it: the assets keep their public max-age=300 and
	// the pages keep no directive of their own.
	r.With(session).Get(syncPath, syncHandler(cfg))
	r.With(session).Get(syncExportPath, syncExportHandler(cfg))
	r.With(syncVaultKeyNoStoreMiddleware, session).Get(syncVaultKeyPath, syncVaultKeyHandler(cfg))
	r.Get(staticCSSPath, syncStaticHandler())
	r.With(session).Get(staticPath, syncStaticHandler())
	r.With(session).Get(staticDOMPath, syncStaticHandler())

	// The remote-control human surface: the ONE route where a remote answer to a
	// gate is accepted. Session THEN CSRF, in that order, matching the three
	// state-changing routes above — an unsigned browser must not reach a handler
	// whose whole argument is that a human answered.
	//
	// THE CSRF MOUNT IS NOT OPTIONAL HERE AND IT IS NOT A BYPASS EITHER. A
	// non-browser Controller cannot satisfy the Origin / Sec-Fetch-Site check and
	// MUST NOT be able to, because the defence's subject is "this came from a page a
	// human is looking at"; a same-origin fetch from the human's own browser
	// satisfies it with nothing bypassed. A nil Protection therefore answers 503 from
	// CrossOriginMiddleware BEFORE this handler's own nil-DecisionRelay check can
	// run, and the two 503s are told apart by message in the tests rather than by
	// status.
	r.With(session, csrf).Post(controlDecisionPath, controlDecisionHandler(cfg))

	r.NotFound(notFoundPage)

	return securityHeaders(r)
}
