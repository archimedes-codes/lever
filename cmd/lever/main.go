// Command lever is the Go backend for the Archimedes family of tools: device
// pairing, settings sync, and notifying a human when a session has a question
// or finishes.
//
// This file is the composition root and the only place in the program allowed
// to call os.Exit. Everything else returns errors: buildApp wires the
// collaborators, newServer builds the HTTP edge, run serves until the process
// is asked to stop, and runMigrations applies the schema. Each is separately
// callable, which is what lets cmd/lever/main_test.go drive the real wiring
// without spawning a process.
//
// lever boots happily with no Postgres and no SMTP: the store becomes
// store.Disabled, notifications go to the log, and /healthz answers. That
// property is asserted by tests and must stay true.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/archimedes-codes/lever/internal/auth"
	"github.com/archimedes-codes/lever/internal/config"
	"github.com/archimedes-codes/lever/internal/notify"
	"github.com/archimedes-codes/lever/internal/ratelimit"
	"github.com/archimedes-codes/lever/internal/server"
	"github.com/archimedes-codes/lever/internal/store"
	"github.com/archimedes-codes/lever/internal/store/migrations"
	"github.com/archimedes-codes/lever/internal/web"
)

// version and commit are stamped at build time by the Makefile and Dockerfile:
//
//	go build -ldflags "-X main.version=$(VERSION) -X main.commit=$(COMMIT)"
//
// The defaults are what GET /v1/version reports for an unstamped `go build`,
// which is honest about the binary being a local one.
var (
	version = "dev"
	commit  = "unknown"
)

func main() {
	migrate := flag.String("migrate", "",
		"apply migrations and exit: 'up'. 'down' is accepted and refused: "+
			"lever has no down migrations, see ARCHITECTURE.md")
	flag.Parse()

	cfg, err := config.Load()
	if err != nil {
		// The logger is not built yet — config failed, which is exactly the
		// thing that must be reported before a logger exists.
		fmt.Fprintf(os.Stderr, "lever: %v\n", err)
		os.Exit(1)
	}

	logger := newLogger(cfg)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if *migrate != "" {
		if err := runMigrations(ctx, cfg, logger, migrateDirection(*migrate)); err != nil {
			logger.Error("migration run failed", "error", err)
			os.Exit(1)
		}
		return
	}

	if err := run(ctx, cfg, logger); err != nil {
		logger.Error("lever exited with an error", "error", err)
		os.Exit(1)
	}
}

// newLogger builds the JSON logger the whole process shares. The level comes
// from LEVER_LOG_LEVEL, which config has already validated.
func newLogger(cfg *config.Config) *slog.Logger {
	return slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
		Level: cfg.Level(),
	}))
}

// app is the set of collaborators buildApp assembles: what the server serves
// with, plus the handles main owns and must release.
type app struct {
	// store is the persistence seam; the caller closes it.
	store store.Store
	// notifier is the channel notifications go out over, never nil.
	notifier notify.Notifier
	// deps is what newServer hands to the router.
	deps server.Deps
	// loginLimiter is the SECOND attempt budget, the one mounted on the website's
	// login leaf. It rides on app rather than on Deps because internal/server does
	// not know the website exists: Deps.Web is an http.Handler the composition root
	// built with the budget already mounted on the leaf. run owns its sweeper.
	loginLimiter ratelimit.Limiter
	// sessions is the session service the website authenticates browsers with, and
	// the handle run's sweeper sweeps. Nil exactly when there is no database, so
	// the website's session routes answer 503 rather than pretending.
	sessions *web.SessionService
}

// buildApp opens the collaborators: the store, and the notifier the SMTP
// configuration selects. It performs the database connection, so it fails when
// a configured database is unreachable — a misconfiguration worth stopping for.
//
// The store is returned open, not closed; the caller owns it.
func buildApp(ctx context.Context, cfg *config.Config, logger *slog.Logger) (*app, error) {
	st, err := openStore(ctx, cfg, logger)
	if err != nil {
		return nil, err
	}

	notifier := buildNotifier(cfg, logger)
	limiter := buildLimiter(cfg, logger)
	loginLimiter := buildLoginLimiter(cfg, logger)
	pairing, verifier := buildPairing(st, logger)
	devices := buildDevices(st, logger)
	settings := buildSettingsService(st, cfg)
	sessions := buildSessions(st, cfg, logger)

	// The boot context is threaded into the registry builder and consumed
	// there: buildOIDC hands it to oidc.New, which bounds the discovery fetch
	// every provider performs at boot. Cancelling it cancels that fetch, so a
	// shutdown during boot stops the outbound HTTPS instead of running it to
	// completion against a dead process.
	registry, err := buildOIDC(ctx, cfg, logger)
	if err != nil {
		return nil, err
	}

	// The website, built over the SAME store and the SAME pairing service. It is
	// nil exactly when there is no database, and NOT nil when OIDC is
	// un-configured — that case has to answer a real 503 from a real handler,
	// because an unmounted /auth/login would answer 404 and a 404 says the website
	// does not exist. See buildWeb for the two conditions and why they differ.
	//
	// The settings argument is the SAME value Deps.Settings gets, built by the one
	// buildSettingsService above: the website's settings view is then nil in
	// exactly the two deployment states Deps.Settings is nil in — no database, or
	// no master key — and the two can never disagree about whether there is a
	// settings collaborator.
	webHandler, err := buildWeb(st, sessions, registry, pairing, settings, loginLimiter, cfg, logger)
	if err != nil {
		return nil, err
	}

	return &app{
		store:        st,
		notifier:     notifier,
		loginLimiter: loginLimiter,
		sessions:     sessions,
		deps: server.Deps{
			Store:    st,
			Notifier: notifier,
			// Pairing is the service, because server.Deps.Pairing is a concrete
			// *auth.PairingService. Verifier is tokenVerifier over that same
			// service, because the middleware calls a TokenVerifier directly
			// and that is the call the device-miss translation has to sit on —
			// and because the wrapper's type, not the service's, is what makes
			// the translation impossible to bypass (see buildPairing).
			//
			// Pairing, Verifier and Devices are nil together when
			// LEVER_DATABASE_URL is unset: all three need a *store.PG and
			// store.Open returned store.Disabled. Then POST /v1/pairing/claim
			// and the two /v1/devices/current routes answer 503, and a
			// protected route answers 503 with a bearer token and 401 without
			// one — never a plausible fake, and never a 401 for a token that
			// was merely never checked.
			Pairing:  pairing,
			Verifier: verifier,
			// Devices is the self-management service over the SAME *store.PG,
			// passed straight through: *store.PG satisfies auth.DeviceReader
			// structurally, so there is no adapter here and there must not be
			// one. pairingStoreAdapter exists to translate ONE method's miss
			// (pgx.ErrNoRows → auth.ErrInvalidToken); the device read's miss
			// needs no translation — a miss on an AUTHENTICATED device means
			// the row vanished between authentication and the read, which is a
			// server-side fact the handler answers with a 500, not a 401. A
			// second adapter would be a second policy.
			Devices: devices,
			// Settings pairs the cipher buildSettings built with the SAME
			// *store.PG buildDevices received, and it is nil for either of
			// the two causes Deps.Settings names: no database, or no
			// LEVER_SETTINGS_MASTER_KEY. Both halves are built together or
			// neither is, which is what server.NewSettingsService's nil
			// branch enforces — so GET and PUT /v1/settings answer 503 for
			// exactly those two deployment states and for nothing else.
			Settings: settings,
			// The attempt budget is built from configuration alone, so it is
			// NOT tied to the database the way the three above are: "no budget"
			// is a stated configuration (a zero LEVER_CLAIM_BURST or
			// LEVER_CLAIM_INTERVAL), not a side effect of having no store. A
			// nil Limiter means POST /v1/pairing/claim carries no budget at all
			// (see buildLimiter).
			Limiter: limiter,
			// Web is the website, mounted at "/" by buildRouter. Nil means the
			// mount is skipped and every path outside /v1 and /healthz answers
			// the JSON 404, which is what keeps the no-database boot property
			// true: /healthz still answers 200 and nothing pretends a login
			// exists.
			Web:     webHandler,
			Version: version,
			Commit:  commit,
		},
	}, nil
}

// buildLimiter builds the claim attempt budget from configuration, or returns
// nil when there is none.
//
// nil is a configuration answer, not a failure: ratelimit.New disables the
// budget on a zero Burst or a zero Interval, exactly as an unset
// LEVER_DATABASE_URL means "no store", and buildApp must not fail on it. The
// check here is deliberately kept even though New handles the disabled case,
// because what Deps carries must be visibly nil rather than a limiter that
// happens to permit everything.
//
// It does NOT depend on the database, so unlike buildPairing it is not tied to
// a *store.PG — tying it there would drop the budget precisely when there is no
// database, which is backwards: "no budget" is a stated configuration, not a
// side effect.
//
// What the budget bounds is the resource cost of a claim, not the odds of
// guessing one: pairing codes are 256 bits (internal/auth randomBytes = 32), so
// guessing is dead at every constructible rate. Do not describe this as
// anti-brute-force.
//
// The key is the client address the server resolved: the TCP peer, unless
// LEVER_TRUSTED_PROXIES names a proxy whose X-Forwarded-For lever believes. With
// no allowlist configured — the default — that value cannot be renamed by a
// header, so this is a bound on an address the connection actually arrived from
// rather than one a client chose. See internal/server/clientip.go.
func buildLimiter(cfg *config.Config, logger *slog.Logger) ratelimit.Limiter {
	budget := config.AttemptBudget{Burst: cfg.ClaimBurst, Interval: cfg.ClaimInterval}
	if budget.Burst == 0 || budget.Interval == 0 {
		logger.Info("claim budget: disabled (LEVER_CLAIM_BURST or LEVER_CLAIM_INTERVAL is zero)")
		return nil
	}
	logger.Info("claim budget: enabled", "burst", budget.Burst, "interval", budget.Interval.String())
	return ratelimit.New(budget)
}

// buildPairing returns the two collaborators the composition root hands to the
// server, or nil for both when there is no database to back either.
//
// Pairing is the *auth.PairingService the claim handler calls. Verifier is
// tokenVerifier over that same service: auth.RequireDeviceToken calls a
// TokenVerifier directly and the device-miss translation has to be on that path
// — see pairing.go. Both are nil together or not at all, so the two routes can
// never disagree about whether a database exists.
//
// The verifier is deliberately NOT the service itself. *auth.PairingService
// satisfies auth.TokenVerifier, so returning it would compile and would still
// answer 401 for a revoked device — but only because the adapter happens to sit
// inside the service's store field, which is a fact about this line and not
// about the wiring. tokenVerifier's method set is what makes the translation
// reachable by construction; TestBuildPairingWiresAVerifierThatIsNotABareService
// pins it, and the point of the type is that a future card cannot bypass it.
//
// store.Open returns the store.Store INTERFACE, which is why this is a type
// assertion at all: the pairing methods live on *store.PG, and a store.Store
// value can never satisfy auth.PairingStore. The assertion failing IS the "no
// database" case — store.Open returns store.Disabled exactly when
// LEVER_DATABASE_URL is unset — so the nil return is a configuration answer and
// not a failure, and buildApp must not fail on it.
//
// The nil is not logged: store.Open has already warned at Warn level that
// LEVER_DATABASE_URL is unset, and a second line would be the same fact twice.
func buildPairing(st store.Store, logger *slog.Logger) (pairing *auth.PairingService, verifier auth.TokenVerifier) {
	pg, ok := st.(*store.PG)
	if !ok {
		return nil, nil
	}
	service := auth.NewPairingService(productionSetPairingStore(pg), logger)
	// The verifier is the adapter type, NOT the service: tokenVerifier's method
	// set exists so the device-miss translation cannot be bypassed by a future
	// card wiring the service straight into Deps.Verifier (see pairing.go).
	return service, tokenVerifier{pairing: service}
}

// buildDevices returns the self-management service the composition root hands
// the server over the SAME *store.PG buildPairing received, or nil when there
// is no database to back it.
//
// The *store.PG is passed through with no adapter, and pairing.go's header is
// the place a reader looks for one: that file's pairingStoreAdapter exists to
// translate a SINGLE method's miss (pgx.ErrNoRows → auth.ErrInvalidToken), and
// the device read needs no translation. A miss on an authenticated device
// means the row vanished between authentication and the read — a server-side
// fact the handler answers with a 500, not a 401 — so there is nothing for an
// adapter to relabel, and a second adapter would be a second policy for the
// same fact.
//
// store.Open returns the store.Store INTERFACE, so this is a type assertion for
// the same reason buildPairing's is: the device read lives on *store.PG, and a
// store.Store value can never satisfy auth.DeviceReader. The assertion failing
// IS the "no database" case — store.Open returns store.Disabled exactly when
// LEVER_DATABASE_URL is unset — so the nil return is a configuration answer and
// not a failure, and buildApp must not fail on it.
//
// The nil is not logged, for the same reason buildPairing's is not: store.Open
// has already warned at Warn level that LEVER_DATABASE_URL is unset, and a
// second line would be the same fact twice.
func buildDevices(st store.Store, logger *slog.Logger) *auth.DeviceService {
	pg, ok := st.(*store.PG)
	if !ok {
		return nil
	}
	return auth.NewDeviceService(pg, logger)
}

// buildNotifier picks the notification channel from configuration. With no
// SMTP host set, that is the log notifier — visible rather than silently
// dropped — which is what lets lever run end to end before mail is configured.
func buildNotifier(cfg *config.Config, logger *slog.Logger) notify.Notifier {
	if cfg.SMTP.Configured() {
		logger.Info("notifications: sending mail",
			"channel", "email", "host", cfg.SMTP.Host, "from", cfg.SMTP.From)
		return notify.NewEmail(cfg.SMTP)
	}
	logger.Warn("notifications: LEVER_SMTP_HOST is unset, notifications will be logged instead of sent")
	return notify.NewLog(logger)
}

// openStore connects the database, or returns the disabled store when
// LEVER_DATABASE_URL is unset. The rule lives in store.Open; this wrapper exists
// so the store's lifecycle is visible at the one place it begins.
func openStore(ctx context.Context, cfg *config.Config, logger *slog.Logger) (store.Store, error) {
	st, err := store.Open(ctx, *cfg, logger)
	if err != nil {
		return nil, fmt.Errorf("lever: open store: %w", err)
	}
	return st, nil
}

// newServer builds the HTTP edge over the given dependencies. It is a function
// rather than an inline call so a test can build the same server buildApp
// describes.
func newServer(cfg *config.Config, logger *slog.Logger, deps server.Deps) (*server.Server, error) {
	srv, err := server.New(cfg, logger, deps)
	if err != nil {
		return nil, fmt.Errorf("lever: build server: %w", err)
	}
	return srv, nil
}

// sweeper is the capability cmd/lever needs in order to own a limiter's
// eviction. ratelimit.Limiter does not declare Run, and adding it there would
// have meant editing internal/ratelimit/limiter.go, which this change did not
// own — so the composition root names the method it needs instead of asserting
// on a concrete type.
type sweeper interface {
	ratelimit.Limiter
	Run(ctx context.Context) error
}

// runSweeper owns the claim budget's sweeper for as long as ctx lives: it
// starts ratelimit.Memory.Run in a goroutine and JOINs it before returning, so
// nothing outlives the process.
//
// cmd/lever owns this goroutine for the same reason it owns the store: the
// server cannot close what it did not open ("whoever opened the store closes
// it", internal/server/server.go), and internal/server must not start a
// goroutine on the hot path of a collaborator it merely holds a nil-able
// reference to. Sweep is O(live addresses), so the alternative — sweeping once
// per claim — would put that cost on the one route in /v1 an unauthenticated
// client can reach with no session and no device token, which is the opposite
// of what an abuse budget is for.
//
// Run is NOT a member of ratelimit.Limiter, so the method is reached through a
// local capability interface rather than a type assertion on ratelimit.Memory.
// That keeps the dependency on the METHOD, not on Memory's concrete shape, lets
// a test double stand in, and matches this package's existing habit of an
// adapter type at the composition root (tokenVerifier, cmd/lever/pairing.go).
//
// A nil limiter is the "no budget" answer; a limiter without Run is a wiring bug
// worth an Error line rather than a silent no-op.
func runSweeper(ctx context.Context, limiter ratelimit.Limiter, logger *slog.Logger) {
	if limiter == nil {
		// No budget, so no entries and nothing to evict. Log it once: an
		// operator who expects eviction to be happening should be able to see
		// that it is not, and the reason is a config value.
		logger.Info("claim budget: sweeper not started (LEVER_CLAIM_BURST or LEVER_CLAIM_INTERVAL is zero)")
		return
	}

	sw, ok := limiter.(sweeper)
	if !ok {
		// Fail loudly rather than silently: the budget is enforcing, the
		// eviction is not, and an operator cannot see that from a health check.
		// Do NOT invent a per-request sweep here to compensate.
		logger.Error("claim budget: sweeper not started, limiter has no Run",
			"type", fmt.Sprintf("%T", limiter))
		return
	}

	// Buffered by one so the goroutine can never block on its send, which would
	// defeat the join this function exists to perform.
	done := make(chan error, 1)
	go func() { done <- sw.Run(ctx) }()

	// The join. Run returns ctx.Err(), so context.Canceled is the expected value
	// on the shutdown path.
	err := <-done
	if err != nil && !errors.Is(err, context.Canceled) {
		// Anything else means the sweeper stopped while the process was still
		// up, so the budget's memory is now unbounded until the next restart.
		logger.Error("claim budget: sweeper stopped before shutdown", "error", err)
	}
}

// logStartup records the build identity and the whole configuration, with every
// secret masked by config.Safe(). This is the line an operator should paste
// into an incident thread: it says what the process was started with, without
// repeating a password or a connection string.
func logStartup(cfg *config.Config, logger *slog.Logger) {
	logger.Info("lever starting",
		"version", version,
		"commit", commit,
		// cfg.Safe() is a map[string]string, so slog renders it as a nested
		// object. Passing it through slog.Any instead renders the Attr struct
		// — {"Key":…,"Value":{}} — which is the useless output this line
		// exists to avoid, and which
		// TestLogStartupRecordsMaskedSettingsAsAnObject pins.
		"config", cfg.Safe(),
	)
}

// run serves until ctx is cancelled, then shuts down gracefully within the
// configured timeout. It returns nil on a clean stop and a wrapped error
// otherwise, and it never calls os.Exit — that is main's to do.
//
// It owns the store it opens, so every return path closes it.
func run(ctx context.Context, cfg *config.Config, logger *slog.Logger) error {
	logStartup(cfg, logger)

	a, err := buildApp(ctx, cfg, logger)
	if err != nil {
		return err
	}
	defer a.store.Close()

	srv, err := newServer(cfg, logger, a.deps)
	if err != nil {
		return err
	}

	logger.Info("lever listening",
		"address", cfg.Address,
		"base_url", cfg.BaseURL,
		"store", a.store.Driver(),
	)

	// The background sweepers are started here and joined on the way out: cmd/lever
	// owns the two budgets it built and the session service it built over the store,
	// exactly as run owns the store above. srv.Start is the blocking call, so the
	// defer is what makes the join happen on every return path rather than only the
	// clean one — and it runs before `defer a.store.Close()`, in reverse order, which
	// is the order that matters: a sweeper still holding a pool reference while the
	// pool closes would be a use-after-close rather than a leak.
	//
	// FOUR goroutines, ONE function. The claim budget's, the login budget's, the
	// session sweeper's and the pairing-code sweeper's are all owned here, because
	// internal/server must never start one: it holds a nil-able reference to each,
	// and "whoever opened it owns it" is the rule that put the limiter's sweeper in
	// this package.
	//
	// The session service is reached through the capability interface
	// sessionSweeper rather than through *web.SessionService, so the dependency is
	// on the METHOD — the same move the sweeper interface makes for Run. The
	// pairing sweeper is reached the same way, through pairingSweeper rather than
	// through *store.PG.
	//
	// The two capability interfaces below are filled through pairingSweeperFor and
	// the a.sessions check rather than by assigning the concrete types into
	// interface fields directly.
	//
	// THE TYPED-NIL GUARD IS DEFENSIVE, NOT LOAD-BEARING TODAY — and saying so is
	// the point of this paragraph, because the previous version called it
	// "LOAD-BEARING" and sent the next reader looking for a configuration that does
	// not exist. The failure it defends against is real: a.store is a store.Store,
	// so assigning its nil *store.PG to an interface field directly would make the
	// field NON-nil while holding a nil pointer, and runBackgroundSweepers would
	// start a goroutine that sweeps a nil pool — "the server boots with no
	// Postgres" would fail on a goroutine rather than on a route.
	//
	// WHAT MAKES IT UNREACHABLE TODAY: store.Open is the ONLY constructor of a
	// store.Store in the tree. It returns *Disabled when LEVER_DATABASE_URL is
	// unset and otherwise a *PG whose pgxpool.NewWithConfig would already have
	// failed on an unusable config, and *PG's pool field is unexported with no
	// setter — so there is no *PG anywhere in the program with a nil pool. The
	// assertion's failure arm therefore never fires in production, and its success
	// arm is what every configured-database boot takes.
	//
	// It stays anyway, because it costs one type assertion and the day a second
	// Store implementation appears the alternative is a nil-pointer sweep. What
	// changed is the comment: a guard that claims to be load-bearing invites the
	// next reader to go find the configuration that reaches it, and there isn't
	// one. TestThePairingSweeperTypedNilGuardKeepsADisabledStoreOutOfTheInterface
	// pins the CONVERSION, which is the part a future Store implementation would
	// actually exercise.
	var (
		sessionService sessionSweeper
		pairingSweep   pairingSweeper
	)
	if a.sessions != nil {
		sessionService = a.sessions
	}
	pairingSweep = pairingSweeperFor(a.store)
	defer runBackgroundSweepers(ctx, backgroundSweepers{
		sessions:        sessionService,
		sessionInterval: cfg.SessionSweepInterval,
		pairing:         pairingSweep,
		pairingInterval: cfg.PairingSweepInterval,
		claim:           a.deps.Limiter,
		login:           a.loginLimiter,
		logger:          logger,
	})

	// Cancelling ctx — SIGINT, SIGTERM, or a test — triggers the graceful
	// shutdown inside Serve, so there is one exit path and no second goroutine
	// waiting on the signal here.
	if err := srv.Start(ctx); err != nil {
		return err
	}

	logger.Info("lever stopped")
	return nil
}

// migrateDirection is the direction `lever -migrate` was asked to run.
type migrateDirection string

// The directions the -migrate flag accepts. migrateDown is accepted by the
// parser and then refused by the runner, so the refusal carries the runner's
// explanation rather than a flag-parsing error.
const (
	migrateUp   migrateDirection = "up"
	migrateDown migrateDirection = "down"
)

// runMigrations applies (or refuses to unwind) the embedded schema, then exits.
//
// The direction is validated before anything else, so a typo cannot be
// misread as the other direction and act on a live database.
func runMigrations(ctx context.Context, cfg *config.Config, logger *slog.Logger, dir migrateDirection) error {
	switch dir {
	case migrateUp, migrateDown:
	default:
		return fmt.Errorf("lever: unknown migration direction %q: want %q or %q",
			dir, migrateUp, migrateDown)
	}

	// Refused before anything else, including the database check: down
	// migrations are unsupported whether or not a database is configured, and
	// answering "set LEVER_DATABASE_URL" here would send an operator off to do
	// something that changes nothing. The error explains why and points at the
	// docs, so nobody is left guessing whether the schema reverted.
	if dir == migrateDown {
		return fmt.Errorf("lever: %w", migrations.DownUnsupported)
	}

	if !cfg.DatabaseConfigured() {
		return fmt.Errorf("lever: migrations need a database: set LEVER_DATABASE_URL")
	}

	st, err := openStore(ctx, cfg, logger)
	if err != nil {
		return err
	}
	defer st.Close()

	poolStore, ok := st.(*store.PG)
	if !ok {
		return fmt.Errorf("lever: migrations need a postgres store, got driver %q", st.Driver())
	}
	pool := poolStore.Pool()

	applied, err := migrations.Up(ctx, pool)
	if err != nil {
		return fmt.Errorf("lever: migrate up: %w", err)
	}
	if len(applied) == 0 {
		logger.Info("migrations: nothing pending, schema is up to date")
		return nil
	}
	logger.Info("migrations: applied", "count", len(applied), "files", applied)
	return nil
}
