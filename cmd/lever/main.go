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
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/archimedes-codes/lever/internal/auth"
	"github.com/archimedes-codes/lever/internal/config"
	"github.com/archimedes-codes/lever/internal/notify"
	"github.com/archimedes-codes/lever/internal/presence"
	"github.com/archimedes-codes/lever/internal/ratelimit"
	"github.com/archimedes-codes/lever/internal/server"
	"github.com/archimedes-codes/lever/internal/store"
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

	// THE rewrap SUBCOMMAND, dispatched BEFORE config.Load() and not before
	// flag.Parse().
	//
	// BEFORE flag.Parse(): Go's flag package stops at the first non-flag
	// argument, so if `rewrap` fell through to flag.CommandLine it would be
	// treated as a positional and os.Args[2:] would never reach the
	// subcommand's own FlagSet cleanly. Intercepting the raw argument here is
	// what lets the subcommand own its flags.
	//
	// BEFORE config.Load(): a re-wrap must be runnable in EVERY state the
	// operator can be in on the day a key leaks — and config.Load() refuses to
	// boot on a malformed LEVER_SETTINGS_MASTER_KEY, which is exactly one of
	// the states a fumbling operator arrives in (they may already have written
	// the new key into the env file by hand). It would also drag in the prod
	// guard and every other LEVER_ validator, none of which a tool that serves
	// nothing has any reason to satisfy. lever rewrap must not be able to fail
	// for a reason that has nothing to do with keys or rows, so config.Load()
	// is called INSIDE runRewrap and only on the branch that needs it (the
	// -new-key-absent case). When that branch is not taken, config.Load() is
	// never called and a broken environment cannot block the tool.
	//
	// THE TWO SPELLINGS BELOW BEHAVE DIFFERENTLY, AND THAT IS CORRECT RATHER
	// THAN A BUG: `lever -migrate up rewrap` parses `-migrate up` and ignores
	// the positional (flag stops at the first non-flag argument), while
	// `lever rewrap -migrate up` hands `-migrate up` to the rewrap FlagSet,
	// which refuses it as an undefined flag. The second is the spelling an
	// operator would actually type by mistake, and refusing it is right.
	//
	// os.Exit lives HERE, in main, per AGENTS.md's rule: runRewrap returns the
	// error and this block is the only exit. That is mintpair's shape
	// (internal/cmd/mintpair/main.go:47-58), and it is why runRewrap's own
	// FlagSet must be ContinueOnError — ExitOnError would os.Exit(2) from
	// inside flag and bypass this contract.
	if len(os.Args) > 1 && os.Args[1] == "rewrap" {
		if err := runRewrap(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "rewrap: %v\n", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "queue" {
		if err := runQueueControl(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "queue: %v\n", err)
			os.Exit(1)
		}
		return
	}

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
	// controlCommandLimiter is the THIRD attempt budget, the one mounted on the
	// control command route. It rides on app for the same reason loginLimiter does:
	// Deps.Control holds it only as the controlCommandRateLimiter interface, and
	// run() has to reach the value to hand it to the background sweepers for
	// eviction. It is the SAME value Deps.Control.Rate holds, so the route's bound
	// and the sweeper's eviction are one limiter rather than two.
	controlCommandLimiter ratelimit.Limiter
	// sessions is the session service the website authenticates browsers with, and
	// the handle run's sweeper sweeps. Nil exactly when there is no database, so
	// the website's session routes answer 503 rather than pretending.
	sessions *web.SessionService
	// notifyQueue is the durable outbox the route writes to and run's SIXTH background
	// goroutine drains. Nil exactly when Deps.NotificationQueue is nil — there is no
	// second cause — and the two are the same *notify.Queue value rather than two
	// objects, so the route and the worker cannot be wired to different stores.
	//
	// IT RIDES ON app RATHER THAN ON Deps for the reason loginLimiter does:
	// internal/server knows the queue only as its own NotificationQueue interface, and
	// the composition root needs the concrete type to hand to runBackgroundSweepers.
	notifyQueue *notify.Queue
	// presence is the ONE lease registry the control surface reads, and run's SEVENTH
	// background goroutine sweeps it. It rides on app for notifyQueue's reason: Deps.
	// Control holds the registry only as the presence.Registry interface, and the
	// sweeper needs the value run built.
	//
	// IT IS NEVER NIL FROM buildApp — presence.New is the sole constructor and cannot
	// return one — so the sweeper's nil branch is reached by a HAND-BUILT app in a
	// test rather than by a deployment. Saying so here is the difference between a
	// guard that documents a state and one that invents one.
	presence *presence.Memory
	// controlStreams is the ONE open-stream registry the control surface counts and the
	// website's decision relay writes through, and it rides on app for the reason presence
	// does: buildWeb takes the value the website's seam is adapted over, and it has to be
	// the value Deps.Control.Streams holds rather than a second one built beside it. It is
	// never nil from buildApp — server.NewControlStreams is the sole constructor — so a nil
	// here is a hand-built app in a test, and both consumers read nil as "no registry".
	controlStreams server.ControlStreams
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

	notifier, channels := buildNotifier(cfg, logger)
	limiter := buildLimiter(cfg, logger)
	loginLimiter := buildLoginLimiter(cfg, logger)
	// THE CONTROL COMMAND BUDGET, a THIRD ratelimit.New instance keyed on the
	// controller device id rather than the client address. It is built here and
	// handed to BOTH buildControlDeps (for ControlDeps.Rate) and the background
	// sweepers (for eviction), so the route's bound and the sweeper's eviction are
	// one limiter rather than two.
	controlCommandLimiter := buildControlCommandLimiter(cfg, logger)
	pairing, verifier := buildPairing(st, logger)
	devices := buildDevices(st, logger)
	settings := buildSettingsService(st, cfg)
	sync := buildSyncService(st)
	notifyAddress := buildNotifierAddress(st)
	sessions := buildSessions(st, cfg, logger)
	// THE QUEUE, over the SAME *store.PG the collaborators above were built from,
	// the SAME channel set buildNotifier selected, PLUS the per-user resolver
	// built from the same store and master key. Nil for ONE cause — no database —
	// so the two Deps fields below cannot disagree about whether there is a queue.
	notifyQueue := buildNotifyQueue(notifyQueueFor(st), logger, channels,
		newNotifyCredentialResolver(notifyQueueFor(st), buildNotifyCredentialService(cfg), logger))
	// THE ENQUEUER IS THE *store.PG AND THE WORKER IS THE *notify.Queue, TWO
	// DIFFERENT OBJECTS OVER THE SAME STORE. Deps.NotificationQueue is ONE METHOD
	// (EnqueueNotification); the worker needs the concrete *notify.Queue. Deps'
	// doc says "store.PG satisfies this structurally, so cmd/lever needs no adapter".
	var notifyEnqueue server.NotificationQueue
	if pg := notifyQueueFor(st); pg != nil {
		notifyEnqueue = pg
	}

	// THE ONE PRESENCE REGISTRY, built HERE and handed to both consumers so a
	// Target cannot be online on the API and offline on the page. Built
	// unconditionally (it is a map, no pool slot) but only WIRED where there is
	// a database; buildControlDeps' nil branch is where that decision lives.
	presenceRegistry := presence.New()

	// THE OPEN-STREAM REGISTRY, built HERE and handed to both consumers for the
	// reason the presence registry above is: one value per process, so the shutdown
	// count and the stream a recorded command rides in on are the same registry.
	// server.NewControlStreams is the sole constructor.
	controlStreams := server.NewControlStreams()

	// THE CONTROL COLLABORATOR SET, over the same *store.PG, presence registry and
	// stream registry the website was just handed. A struct because
	// server.ControlDeps is one; a zero set is the no-database answer.
	control := buildControlDeps(st, presenceRegistry, controlStreams, cfg, controlCommandLimiter)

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
	webHandler, err := buildWeb(st, sessions, registry, pairing, settings, presenceRegistry, controlStreams, loginLimiter, cfg, logger)
	if err != nil {
		return nil, err
	}

	return &app{
		store:        st,
		notifier:     notifier,
		loginLimiter: loginLimiter,
		// controlCommandLimiter is the SAME value Deps.Control.Rate holds, handed to
		// run() so the background sweepers can evict its idle buckets.
		controlCommandLimiter: controlCommandLimiter,
		sessions:              sessions,
		// notifyQueue rides on app for the reason loginLimiter does: internal/server
		// knows the QUEUE only as the Deps.NotificationQueue interface, and run() has
		// to reach the concrete *notify.Queue to hand it to the worker. It is nil
		// exactly when Deps.NotificationQueue is nil, because both are this one value.
		notifyQueue: notifyQueue,
		// presence is the SAME registry the two consumers above were built over, and it
		// rides on app for the same reason: run() has to reach it to hand it to the
		// sweeper, and Deps.Control holds it only as the presence.Registry interface.
		// It is NEVER nil — presence.New cannot return one — which is why the sweeper's
		// nil branch is a configuration answer for a hand-built app rather than a state
		// buildApp produces.
		presence: presenceRegistry,
		// controlStreams is the SAME registry Deps.Control.Streams holds, and it rides on
		// app so buildWeb is handed the value rather than a second one built beside it —
		// the reason the field's doc gives.
		controlStreams: controlStreams,
		// buildServerDeps assembles the injection point. See server_deps.
		deps: buildServerDeps(serverDepsArgs{
			store:         st,
			notifier:      notifier,
			pairing:       pairing,
			verifier:      verifier,
			devices:       devices,
			settings:      settings,
			sync:          sync,
			notifyAddress: notifyAddress,
			notifyEnqueue: notifyEnqueue,
			limiter:       limiter,
			presence:      presenceRegistry,
			control:       control,
			web:           webHandler,
			version:       version,
			commit:        commit,
		}),
	}, nil
}

// buildLimiter MOVED TO attempt_budget.go, on the card that added the control
// wiring: main.go crossed AGENTS.md's tripwire and the rule for a file about to be
// grown is a split in the same commit. No line of it was reworded, and its callers
// (buildApp, web_test.go, login_budget_test.go) are unchanged.

// buildNotifier MOVED TO app_notify.go, on the card that added per-user channel
// resolution: main.go was already over AGENTS.md's 600-line tripwire, and the rule
// is that the split happens in the commit that grows it. The function body is
// preserved verbatim; only its location changed. Its callers (buildApp and
// main_test.go) are unchanged.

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

// buildNotifier MOVED TO app_notify.go — see the note above buildLimiter.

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

	// THE BACKGROUND GOROUTINES' CANCELLATION AND THEIR JOIN, REGISTERED TOGETHER, and
	// the pairing is the fix rather than the tidy-up. TWO MEASURED FACTS forced it.
	//
	//   - The join used to be deferred a hundred lines BELOW the point the goroutines were
	//     started, behind every goroutine's worth of configuration, so a boot that failed
	//     anywhere in between started them and registered no join at all. MEASURED:
	//     TestRunReportsABusyAddress hung in joinSweeper for its whole test timeout, and
	//     the reason was not a slow join but that nothing was waiting for the goroutines at
	//     all. Registering both at the derivation is the shape that cannot drift, and it is
	//     what makes AGENTS.md's "no goroutine outlives the process" true on every return
	//     path rather than only on the ones that reach srv.Start.
	//   - The two capability interfaces the literal needs come from a and cfg alone, so they
	//     are derived HERE and the literal is complete where it is registered.
	//
	// THE CANCELLATION IS THIS FUNCTION'S AND NOT THE CALLER'S: sweepCtx is derived from
	// ctx because the sweepers stop when run() stops, and a caller's context that outlives
	// run() would leave every background goroutine waiting on a signal meant for the process. It is NOT
	// what the server serves on — srv.Start watches ctx, and the two are different facts.
	//
	// THE ORDER OF THE TWO DEFERS IS JOIN-THEN-CANCEL, the reverse of the usual reading
	// because it is the one this file needs: the goroutines are stopped and waited for
	// BEFORE the store is closed (`defer a.store.Close()` above runs last, and a sweeper
	// still holding a pool reference while the pool closes is a use-after-close rather than
	// a leak), and the cancellation that tells them to stop is registered AFTER the join.
	//
	// AND THE START IS A STATEMENT AND NOT A DEFER, which is the other half of the same
	// paragraph. `defer runBackgroundSweepers(...)` used to be the whole of it, and a defer
	// runs its function when the enclosing function RETURNS — so every goroutine was
	// started on the way out: the notification outbox drained once, at shutdown, and the
	// presence leases never expired while the server served. startBackgroundSweepers now
	// STARTS here and the defer holds only the JOIN, so the goroutines run for the life of
	// the process and are still waited for on every return path — including the one that
	// never reaches srv.Start.
	var (
		sessionService sessionSweeper
		pairingSweep   pairingSweeper
		storageSweep   syncStorageSweeper
	)
	if a.sessions != nil {
		sessionService = a.sessions
	}
	pairingSweep = pairingSweeperFor(a.store)
	// THE EIGHTH's CAPABILITY, AND IT IS THE SAME CONVERSION pairingSweeperFor makes one
	// line above: a *store.Disabled and a nil Store both yield nil, so the no-database boot
	// starts no probe goroutine and AGENTS.md's "the server must run with no Postgres" holds
	// by construction rather than by an ErrDisabled return someone could forget to write.
	storageSweep = syncStorageSweeperFor(a.store)

	sweepCtx, cancelSweepers := context.WithCancel(ctx)
	// THE CANCEL IS OWNED BY THIS FUNCTION AND BY THE JOIN ALONE, and the reason is a
	// use-after-cancel that the split into start-and-join made visible.
	//
	// `defer cancelSweepers()` and `defer sweepers.Join()` both unwind on every return
	// path, including the two early ones below — and on those paths the EXPLICIT
	// cancelSweepers() ran first, so by the time the deferred Join called the group's own
	// cancel the sweepers had ALREADY been cancelled. The join then waited for goroutines
	// that were born into a cancelled context: they took the ctx.Done() arm of
	// their own loops without ticking, so nothing swept and nothing drained while the
	// process served. MEASURED, with a log line at the top of the notify worker's
	// goroutine: sweepCtx.Err() was `context canceled` 48 µs after startBackgroundSweepers
	// logged it as nil, on the boot that failed to bind.
	//
	// So the early returns hand the cancel to the defers rather than performing it, and
	// the ONE place the cancellation is performed is the group's Join — which cancels and
	// then waits, in that order, on every path. That is the shape AGENTS.md's "no
	// goroutine outlives the process" needs: a goroutine is stopped by the same call that
	// waits for it, so there is no window in which it is cancelled and unjoined.
	sweepers := startBackgroundSweepers(sweepCtx, backgroundSweepers{
		sessions:        sessionService,
		sessionInterval: cfg.SessionSweepInterval,
		pairing:         pairingSweep,
		pairingInterval: cfg.PairingSweepInterval,
		claim:           a.deps.Limiter,
		login:           a.loginLimiter,
		control:         a.controlCommandLimiter,
		queue:           a.notifyQueue,
		queueInterval:   cfg.NotifyQueueInterval,
		// The queue's final drain is bounded by its own budget, and LEVER_SHUTDOWN_TIMEOUT
		// is that budget: it cannot outlive the shutdown it belongs to.
		queueShutdownTimeout: cfg.ShutdownTimeout,
		// THE SEVENTH, and the configured value is the PERIOD and not a TTL halved:
		// internal/presence's own Memory.Run derives ttl/2 and would have left
		// LEVER_PRESENCE_SWEEP_INTERVAL parsed, validated and read by nothing.
		presence:         a.presence,
		presenceInterval: cfg.PresenceSweepInterval,
		// THE EIGHTH, and the configured value is the period the tripwire probes at. Its
		// read site is a LOG LINE and not a metric — nothing scrapes it, and
		// Config.StorageStatInterval's own doc says so before a reader goes looking for a
		// scrape endpoint that does not exist.
		storage:         storageSweep,
		storageInterval: cfg.StorageStatInterval,
		logger:          logger,
	})
	// THE JOIN IS THE DEFER AND IT OWNS THE CANCELLATION, so there is one signal and one
	// place that performs it: the group cancels every sweeper and then waits for each, on
	// every return path, before `defer a.store.Close()` runs. cancelSweepers is handed to
	// the group rather than deferred beside it, which is what keeps the two from unwinding
	// in the wrong order on the early-return paths below.
	sweepers.stop = cancelSweepers
	defer sweepers.Join()

	srv, err := newServer(cfg, logger, a.deps)
	if err != nil {
		// NO cancelSweepers() HERE: the deferred Join performs it, and performing it
		// twice is the use-after-cancel the comment above the start describes.
		return err
	}

	logger.Info("lever listening",
		"address", cfg.Address,
		"base_url", cfg.BaseURL,
		"store", a.store.Driver(),
	)

	// THE DEAD-LETTER COUNT, read once at boot and printed beside the startup line's
	// configuration. It is the operator's only signal that anything is parked — lever
	// has no metrics (card #15 is open) — and it is read AFTER the server is built, so a
	// boot that cannot see the table says so rather than reporting a zero it never
	// measured. (The sentence this used to end with — "and BEFORE the sweepers start" —
	// went stale when the sweepers' defers moved up beside sweepCtx: they are started
	// BEFORE this line now, and the order that matters is the join's, which is still
	// ahead of `defer a.store.Close()`.)
	logDeadLetters(ctx, logger, notifyQueueFor(a.store))

	// WHAT THE EIGHT GOROUTINES ARE, and the paragraph that used to live here moved up to
	// the defers beside sweepCtx, because the defers are where a reader looks for them:
	//
	//   - the claim budget's, the login budget's and the control command budget's, all
	//     ratelimit.Limiters whose Run evicts idle buckets;
	//   - the session sweeper's and the pairing-code sweeper's, both table sweeps;
	//   - the notification queue's, which CLAIMS ROWS OUT OF THE VERY STORE
	//     `defer a.store.Close()` IS ABOUT TO CLOSE — the sharpest reason the join is
	//     ordered before it;
	//   - the storage tripwire's, which reads the catalog rather than a row and holds a
	//     pool reference for as long as its statement runs — which is why it joins THIRD
	//     rather than last, and why its probe carries the deadline that makes that safe; and
	//   - the presence registry's, which sweeps memory rather than a table, holds no pool
	//     reference, and joins LAST of the eight.
	//
	// cmd/lever owns all eight and internal/server never starts one: it holds a nil-able
	// reference to each, and "whoever opened it owns it" is the rule that put the
	// limiter's sweeper in this package. The session service is reached through the
	// sessionSweeper capability interface rather than through *web.SessionService, and the
	// pairing sweeper through pairingSweeper rather than through *store.PG, so the
	// dependency is on the METHOD — the same move the sweeper interface makes for Run.
	// runBackgroundSweepers holds the joins, and sweepers.go's note on its hand-declared
	// `chan error` group records why adding an EIGHTH reddens nothing until a TEST is
	// extended by hand.

	// Cancelling ctx — SIGINT, SIGTERM, or a test — triggers the graceful shutdown
	// inside Serve, so there is one exit path and no second goroutine waiting on the
	// signal here. srv.Start watches ctx and NOT sweepCtx, and the two are deliberately
	// different signals: ctx is "the world has gone away", and sweepCtx is "this function
	// is returning", which the deferred cancel above performs on every path — including
	// the ones that never reach here, which is the case that used to hang.
	if err := srv.Start(ctx); err != nil {
		return err
	}

	logger.Info("lever stopped")
	return nil
}
