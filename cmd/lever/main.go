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

	"github.com/archimedes-codes/lever/internal/config"
	"github.com/archimedes-codes/lever/internal/notify"
	"github.com/archimedes-codes/lever/internal/server"
	"github.com/archimedes-codes/lever/internal/store"
	"github.com/archimedes-codes/lever/internal/store/migrations"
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

	return &app{
		store:    st,
		notifier: notifier,
		deps: server.Deps{
			Store:    st,
			Notifier: notifier,
			// Verifier is nil until the pairing card supplies one; protected
			// routes answer 503 rather than guessing about a token.
			Version: version,
			Commit:  commit,
		},
	}, nil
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
