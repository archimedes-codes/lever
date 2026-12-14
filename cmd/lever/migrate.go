// The migration runner behind `lever -migrate`: the direction type and the
// runner, one subject per file, per AGENTS.md.
//
// THIS FILE IS THE 600-LINE SPLIT, and it is worth a header of its own because
// the reason for the file is the reason the file should not be re-folded later.
// main.go is the composition root and was at 584 lines before the `rewrap`
// dispatch landed; the dispatch's comment alone is what takes it past 600, and
// AGENTS.md's rule is that a file about to cross the tripwire is split in the
// same commit that crosses it, "while the reason for it is still obvious". The
// reason is obvious here: runMigrations and migrateDirection are ONE subject —
// the schema runner — they are already a contiguous block at the bottom of
// main.go, and main.go's own header names them as a separate callable
// ("runMigrations applies the schema") without claiming they live in it.
// Nothing moved but these two, and their behaviour is byte-identical.
//
// WHY THE SPLIT IS SAFE: neither identifier is exported, both are reachable only
// from main() and from the tests in this package, and the -migrate flag's
// semantics are untouched — `lever -migrate up` parses exactly as before. The
// rewrap dispatch above intercepts `os.Args[1] == "rewrap"` and nothing else, so
// the -migrate path never sees it.

package main

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/archimedes-codes/lever/internal/config"
	"github.com/archimedes-codes/lever/internal/store"
	"github.com/archimedes-codes/lever/internal/store/migrations"
)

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
