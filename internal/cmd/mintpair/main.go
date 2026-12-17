// Command mintpair mints one pairing code and prints it, so the pairing card's
// end-to-end claim can be reproduced without giving lever a CLI for it. When
// this tool was written POST /v1/pairing/code was a 501 seam and the service was
// the only mint path there is. The front-door card gave lever a real mint route
// — POST /mint in internal/web, behind RequireHumanSession, for a signed-in
// human — so this is no longer the only way in; what still makes the tool worth
// having is that it mints OWNERLESS codes and needs no browser, no provider and
// no session, which is the reproducible way into the no-owner path.
//
// It is a developer tool, not a shipped command. It lives under internal/, it
// adds no flag and no subcommand to lever, and lever's own argument surface is
// untouched. The code it prints is a secret, so it goes to STDOUT ALONE and
// never to a log: every diagnostic goes to stderr.
//
// Usage:
//
//	LEVER_DATABASE_URL=… go run ./internal/cmd/mintpair work-laptop
//
// The device name is the first argument, or defaultDeviceName when it is absent.
// There are no flags on purpose: flag.Parse() here would make this tool look
// like part of lever's argument surface, which is the thing the design retired.
package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"time"

	"github.com/archimedes-codes/lever/internal/auth"
	"github.com/archimedes-codes/lever/internal/config"
	"github.com/archimedes-codes/lever/internal/store"
)

// mintTimeout bounds the whole run. A mint is one INSERT, so this is generous:
// it exists so a hung database cannot leave a developer staring at a prompt with
// no exit, which is the only failure mode a deadline buys here.
const mintTimeout = 15 * time.Second

// defaultDeviceName is the device the code is minted for when no argument is
// given. It is a name, never a secret, and it is what the claimed device will be
// called.
const defaultDeviceName = "lever-pair-manual"

func main() {
	if err := run(); err != nil {
		// Diagnostics only. stdout carries the code and nothing else, so a
		// failure must not print anything there either.
		//
		// os.Stderr is read HERE, in main, rather than inside run, so a failure
		// is reported even when run's own writers were never reached — and so
		// the writers run can redirect stay run's business.
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// run mints one code and prints it to stdout.
//
// LEVER_DATABASE_URL is required. Without it store.Open returns store.Disabled
// and the mint fails at the type assertion below, whose message names the
// variable to set — the same answer store.ErrDisabled gives, and the same one
// cmd/lever's runMigrations gives for the same state.
//
// The writers are parameters rather than reads of os.Stdout and os.Stderr so the
// leak boundary can be tested: main_test.go asserts that a failed run puts ZERO
// bytes on stdout, which needs somewhere to point stdout at. Reading the package
// variables inside run would make that unobservable, because fmt resolves them at
// call time.
func run() error {
	return runWriters(os.Stdout, os.Stderr)
}

// runWriters is run with its two destinations named. It is the seam the test
// drives; main calls run, which calls this with the real ones.
func runWriters(stdout, stderr io.Writer) error {
	ctx, cancel := context.WithTimeout(context.Background(), mintTimeout)
	defer cancel()

	// The logger writes to stderr, never to the code's own line. It is passed to
	// the service because the service logs a device name and a TTL at Debug
	// level; neither is a secret, and neither is the code.
	logger := slog.New(slog.NewTextHandler(stderr, nil))

	cfg, err := config.Load()
	if err != nil {
		return err
	}

	st, err := store.Open(ctx, *cfg, logger)
	if err != nil {
		return fmt.Errorf("mintpair: open store: %w", err)
	}
	defer st.Close()

	// The same type assertion cmd/lever's buildPairing makes, for the same
	// reason: store.Open returns the Store interface, and there is deliberately
	// no store.NewPG to call instead (status.md R6).
	pg, ok := st.(*store.PG)
	if !ok {
		return fmt.Errorf("mintpair: need a postgres store, got driver %q: set LEVER_DATABASE_URL",
			st.Driver())
	}

	deviceName := defaultDeviceName
	if len(os.Args) > 1 {
		deviceName = os.Args[1]
	}

	// "" is the owner, and it is passed EXPLICITLY rather than left to a
	// default: mintpair is an operator tool with no federated login behind it,
	// so there is no user to attribute the code to. The claim copies "" onto the
	// device it creates, and both owner columns are nullable (0002) precisely so
	// this path keeps working.
	//
	// The scope is "" too, and "" means THE DEFAULT SCOPE rather than "no scope":
	// the mint substitutes auth.ScopeDevice for it, which is what every device
	// minted by this tool has always carried. mintpair has no --scope flag yet,
	// so there is no second value for an operator to ask for.
	code, err := auth.NewPairingService(pg, logger).MintPairingCode(ctx, "", deviceName, "")
	if err != nil {
		// The service never puts the code in an error, and store's insert error
		// never sees one either — it fails before the row exists.
		return fmt.Errorf("mintpair: mint a code for %q: %w", deviceName, err)
	}

	// The ONE write to stdout in this program, and the whole reason the
	// diagnostics above go to stderr. Fprintln appends the newline; nothing else
	// in this package writes to stdout at all.
	if _, err := fmt.Fprintln(stdout, code); err != nil {
		return fmt.Errorf("mintpair: write the code: %w", err)
	}
	return nil
}
