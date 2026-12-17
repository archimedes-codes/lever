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
//	LEVER_DATABASE_URL=… go run ./internal/cmd/mintpair -scope lever:sync work-laptop
//
// The device name is the first argument, or defaultDeviceName when it is absent;
// -name overrides the positional when both are given.
//
// ⚠️ THIS PACKAGE'S HEADLINE RULE IS STILL "no flags", AND THE `-scope` FLAG IS
// A REOPENING OF IT BY A CARD RATHER THAN AN ACCIDENT. An earlier version of
// this comment read "There are no flags on purpose: flag.Parse() here would make
// this tool look like part of lever's argument surface, which is the thing the
// design retired." That rule was right and it was RETIRED DELIBERATELY by card
// #39, whose record is ADR 0014
// (docs/decisions/0014-pairing-code-scope-and-the-sync-routes-widened.md): the
// mint path takes a scope now, so the one capability this tool is the only
// producer of — a lever:sync device — had no way to be minted outside a Go test
// until this flag existed. What the retired sentence was protecting is
// UNCHANGED and is still what this package must never do: it adds no flag and no
// subcommand to LEVER, and lever's own argument surface stays untouched. The
// flag set below is a local one, parsed by runWriters, and flag.CommandLine is
// never called.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"time"
	"unicode"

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

// defaultScope is the scope the code is minted for when -scope is absent, and
// "" MEANS THE DEFAULT SCOPE RATHER THAN "no scope": MintPairingCode substitutes
// auth.ScopeDevice for an empty value before it reaches the store, so a device
// minted with no -scope is exactly the device it always was.
//
// It is a named constant rather than the literal in the FlagSet call for the same
// reason defaultDeviceName is: the default is part of the tool's documented
// behaviour, and a test can assert on it. Asserting on a FlagSet's registered
// default would mean building a FlagSet to read a string back out of it;
// TestDefaultScopeIsTheEmptyString asserts on this instead.
const defaultScope = ""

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
	return runWriters(os.Stdout, os.Stderr, os.Args[1:])
}

// parseFlags reads the tool's two flags out of args and returns the scope and the
// device name to mint for, with the positional argument still working.
//
// THE FLAGSET IS CONTINUEONERROR WITH ITS OUTPUT DISCARDED, and both halves come
// from cmd/lever/rewrap_keys.go:83-85, which is the precedent this follows
// exactly. rewrap_keys.go:81-82 gives the reason verbatim: "fs.SetOutput(io.Discard)
// so flag's usage cannot reach STDOUT, which carries the summary and nothing
// else."
//
// ⚠️ THE OUTPUT IS io.Discard AND NOT os.Stderr, AND THE TEMPTATION TO "fix" it
// is the bug. With ContinueOnError AND a real output, fs.Parse prints flag's own
// usage to that output AND returns the error, so main's single
// fmt.Fprintln(os.Stderr, err) would print the same failure a SECOND time — once
// as usage, once as the error. Discarding means the flag machinery writes NOWHERE
// AT ALL, so main's one stderr write is the only failure output in the process and
// the leak boundary main_test.go asserts is untouched: no second writer exists to
// reason about, and no byte of flag's output can land on stdout.
//
// fs.PrintDefaults() is available for a -h run but is deliberately never wired to
// anything visible, because any output this package prints about its own arguments
// is one more writer for the census test to count.
func parseFlags(args []string) (scope, deviceName string, err error) {
	fs := flag.NewFlagSet("mintpair", flag.ContinueOnError)
	fs.SetOutput(io.Discard) // so flag's usage cannot reach STDOUT, per rewrap_keys.go:81-82

	var scopeFlag string
	name := fs.String("name", defaultDeviceName,
		"the device name; WINS over the positional argument when both are given, "+
			"and defaults to "+defaultDeviceName)
	fs.StringVar(&scopeFlag, "scope", defaultScope,
		"the scope the code carries; the default (\"\", meaning "+auth.ScopeDevice+
			") mints the device every route accepts, and "+auth.ScopeSync+" mints a "+
			"device admitted only by the three /v1/sync* routes")

	if err := fs.Parse(args); err != nil {
		return "", "", err
	}

	// Whether -name was GIVEN, which is not the same question as whether it
	// differs from its default: `-name lever-pair-manual work-laptop` asks for
	// the default name AND for the positional to lose, and comparing the value
	// against defaultDeviceName would read that as "not given" and hand the
	// device to the positional. fs.Visit is the canonical answer — it visits
	// only the flags that were SET, never one left at its default — so use it
	// rather than a value comparison.
	nameGiven := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "name" {
			nameGiven = true
		}
	})

	// -name WINS over the positional, so `mintpair -name a b` mints for "a" and
	// reports the error for "b" rather than silently choosing. With -name absent
	// the positional keeps working exactly as it did before this flag existed,
	// which is the property `go run ./internal/cmd/mintpair work-laptop` has
	// always had.
	if fs.NArg() > 0 && !nameGiven {
		*name = fs.Arg(0)
	}

	// THE SCOPE IS CHECKED HERE AS WELL AS BY THE MINT, and this is the one place
	// in the tool where a value is validated before anything is opened.
	//
	// The mint already refuses a bad scope — auth.normaliseScope rejects anything
	// containing whitespace or a control character, wrapping auth.ErrInvalidScope —
	// and that check is NOT duplicated or weakened by this one. But it lives
	// behind config.Load, store.Open and a connection, so from OUTSIDE the tool a
	// rejected -scope is indistinguishable from a database that is down: the
	// operator gets a ping failure and no hint that the flag was the problem. An
	// operator-facing tool that rejects a bad argument should say so before it
	// dials anything.
	//
	// It is also what makes the boundary testable at all. TestScopeFlagIsRejected
	// WithNoCodeOnStdout asserts zero bytes on stdout AND an error for a bad
	// -scope, and with the check only in the mint that assertion would need a
	// running Postgres — the very thing this package's tests are built not to
	// need.
	if err := checkScope(scopeFlag); err != nil {
		return "", "", err
	}
	return scopeFlag, *name, nil
}

// checkScope refuses a -scope the mint would refuse anyway, so the operator is
// told about the flag rather than about a connection.
//
// The rule is the mint's own, restated rather than reimplemented loosely: one
// non-blank token, no whitespace and no control character. defaultScope ("") is
// accepted and means THE DEFAULT SCOPE, exactly as the mint treats it.
//
// ⚠️ THE ERROR CARRIES auth.ErrInvalidScope, so a caller can branch on the same
// sentinel the mint returns rather than on a message, and the message NAMES the
// flag: it must not read like a store failure. The rejected VALUE is deliberately
// not echoed — a scope is not a secret, but there is no reason to teach a reader
// that this tool echoes what it was given, and auth's own scope errors make the
// same choice.
func checkScope(scope string) error {
	if scope == defaultScope {
		return nil
	}
	if strings.ContainsFunc(scope, unicode.IsSpace) || strings.ContainsFunc(scope, unicode.IsControl) {
		return fmt.Errorf("-scope: must be one token with no whitespace: %w", auth.ErrInvalidScope)
	}
	if strings.TrimSpace(scope) == "" {
		return fmt.Errorf("-scope: must not be blank: %w", auth.ErrInvalidScope)
	}
	return nil
}

// runWriters is run with its two destinations and its arguments named. It is the
// seam the test drives; main calls run, which calls this with the real ones.
//
// args is what flag parses: os.Args[1:] in production, an explicit slice in a
// test. It is a parameter rather than a read of os.Args for the same reason the
// writers are — a test that had to mutate the process's own argv to reach this
// path would not be a test of the seam.
func runWriters(stdout, stderr io.Writer, args []string) error {
	ctx, cancel := context.WithTimeout(context.Background(), mintTimeout)
	defer cancel()

	// THE ARGUMENTS ARE PARSED FIRST, and the ordering is deliberate rather than
	// incidental: a bad -scope must be reported as a bad -scope, not as whatever
	// the first downstream layer happens to say about the environment. Parsing
	// here means a rejected scope costs no config read, no connection, no pool
	// and no round trip — the same reason auth.MintPairingCode validates the
	// scope before it generates any randomness.
	//
	// ⚠️ A FLAG AFTER A POSITIONAL IS NOT A FLAG. Go's flag package stops at the
	// first non-flag argument, so `mintpair work-laptop -scope lever:sync`
	// parses "work-laptop" as the device and leaves "-scope lever:sync" as
	// trailing positionals — which this tool ignores. That is flag's rule and not
	// a bug to fix here; it is why the usage line and the package doc both put
	// the flags FIRST, and why a test that appends a flag after a name would be
	// testing a scope that was never read.
	scope, deviceName, err := parseFlags(args)
	if err != nil {
		return fmt.Errorf("mintpair: %w", err)
	}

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

	// deviceName and scope both come from parseFlags: the positional still names
	// the device when -name is absent, and -scope names the scope when it is
	// given at all.

	// "" is the owner, and it is passed EXPLICITLY rather than left to a
	// default: mintpair is an operator tool with no federated login behind it,
	// so there is no user to attribute the code to. The claim copies "" onto the
	// device it creates, and both owner columns are nullable (0002) precisely so
	// this path keeps working.
	//
	// The scope is scope, and defaultScope — "" — means THE DEFAULT SCOPE rather
	// than "no scope": the mint substitutes auth.ScopeDevice for it, which is what
	// every device minted by this tool carried until card #39 added -scope.
	// -scope lever:sync is the only way outside a Go test to produce a device the
	// three /v1/sync* routes admit and nothing else does, which is the whole
	// reason the flag exists (ADR 0014).
	code, err := auth.NewPairingService(pg, logger).MintPairingCode(ctx, "", deviceName, scope)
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
