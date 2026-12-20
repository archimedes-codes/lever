package main

// mintpair has one property worth a test and one property only an end-to-end run
// can prove.
//
// The testable one is the leak boundary: the code goes to STDOUT AND NOTHING
// ELSE, so every failure path must leave stdout empty and say what went wrong on
// stderr. That is what makes `go run ./internal/cmd/mintpair > /tmp/code.txt`
// safe to paste into a card — a stray line on stdout would be a secret on a
// transcript. The other property, that a real code comes back from a real
// database, cannot be asserted here without a database, and is proven by the
// committed end-to-end check instead.
//
// THE INPUTS ARE os.Args[1:] AND NOT ONLY os.Args[1]. This file's package doc used
// to say the tool's only input was the device-name positional; card #39 gave it
// two flags, -name and -scope (ADR 0014), and both are read from the args slice
// runWriters is now handed. The boundary below is what makes that safe to add: the
// flag set writes to the STDERR writer runWriters is handed — never to stdout — so
// neither flag's usage nor its error text can reach the writer the code is printed
// to, and a rejected -scope is proved by the error runWriters RETURNS plus zero
// bytes on stdout.
//
// Both failure cases below fail before any code exists, so both must print nothing
// at all. Neither needs Postgres: one fails in config parsing and the other at the
// type assertion, so plain `go test ./...` stays green with no database running.

import (
	"bytes"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/archimedes-codes/lever/internal/auth"
)

// TestRunLeavesStdoutEmptyOnEveryFailurePath is the leak boundary, pinned.
//
// runWriters writes the code with a single Fprintln to the writer it is handed
// and nothing else, so a failure must produce ZERO bytes there. Both cases fail
// before a code exists, which is the only reason this can be asserted without a
// database.
func TestRunLeavesStdoutEmptyOnEveryFailurePath(t *testing.T) {
	cases := []struct {
		name string
		url  string
		// unset reports whether the variable must be REMOVED rather than set to a
		// value. It has to be: config treats a present-but-empty variable as
		// absent and falls back to the default, so setting it to "" would not
		// produce the "no database" case at all.
		unset bool
		// want names the fragment stderr must carry, so the test proves the
		// failure was REPORTED and not merely silent.
		want string
	}{
		{
			name: "a malformed database URL",
			url:  "not a database url",
			want: "LEVER_DATABASE_URL",
		},
		{
			name:  "no database URL at all",
			unset: true,
			want:  "LEVER_DATABASE_URL",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.unset {
				t.Setenv("LEVER_DATABASE_URL", "")
				if err := os.Unsetenv("LEVER_DATABASE_URL"); err != nil {
					t.Fatalf("unset LEVER_DATABASE_URL: %v", err)
				}
			} else {
				t.Setenv("LEVER_DATABASE_URL", tc.url)
			}

			var stdout, stderr bytes.Buffer
			err := runWriters(&stdout, &stderr, nil)
			if err == nil {
				t.Fatal("runWriters() returned nil, want an error: neither case configures a database")
			}

			// THE LEAK BOUNDARY, and the only assertion that matters here: a
			// failed run puts ZERO bytes on stdout.
			if stdout.Len() != 0 {
				t.Errorf("stdout = %q on a failed run, want it EMPTY: stdout carries the "+
					"code and nothing else, so a failure must print no code and no diagnostic",
					stdout.String())
			}

			// The error must name the fix, whoever prints it.
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %q, want it to name %q: a failure that does not name the "+
					"variable sends a developer looking for a bug that is a missing "+
					"environment variable", err, tc.want)
			}

			// Whether stderr carries anything depends on WHICH layer failed, and
			// the difference is deliberate rather than an oversight:
			//
			//   - a malformed URL fails in config.Load(), which returns to main,
			//     and main prints it to the REAL stderr. runWriters never saw a
			//     writer to put it in, so the captured stderr is empty.
			//   - a missing URL gets as far as store.Open, which logs through the
			//     handler runWriters was handed, so the captured stderr carries
			//     it.
			//
			// Either way the diagnostic reaches the user; only the route differs.
			if strings.Contains(stderr.String(), "lever_pair_") {
				t.Errorf("stderr = %q carries a pairing code shape", stderr.String())
			}
			// And the error itself must not carry one either, since main prints
			// it to stderr and a reviewer pastes that too.
			if strings.Contains(err.Error(), "lever_pair_") {
				t.Errorf("error = %q carries a pairing code shape", err)
			}
		})
	}
}

// TestRunWritesTheCodeToStdoutAndNothingElse pins the success side of the
// boundary, and it does so WITHOUT a database — which is the only way it can be
// safe.
//
// The earlier shape of this test ran runWriters against the ambient environment
// and asserted stdout stayed empty. With LEVER_DATABASE_URL unset that passed,
// and with it set — which is exactly what `make test-integration` does — it
// MINTED A REAL CODE and printed it into a t.Errorf message. The test was the
// leak, not the program.
//
// So nothing here reaches for a store at all. What is pinned instead is the
// shape of the single write: runWriters makes exactly one Fprintln to its stdout
// writer and no other call to it, which is a property of the code rather than of
// any particular run. The positive proof — a real code coming back from a real
// database — belongs to the committed end-to-end check, where the value is
// deliberately captured and never asserted on.
func TestRunWritesTheCodeToStdoutAndNothingElse(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatalf("read main.go: %v", err)
	}
	code := string(src)

	// Exactly one write to the stdout writer.
	writes := strings.Count(code, "Fprintln(stdout,")
	if writes != 1 {
		t.Errorf("main.go writes to stdout %d times, want exactly 1: a second write "+
			"is a second chance to put a secret on a transcript", writes)
	}

	// And no fmt.Println / fmt.Printf, which write to os.Stdout directly and so
	// would bypass the writer runWriters was handed.
	for _, direct := range []string{"fmt.Println(", "fmt.Printf(", "fmt.Fprint(os.Stdout"} {
		if strings.Contains(code, direct) {
			t.Errorf("main.go contains %q, which writes to os.Stdout directly and "+
				"bypasses the writer seam the leak boundary is asserted through", direct)
		}
	}

	// Every other write must name stderr, so a diagnostic cannot land on the
	// code's line by accident.
	if n := strings.Count(code, "os.Stderr"); n == 0 {
		t.Error("main.go never mentions os.Stderr, so the failure path has nowhere " +
			"to report to that is not stdout")
	}
}

// TestDeviceNameDefaults pins the device-name input. The positional argument is
// the device name, and with no argument at all the default is used; both are
// names, never secrets, and the default must be something identifiable.
//
// -name is the second way to say the same thing and it WINS over the positional,
// which TestNameFlagWinsOverThePositional proves.
func TestDeviceNameDefaults(t *testing.T) {
	if defaultDeviceName == "" {
		t.Error("defaultDeviceName is empty, want a name so `mintpair` with no " +
			"argument still mints for something identifiable")
	}
	if strings.Contains(defaultDeviceName, " ") {
		t.Errorf("defaultDeviceName = %q, want a single token", defaultDeviceName)
	}
}

// TestDefaultScopeIsTheEmptyString asserts the CONSTANT rather than the FlagSet's
// registered default, which is the reason main.go names it at all.
//
// "" is not "no scope": it is the sentinel the mint substitutes
// auth.ScopeDevice for, so a device minted with no -scope is exactly the device it
// always was. A non-empty default here would silently change what a bare
// `mintpair` mints, and a nil one would leave nothing to assert on without
// building a FlagSet to read a string back out of it.
func TestDefaultScopeIsTheEmptyString(t *testing.T) {
	if defaultScope != "" {
		t.Errorf("defaultScope = %q, want %q: \"\" means THE DEFAULT SCOPE, and the "+
			"mint substitutes %s for it, so a non-empty default would change what a "+
			"bare `mintpair` mints", defaultScope, "", auth.ScopeDevice)
	}
	// The scope vocabulary's default member is what "" resolves to, so pinning
	// that the default is not accidentally a scope string is half the assertion.
	if defaultScope == auth.ScopeDevice || defaultScope == auth.ScopeSync {
		t.Errorf("defaultScope = %q, want the EMPTY STRING rather than a real scope: "+
			"the mint is what turns \"\" into %s, and doing it twice would hide "+
			"which half of the contract the tool owns", defaultScope, auth.ScopeDevice)
	}
}

// TestScopeFlagIsRejectedWithNoCodeOnStdout applies the leak boundary to the new
// flag: a rejected -scope puts ZERO bytes on stdout, produces an ERROR that names
// the flag, and leaves flag's own writer silent.
//
// ⚠️ WHAT IS ASSERTED IS THE ERROR runWriters RETURNS, and NOT anything about the
// rejection text on stderr: runWriters RETURNS this error and does not print it,
// because printing is main's job and main's writer is not one runWriters can see.
// What the flag layer DOES write is flag's own output — usage and parse errors —
// and that goes to the stderr writer runWriters is handed, which is why the
// silence assertion below is about flag's text and not about the rejection.
//
// The scope is rejected by checkScope in the flag layer, BEFORE config, store and
// any connection, so this case needs no Postgres — unlike the mint path it would
// otherwise share. checkScope is a wrapper over auth.NormaliseScope, the mint's own
// validator, so there is one rule and not two: the flag-layer check exists only so
// the operator is told about the flag rather than about a database.
//
// ⚠️ THE FLAG MUST COME BEFORE ANY POSITIONAL. Go's flag package stops at the
// first non-flag argument, so "-scope two words" is the args slice here on
// purpose: writing {"work-laptop", "-scope", "two words"} would leave the scope
// unread and this test would assert about a mint that never saw the flag.
func TestScopeFlagIsRejectedWithNoCodeOnStdout(t *testing.T) {
	// A URL that cannot work, so the case fails loudly on the SCOPE assertion
	// rather than on a config complaint if the parse-first ordering ever
	// regresses — and it can never dial the network, because checkScope runs
	// before store.Open.
	t.Setenv("LEVER_DATABASE_URL", "not a database url")

	var stdout, stderr bytes.Buffer
	err := runWriters(&stdout, &stderr, []string{"-scope", "two words"})
	if err == nil {
		t.Fatal("runWriters() returned nil for -scope \"two words\", want an error: " +
			"a scope with a space is not one token and must not mint a code")
	}

	// THE LEAK BOUNDARY, applied to the new flag: a rejected scope prints no code.
	if stdout.Len() != 0 {
		t.Errorf("stdout = %q on a rejected -scope, want it EMPTY: flag's usage and the "+
			"error both belong on stderr, and stdout carries the code and nothing else",
			stdout.String())
	}

	// The error must name the scope as the thing that was wrong, so the operator
	// is not sent looking for a database problem after a bad flag.
	if !strings.Contains(err.Error(), "scope") {
		t.Errorf("error = %q, want it to name %q: a scope rejection that says only "+
			"\"invalid\" sends the operator looking at the wrong argument", err, "scope")
	}
	if !errors.Is(err, auth.ErrInvalidScope) {
		t.Errorf("error = %q (%T), want it to wrap auth.ErrInvalidScope through "+
			"checkScope's wrapping, so a caller can branch on the sentinel rather "+
			"than on a message", err, err)
	}
	// The message must NAME THE FLAG, which is the whole reason the check sits in
	// the flag layer: "-scope: …" reads as a bad argument, while auth's own prose
	// does not know a flag exists.
	if !strings.Contains(err.Error(), "-scope:") {
		t.Errorf("error = %q, want it to name %q: the operator must be able to tell "+
			"which argument was wrong", err, "-scope:")
	}

	// ⚠️ WHAT MUST NOT APPEAR IS flag's OWN ERROR LINE, and NOT the rejection
	// message: runWriters RETURNS this error rather than printing it, because
	// printing is main's job and main's writer is not one runWriters can see.
	// Asserting the rejection text on the captured stderr would be asserting about
	// output this function never produces — which is what the pre-existing version
	// of this test got right, for the opposite reason (the FlagSet used to discard).
	//
	// What flag CAN say here is an undefined flag or a missing flag value, and a
	// scope this tool parsed successfully is neither, so flag's writer must stay
	// silent for this run.
	if strings.Contains(stderr.String(), "flag provided but not defined") ||
		strings.Contains(stderr.String(), "flag needs an argument") ||
		strings.Contains(stderr.String(), "flag help requested") {
		t.Errorf("stderr = %q carries flag's own error line for a scope this tool "+
			"parsed successfully: checkScope runs AFTER fs.Parse, so flag never sees "+
			"the rejection and there is nothing for it to print", stderr.String())
	}
}

// TestFlagUsageReachesStderrAndNotStdout pins the other half of the flag layer's
// writer: the flags a developer can ask about at a terminal.
//
// -h prints the flag list, an undefined flag prints flag's message and the list
// under it, and in BOTH cases stdout stays empty — which is the property the
// precedent at cmd/lever/rewrap_keys.go was protecting, and the reason the FlagSet
// is wired to the stderr writer runWriters is handed rather than to io.Discard.
// Discarding would have made `-h` print NOTHING anywhere, which is what this tool
// did before this test existed.
//
// The exit-code half is main's, not runWriters': a help request is not a failure,
// so runWriters returns nil for it, while an undefined flag returns the error for
// main to report.
func TestFlagUsageReachesStderrAndNotStdout(t *testing.T) {
	t.Setenv("LEVER_DATABASE_URL", "not a database url")

	cases := []struct {
		name string
		args []string
		// wantErr says whether runWriters must return an error for these args.
		wantErr bool
		// want names what stderr must carry.
		want string
	}{
		{
			name:    "-h prints the flag list and is not a failure",
			args:    []string{"-h"},
			wantErr: false,
			want:    "Usage of mintpair",
		},
		{
			name:    "-help prints the flag list and is not a failure",
			args:    []string{"-help"},
			wantErr: false,
			want:    "Usage of mintpair",
		},
		{
			name:    "an undefined flag is an error, reported with the list",
			args:    []string{"-nope"},
			wantErr: true,
			want:    "flag provided but not defined: -nope",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			err := runWriters(&stdout, &stderr, tc.args)

			// STDOUT IS THE CODE AND NOTHING ELSE, on every path including the
			// ones that print usage. This is the assertion the writer choice is
			// for.
			if stdout.Len() != 0 {
				t.Errorf("stdout = %q, want it EMPTY: flag's usage belongs on stderr, "+
					"and stdout carries the code and nothing else", stdout.String())
			}
			if !strings.Contains(stderr.String(), tc.want) {
				t.Errorf("stderr = %q, want it to carry %q: usage a developer cannot "+
					"reach is the bug the FlagSet's writer exists to avoid", stderr.String(), tc.want)
			}
			if got := err != nil; got != tc.wantErr {
				t.Errorf("runWriters(%q) error = %v, want an error: %v", tc.args, err, tc.wantErr)
			}
			// The flag list must actually list the tool's two flags, which is what
			// makes it documentation rather than a header.
			//
			// ⚠️ ASSERTED FOR EVERY CASE, and deliberately NOT gated on anything.
			// This condition used to read `strings.Contains(tc.want, "Usage of
			// mintpair")`, which keyed off the EXPECTATION: the moment a `want`
			// string stopped carrying that phrase the assertion silently stopped
			// running, so the one thing that makes `-h` output documentation rather
			// than a bare header would have gone unverified with a green suite.
			// The `-nope` case prints the same block, so every case here reaches
			// this line — no args-keyed condition is needed to keep it alive.
			if !strings.Contains(stderr.String(), "-name") ||
				!strings.Contains(stderr.String(), "-scope") {
				t.Errorf("runWriters(%q) stderr = %q, want the usage block to list "+
					"-name and -scope", tc.args, stderr.String())
			}
		})
	}
}

// TestNameFlagWinsOverThePositional proves the precedence the usage string claims,
// rather than leaving it to be read off the source.
//
// Three cases, because the interesting one is the middle: -name alone, the
// positional alone (the behaviour `mintpair work-laptop` has always had, and the
// one a flag block could easily break), and both together — where -name must win.
//
// The fourth case is the one that pins HOW "given" is detected: passing the
// default NAME explicitly still counts as given, so the positional must still
// lose. A value comparison against defaultDeviceName reads that as "not given"
// and hands the device to the positional, which is why parseFlags uses fs.Visit
// instead.
func TestNameFlagWinsOverThePositional(t *testing.T) {
	cases := []struct {
		name string
		args []string
		want string
	}{
		{
			name: "-name on its own",
			args: []string{"-name", "flag-name"},
			want: "flag-name",
		},
		{
			name: "the positional on its own",
			args: []string{"work-laptop"},
			want: "work-laptop",
		},
		{
			name: "both, and -name WINS",
			args: []string{"-name", "flag-name", "work-laptop"},
			want: "flag-name",
		},
		{
			name: "-name given AS the default still beats the positional",
			args: []string{"-name", defaultDeviceName, "work-laptop"},
			want: defaultDeviceName,
		},
		{
			name: "neither, so the default",
			args: nil,
			want: defaultDeviceName,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// flag's writer is a parameter, and this case never makes flag write
			// anything: every case here parses cleanly, so the buffer stays empty
			// and the assertion below is about the values, not the output.
			var flagOutput bytes.Buffer
			scope, deviceName, err := parseFlags(tc.args, &flagOutput)
			if err != nil {
				t.Fatalf("parseFlags(%q) returned an error: %v", tc.args, err)
			}
			if deviceName != tc.want {
				t.Errorf("parseFlags(%q) device name = %q, want %q", tc.args, deviceName, tc.want)
			}
			// No case sets -scope, so every one of them takes the default, which is
			// what makes "the positional still works" mean "nothing else changed".
			if scope != defaultScope {
				t.Errorf("parseFlags(%q) scope = %q, want the default %q", tc.args, scope, defaultScope)
			}
		})
	}
}
