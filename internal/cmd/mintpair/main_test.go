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
// Both cases below fail before any code exists, so both must print nothing at
// all. Neither needs Postgres: one fails in config parsing and the other at the
// type assertion, so plain `go test ./...` stays green with no database running.

import (
	"bytes"
	"os"
	"strings"
	"testing"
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
			err := runWriters(&stdout, &stderr)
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

// TestDeviceNameDefaults pins the one input the tool reads. os.Args[1] is the
// device name, and with no argument the default is used; both are names, never
// secrets, and the default must be something identifiable.
func TestDeviceNameDefaults(t *testing.T) {
	if defaultDeviceName == "" {
		t.Error("defaultDeviceName is empty, want a name so `mintpair` with no " +
			"argument still mints for something identifiable")
	}
	if strings.Contains(defaultDeviceName, " ") {
		t.Errorf("defaultDeviceName = %q, want a single token", defaultDeviceName)
	}
}
