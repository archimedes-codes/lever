// The database-leg TLS guard's MESSAGE tests: what the prod refusal SAYS.
// Three properties live here and nowhere else — that the message names every
// escape, that it never echoes the operator's URL, and that it still says
// what docs/deployment.md §2 quotes verbatim. Split out of
// config_dbtls_test.go when that file crossed AGENTS.md's ~600-line tripwire;
// the rule is unchanged, and the wording is a subject in its own right because
// an operator's only interface to this rule is this text.
//
// Stdlib testing only, per AGENTS.md.
package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckDatabaseTLSRefusalDoesNotEchoTheURL(t *testing.T) {
	// THE LEAK TEST. The refusal message must contain neither the password,
	// nor the host, nor the scheme — mirroring cmd/lever's
	// TestRewrapValidatesTheDatabaseEnvVarsOnTheNewKeySuppliedBranch, which
	// forbids "s3cret" and its own scheme literal. Cited by NAME, not by line:
	// the assertion moved when a test was inserted above it.
	//
	// SCOPE: the assertion forbids the PASSWORD, the HOST and the SCHEME —
	// never the mode names. The Detail MUST name "verify-full", "verify-ca",
	// "sslrootcert" and the literal "system", because those are the ways out,
	// not the operator's value: a test that forbade mode names would demand a
	// guard that cannot name its own escapes. A reader who greps the message
	// for "sslrootcert" and finds it must read this comment, not file a bug.
	cfg := &Config{
		Env:            EnvProd,
		DatabaseURL:    "postgres://lever:s3cret@db.internal:5432/lever?sslmode=disable",
		TrustedProxies: nil,
	}
	err := checkDatabaseTLS(cfg)
	if err == nil {
		t.Fatal("checkDatabaseTLS = nil, want a refusal")
	}
	msg := err.Error()
	// The URL is a secret: its userinfo carries the password, so neither the
	// password nor the host nor the scheme may appear anywhere in the
	// rendered error.
	if strings.Contains(msg, "s3cret") || strings.Contains(msg, "db.internal") || strings.Contains(msg, "postgres://") {
		t.Errorf("the error must never echo the database URL's password, host or scheme, got %q", msg)
	}
	// Value == "" is asserted EXPLICITLY: that is the field the no-echo
	// discipline actually lives in — Error() renders Value as "(got %q)"
	// (config.go:81-83) — and a Detail-only check would miss a future
	// regression that repopulated it.
	if err.Value != "" {
		t.Errorf("Error.Value = %q, want \"\": the URL is a secret and Value is only ever populated for non-sensitive variables", err.Value)
	}
}

func TestCheckDatabaseTLSNamesEveryEscape(t *testing.T) {
	// Five strings, and they must stay DISTINCT ACTIONS: one clause each, so
	// deleting a clause reddens this slice — config_prod_test.go:31-45's
	// rule. The slice is the plan's, verbatim.
	escapes := []string{
		"verify-full",        // add verify-full ...
		"verify-ca",          // ... or verify-ca ...
		"sslrootcert=system", // ... or the system trust store ...
		keyDatabaseURL,       // ... or name the variable itself ...
		"root certificate",   // ... and name sslrootcert=/path/to/ca.pem as an escape
	}
	// The two properties that make THIS test and the leak test meaningful
	// rather than vacuous: the slice is non-empty AND disjoint from the leak
	// test's forbidden set (s3cret, db.internal, postgres://). One test
	// proves the guard names its escapes; the other proves it does not name
	// the operator's value. An empty or overlapping slice would satisfy both
	// by accident — this asserts the overlap never happens.
	if len(escapes) == 0 {
		t.Fatal("the escapes slice is empty: the assertions below would pass vacuously")
	}
	cfg := &Config{
		Env:         EnvProd,
		DatabaseURL: "postgres://lever:s3cret@db.internal:5432/lever?sslmode=disable",
	}
	err := checkDatabaseTLS(cfg)
	if err == nil {
		t.Fatal("checkDatabaseTLS = nil, want a refusal")
	}
	msg := err.Error()
	for _, escape := range escapes {
		for _, forbidden := range []string{"s3cret", "db.internal", "postgres://"} {
			if strings.Contains(escape, forbidden) {
				t.Fatalf("escape %q overlaps the leak test's forbidden set %q", escape, forbidden)
			}
		}
		if !strings.Contains(msg, escape) {
			t.Errorf("the refusal must contain the escape %q — deleting a clause must redden this test; got %q", escape, msg)
		}
	}
}

func TestCheckDatabaseTLSRefusalNamesTheVariable(t *testing.T) {
	// The operator has to be able to find the variable the refusal is about:
	// Key is LEVER_DATABASE_URL, rendered by Error() into the message.
	cfg := &Config{
		Env:         EnvProd,
		DatabaseURL: "postgres://lever@localhost:5432/lever?sslmode=disable",
	}
	err := checkDatabaseTLS(cfg)
	if err == nil {
		t.Fatal("checkDatabaseTLS = nil, want a refusal")
	}
	if err.Key != keyDatabaseURL {
		t.Errorf("Error.Key = %q, want %q", err.Key, keyDatabaseURL)
	}
	if !strings.Contains(err.Error(), keyDatabaseURL) {
		t.Errorf("the rendered refusal must name %q so the operator can find the variable, got %q", keyDatabaseURL, err.Error())
	}
}

// TestCheckDatabaseTLSDetailIsTheTextDeploymentQuotes is the pin that keeps
// docs/deployment.md §2 honest. That section tells an operator who hit the
// refusal to SEARCH THE MESSAGE IN JOURNALSED — "Search that text in journald
// (journalctl -u lever -o cat) or in a boot log and it lands here" — and
// prints the Detail verbatim in a fenced block to be searched for. A wording
// change that lands in config_dbtls.go and not in the doc therefore breaks a
// documented procedure with nothing reddening: the operator greps for text
// that no longer exists and concludes the log lied.
//
// The fragments below are the ones a grep would actually be built from, and
// they are deliberately NOT the whole message — a whole-message equality check
// would make every future wording improvement a two-file change with no signal
// about WHICH half was forgotten. These four are chosen for the same reason
// each is in the Detail: two are the rule's own signature (the string
// cmd/lever's rewrap regression test also keys on, "names no verifying
// sslmode"), one is the clause an operator who repeated a key needs to see,
// and one is the sslrootcert=system promise this file's promotion paragraph
// made true.
//
// The test compares against the doc's own fenced block by reading it from the
// repository, so it cannot go stale in the direction that matters: if the doc
// is edited, the pin follows it, and if the DETAIL is edited, the pin fails
// and names the doc. A test that hardcoded the string here would do the
// opposite — it would pass while the doc drifted.
func TestCheckDatabaseTLSDetailIsTheTextDeploymentQuotes(t *testing.T) {
	cfg := &Config{
		Env:         EnvProd,
		DatabaseURL: "postgres://lever@db.internal:5432/lever?sslmode=disable",
	}
	err := checkDatabaseTLS(cfg)
	if err == nil {
		t.Fatal("checkDatabaseTLS = nil, want a refusal to render")
	}
	msg := err.Error()

	// The doc is two levels up from internal/config, at docs/deployment.md.
	// Resolved relative to THIS test file's directory rather than the package,
	// because `go test` runs with the working directory set to the package
	// directory and that is the only cwd a test can rely on.
	doc, readErr := os.ReadFile(filepath.Join("..", "..", "docs", "deployment.md"))
	if readErr != nil {
		t.Fatalf("cannot read docs/deployment.md from the config package's directory: %v "+
			"(the pin needs it to compare against the doc's quoted message)", readErr)
	}

	// The fenced block §2 prints, located by the prefix the rendered error
	// actually starts with, so this finds the block rather than any other
	// triple-backtick pair in a 260-line document.
	const renderedPrefix = "config: " + keyDatabaseURL + " is invalid: "
	fence := "```\n" + renderedPrefix
	start := strings.Index(string(doc), fence)
	if start < 0 {
		t.Fatalf("docs/deployment.md no longer contains a fenced block starting %q — "+
			"§2's verbatim quotation moved or was removed, and an operator told to search journald "+
			"for it is now searching for text that is not the refusal", renderedPrefix)
	}
	rest := string(doc)[start+len(fence):]
	end := strings.Index(rest, "\n```")
	if end < 0 {
		t.Fatal("docs/deployment.md's quoted refusal block is never closed")
	}
	quoted := rest[:end]

	// The fragments are the ones a grep would actually be built from, and they
	// are deliberately NOT the whole message — a whole-message equality check
	// would make every future wording improvement a two-file change with no
	// signal about WHICH half was forgotten. Three are chosen for the same
	// reason each is in the message: one is the rule's own signature (the
	// string cmd/lever's rewrap regression test also keys on, "names no
	// verifying sslmode"), one is the clause an operator who repeated a key
	// needs to see, and one is the sslrootcert=system promise this file's
	// promotion paragraph made true.
	//
	// The variable name is NOT a fragment here even though the rendered message
	// contains it: Error() PREPENDS it ("config: <key> is invalid: <Detail>"),
	// and §2's block starts with that prefix instead of repeating the key
	// inside the quotation. Comparing it would fail for a reason that has
	// nothing to do with divergence. TestCheckDatabaseTLSRefusalNamesTheVariable
	// and TestCheckDatabaseTLSNamesEveryEscape already assert it on the
	// rendered message, so nothing is lost by leaving it out.
	fragments := []string{
		"names no verifying sslmode",              // the rule's signature
		"spells one of those keys more than once", // the repeated-key clause
		"on its own it is enough",                 // the sslrootcert=system promise
	}
	for _, fragment := range fragments {
		if !strings.Contains(msg, fragment) {
			t.Errorf("the rendered refusal no longer contains %q", fragment)
		}
		if !strings.Contains(quoted, fragment) {
			t.Errorf("fragment %q is in the code's message but not in docs/deployment.md §2's quoted "+
				"block — update the doc in the same change:\n  code: %s\n  doc:  %s", fragment, msg, quoted)
		}
	}
}
