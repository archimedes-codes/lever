// The DATABASE-family validators, exported because `lever rewrap` runs them too.
//
// Split out of config_validate.go in the review-loop commit, not for length:
// the seam is "a validator another package must share", and the two functions
// here are the only ones in the package with a caller outside it. The reason a
// caller outside config exists is `lever rewrap`'s -new-key-supplied branch
// (cmd/lever/rewrap.go), which reads LEVER_DATABASE_URL and
// LEVER_DATABASE_TIMEOUT with os.LookupEnv OUTSIDE config.Load() — the tool
// must run with a broken settings key, and config.Load() refuses one — and it
// must not silently skip the boot path's validation of those two variables.
// Both sides now call these functions, so there is ONE implementation of each
// rule and the rewrap branch cannot drift from it. That is the same rule the
// tree states for settings.DecodeMasterKey ("the single implementation … do
// not fork it"), applied one layer down.
//
// The rules themselves did not move in the split: the timeout floor's full
// rationale lives at its registration site in config_load.go, next to the
// l.field call the boot path uses, and ParseDatabaseTimeout is where it lives.
//
// POINTER: the DATABASE family's TLS rule — the prod-only refusal of a
// LEVER_DATABASE_URL whose TLS lever cannot verify — lives in
// config_dbtls.go, and ADR 0013 is its record. All three of that file's
// functions are UNEXPORTED and have no caller outside internal/config, so
// this header's claim about the two EXPORTED validators here is unaffected:
// the pointer is a navigation aid, not a correction.

package config

import (
	"fmt"
	"strings"
	"time"
)

// ValidateDatabaseURL accepts only PostgreSQL connection strings. pgx parses
// the URL itself; lever only rejects an obviously wrong scheme early.
//
// The URL is a SECRET (its userinfo carries the password), so this function
// must never echo the value in its error — the shape is named, never the
// string. On the boot path the rule is enforced by the SETTER for this key,
// not by loader.field: the setter returns a typed *Error carrying no Value
// (config_load.go's l.field(keyDatabaseURL) site, which builds one by hand),
// and field's errors.As branch adopts it as-is — field's own fallback would
// put the value on the error, which is exactly the leak being refused.
// `lever rewrap`'s -new-key-supplied branch must enforce the same rule and
// calls this function to get the same wording.
func ValidateDatabaseURL(v string) error {
	lower := strings.ToLower(v)
	if !strings.HasPrefix(lower, "postgres://") && !strings.HasPrefix(lower, "postgresql://") {
		return fmt.Errorf("must use the postgres:// or postgresql:// scheme")
	}
	return nil
}

// ParseDatabaseTimeout parses a LEVER_DATABASE_TIMEOUT value and applies the
// statement bound's rules: a Go duration, either a literal zero ("no bound",
// PostgreSQL's own default is unbounded too) or at least 1ms — never negative,
// and never a positive value below 1ms, which store.applyStatementTimeout
// renders as a truncated 0 and PostgreSQL then reads as UNBOUNDED.
//
// THE FULL RATIONALE FOR THE FLOOR LIVES AT THE REGISTRATION SITE IN
// config_load.go, beside the l.field(keyDatabaseTimeout) call, because that is
// where the boot path's decision is read. This function is the implementation
// that decision is made THROUGH, and the only reason it is exported is
// `lever rewrap`'s -new-key-supplied branch (see the file header).
func ParseDatabaseTimeout(v string) (time.Duration, error) {
	d, err := time.ParseDuration(v)
	if err != nil {
		return 0, fmt.Errorf("must be a Go duration such as 5s or 30s")
	}
	if d < 0 {
		return 0, fmt.Errorf("must not be negative")
	}
	if d > 0 && d < time.Millisecond {
		return 0, fmt.Errorf("must be at least 1ms, or 0 to leave statements unbounded: " +
			"a sub-millisecond value is stored as a whole number of milliseconds, so " +
			"500us becomes 0 — and PostgreSQL reads statement_timeout = 0 as unbounded, " +
			"so the bound an operator asked for is the one they do not get")
	}
	return d, nil
}
