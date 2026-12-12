// The value validators load() calls, and the one ceiling constant they enforce.
//
// Split out of config.go in the commit that grew it past 600 lines, which is
// AGENTS.md's rule rather than a preference: "a file you are about to grow past
// ~600 lines is split in the same commit that grows it." This is the seam with the
// fewest cross-references -- every function here is pure, takes one string, calls
// nothing else in the package, and has exactly one caller -- so the split moves no
// behaviour and changes no signature.
//
// maxClaimInterval comes with them because it is the ceiling validateClaimInterval
// enforces, and its comment is the reason the ceiling exists rather than a number
// picked for tidiness.

package config

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// maxClaimInterval is the ceiling on LEVER_CLAIM_INTERVAL, and it exists because
// a parseable interval near the top of the duration range DISABLES the claim
// budget rather than slowing it down.
//
// The mechanism is in x/time/rate, not here, and it is a FLOAT ROUNDING boundary
// rather than the overflow clamp an earlier note here described. Measured against
// the pinned golang.org/x/time v0.15.0: at an interval of math.MaxInt64, or
// within about a MICROSECOND of it, durationFromTokens computes the wait through
// an intermediate float64 that lands on the boundary of float64(math.MaxInt64).
// Depending on rounding the result is either capped to rate.InfDuration (a
// positive wait, denies correctly) or comes out as math.MinInt64, a NEGATIVE
// wait. A negative wait still satisfies reserveN's `wait <= maxFutureReserve`
// test, so ok stays true, the bucket IS debited as usual, and
// timeToAct = t.Add(math.MinInt64) lands back on t -- so DelayFrom reports 0 and
// the budget reads the over-budget attempt as permitted.
//
// Two consequences worth keeping straight. The band is about one microsecond wide
// at the very top of the range, NOT "146 years and up": 146 years is
// math.MaxInt64 expressed in years, and every interval from a few years up to
// math.MaxInt64 - 1us denies correctly. And the bucket does drain -- an earlier
// note here said it "never drains", which sent readers looking for a stuck bucket
// that does not exist. internal/ratelimit's boundary regression tests pin the
// behaviour.
//
// This is the fail-open direction, which is the worst one available for abuse
// protection on the one route in /v1 an unauthenticated client can reach with
// no session and no device token, so the value is rejected
// outright rather than clamped: an operator who sets it has made a mistake
// visible only in a number, and silently substituting a different interval would
// hide that. A startup error names the variable and the ceiling.
//
// The ceiling is 365 days. Two constraints fix it from either side. It has to be
// ABOVE 1000h, about 41 days, because internal/ratelimit's
// TestRetryAfterIsFiniteEvenForAnAbsurdBudget builds exactly that budget to pin
// that a denial always carries an exact wait — a ceiling below it would break a
// test that encodes a decision. And it has to leave the product Burst x Interval
// inside time.Duration, because the sweeper derives its window from that product
// and an overflow there wraps to a non-positive ticker interval; 365 days x
// math.MaxInt32, the largest LEVER_CLAIM_BURST, is about 2.8e23 ns against a
// ceiling of 9.2e18, so that product needs its own guard rather than this one.
// Anything at or below the default's own scale is unaffected.
const maxClaimInterval = 365 * 24 * time.Hour

// validateAddress accepts a host:port pair, with an empty host (":8080").
// The host is checked syntactically only — no DNS lookup, so loading config
// never touches the network.
func validateAddress(v string) error {
	host, port, err := net.SplitHostPort(v)
	if err != nil {
		return fmt.Errorf("must be a host:port pair such as :8080 or 127.0.0.1:8080")
	}
	if host != "" && net.ParseIP(host) == nil && !isHostname(host) {
		return fmt.Errorf("host %q is not a valid IP address or hostname", host)
	}
	n, err := strconv.Atoi(port)
	if err != nil {
		return fmt.Errorf("port is not a number")
	}
	if n < 0 || n > 65535 {
		return fmt.Errorf("port out of range 0-65535")
	}
	return nil
}

// isHostname reports whether host is a syntactically valid DNS name, using the
// usual label rules (1-63 alphanumeric-or-hyphen chars, dot separated).
func isHostname(host string) bool {
	if len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			alnum := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
			if !alnum && c != '-' && c != '_' {
				return false
			}
		}
	}
	return true
}

// validateDatabaseURL accepts only PostgreSQL connection strings. pgx parses
// the URL itself; lever only rejects an obviously wrong scheme early.
func validateDatabaseURL(v string) error {
	lower := strings.ToLower(v)
	if !strings.HasPrefix(lower, "postgres://") && !strings.HasPrefix(lower, "postgresql://") {
		return fmt.Errorf("must use the postgres:// or postgresql:// scheme")
	}
	return nil
}

// validateBaseURL requires an absolute http(s) URL.
func validateBaseURL(v string) error {
	u, err := url.Parse(v)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return fmt.Errorf("must be an absolute URL such as https://lever.example.com")
	}
	return nil
}

// oneOf builds a validator requiring the value to match one of allowed.
func oneOf(allowed ...string) func(string) error {
	return func(v string) error {
		for _, a := range allowed {
			if v == a {
				return nil
			}
		}
		return fmt.Errorf("must be one of %s", strings.Join(allowed, ", "))
	}
}
