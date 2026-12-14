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
	"encoding/base64"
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

// masterKeyLen is the settings master key's length in BYTES, and it is 32
// because AES-256 takes a 32-byte key: internal/settings hands it to
// aes.NewCipher, whose only legal sizes are 16, 24 and 32, and 32 is the one
// this tree picks. A shorter key is not "weaker settings", it is a different
// algorithm, and there is no truncation-and-hope path here.
const masterKeyLen = 32

// masterKeyBase64Len is the length of the base64 spelling of masterKeyLen bytes:
// 32 bytes encode to 44 characters in standard encoding WITH padding
// (ceil(32/3)*4 = 44, the last group padded with one "="). It is computed rather
// than written as a literal because a literal would be a second place to update
// if the key length ever changed, and a stale one would read a wrong-length value
// as a base64 spelling and refuse it for the wrong reason.
const masterKeyBase64Len = (masterKeyLen/3 + 1) * 4

// validateSettingsMasterKey accepts the at-rest master key in either of its two
// spellings and validates SHAPE ALONE — it never checks that the key is good,
// because nothing could: only a Seal or an Open can do that, and both live behind
// internal/settings.
//
// THE TWO SPELLINGS ARE TOLD APART BY LENGTH, WHICH IS WHY THE RULE IS SAFE:
//
//   - a value of exactly 32 characters is a RAW key. Raw bytes are the shape an
//     operator gets from `openssl rand -raw 32` into a binary env file, and it is
//     also the only spelling that can carry the four non-alphanumeric characters
//     base64 cannot represent — so it is accepted rather than assumed away.
//   - a value of exactly 44 characters is a base64 key, decoded with
//     base64.StdEncoding, and the DECODED value must then be exactly
//     masterKeyLen bytes. Decoding alone is not the test: 44 characters are valid
//     base64 for any of 33 bytes, so a value that decodes but does not land on
//     masterKeyLen is refused for its own reason rather than accepted as a key of
//     some other size. 44 hex characters are the case that matters, because they
//     are 44 characters OF THE RIGHT SHAPE that decode to 33 bytes -- the
//     AES-192 key length, which is a legal key size for aes.NewCipher and so a
//     mistake nothing downstream can catch.
//   - anything else is rejected, and a base64 spelling that does not decode, or
//     decodes to the wrong number of bytes, is rejected too.
//
// No length decodes as both, so the two spellings can never be confused: the
// rule set is {32 raw, 44 base64 that decodes to 32 bytes} and 32 != 44. A
// wrong-length value is refused at startup rather than hashed down to 32 bytes,
// because a truncated key is a secret derived from a secret and reads as
// configured.
//
// It returns a plain error rather than a *Error, and the caller must NOT let
// loader.field wrap it: field's fallback sets Error.Value to the offending value,
// and Error.Error() renders Value when it is set — which would print the master
// key into the startup failure. config_oidc.go's provider parser is the in-tree
// precedent for returning a *Error with Value deliberately empty for the same
// reason, and load() does exactly that for this key.
//
// WHY THIS IS A SECOND IMPLEMENTATION AND NOT A CALL TO settings.DecodeMasterKey.
// The rule above is now implemented twice, once here and once in
// internal/settings, and that is a dependency decision rather than an oversight:
// this package is "env parsing only; a leaf package everything may import", and
// importing a crypto package to share one line of arithmetic would invert a
// settled dependency direction for the benefit of a shape check. So this stays
// SHAPE-ONLY — it never decodes anything into a key, it only says whether the value
// could be one — and settings.DecodeMasterKey owns the decode.
//
// WHAT KEEPS THE TWO IN STEP is a test, not a shared constant:
// config_settings_agreement_test.go's TestConfigAndSettingsAgreeOnEveryMasterKeyShape
// feeds one table of values to BOTH rules and fails if they ever disagree about
// one, and TestConfigAndSettingsAgreeOnTheLengthConstants probes every length from
// 1 to 50 so a moved constant fails too. Edit either side and that test is what
// tells you.
func validateSettingsMasterKey(v string) error {
	switch len(v) {
	case masterKeyLen:
		// Raw bytes: accepted verbatim. There is nothing to validate beyond the
		// length the switch already established.
		return nil
	case masterKeyBase64Len:
		decoded, err := base64.StdEncoding.DecodeString(v)
		if err != nil {
			return fmt.Errorf("must decode to %d bytes: this is the right number of characters "+
				"for a base64-encoded key but is not valid base64 — supply either a raw "+
				"%d-byte key or its base64 encoding (openssl rand -base64 32)",
				masterKeyLen, masterKeyLen)
		}
		// The length switch established the CHARACTER count; only a decode can
		// establish the byte count, and the two are not the same number for every
		// 44-character string. Requiring decoded == masterKeyLen is what stops a
		// value that is valid base64 and valid-shaped from being accepted as a key
		// of some other size, which is the mistake that reaches the cipher: 44 hex
		// characters decode to 33 bytes, an AES-192 length, so aes.NewCipher would
		// take it and settings.New would call it configured. The message is the
		// not-base64 one's, minus the sentence that would be a lie here — this IS
		// valid base64.
		if len(decoded) != masterKeyLen {
			return fmt.Errorf("must decode to %d bytes: this is the right number of characters "+
				"for a base64-encoded key, but it decodes to %d bytes — supply either a raw "+
				"%d-byte key or its base64 encoding (openssl rand -base64 32)",
				masterKeyLen, len(decoded), masterKeyLen)
		}
		return nil
	default:
		// The rejected value is NOT echoed here, and not only because Error.Value
		// would render it: every word below is a length, so the message states the
		// rule without ever quoting the secret. A rejected master key is still a
		// secret, and a startup failure is read out loud, pasted into tickets and
		// written to the journal.
		return fmt.Errorf("must decode to %d bytes: supply either a raw %d-byte key or its "+
			"%d-character base64 encoding (openssl rand -base64 32)",
			masterKeyLen, masterKeyLen, masterKeyBase64Len)
	}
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
