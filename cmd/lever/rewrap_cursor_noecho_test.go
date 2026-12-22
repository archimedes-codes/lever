package main

// Focused negative assertions for parseNotificationCursor's malformed-input
// refusal: the error must NEVER echo the malformed value. The value is an
// operator-supplied resume point, and echoing it into an error that main prints
// with %v is how a secret could ride into a log line.
//
// TestRewrapParsesTheNotificationCursor in rewrap_keys_test.go covers the same
// ground as a table; this file pins the no-echo property with canary values that
// are deliberately secret-shaped, so a regression that echoes the value fails
// loudly rather than passing on a benign string.

import (
	"strings"
	"testing"
)

// TestParseNotificationCursorNeverEchoesTheMalformedValue pins the no-echo rule
// for every malformed shape, using a canary value that is secret-shaped. Each
// subtest asserts the error names the flag and does NOT contain the canary.
func TestParseNotificationCursorNeverEchoesTheMalformedValue(t *testing.T) {
	// A canary that looks like a credential fragment: if the error echoed the
	// value, this string would appear in a log line.
	const canary = "sk-live-CANARY-SECRET-9f8e7d6c5b4a"

	malformed := []struct {
		name  string
		value string
	}{
		{"no separator at all", canary},
		{"a slash but no user", "/" + canary},
		{"a user but no channel", canary + "/"},
		{"a second slash", canary + "/discord/extra"},
		{"only slashes", "//"},
	}

	for _, tc := range malformed {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := parseNotificationCursor(tc.value)
			if err == nil {
				t.Fatalf("the malformed cursor %q must be refused, got no error", tc.value)
			}
			if !strings.Contains(err.Error(), "-notification-cursor") {
				t.Errorf("the refusal must name the flag, got %q", err.Error())
			}
			if strings.Contains(err.Error(), tc.value) {
				t.Errorf("the refusal must NEVER echo the malformed value %q, got %q — echoing a resume point into an error is how a secret reaches a log line", tc.value, err.Error())
			}
			if strings.Contains(err.Error(), canary) {
				t.Errorf("the refusal must never carry the canary %q, got %q", canary, err.Error())
			}
		})
	}
}

// TestParseNotificationCursorEmptyIsNotAnError pins that the empty value — the
// start of the walk — is NOT an error and produces no diagnostic.
func TestParseNotificationCursorEmptyIsNotAnError(t *testing.T) {
	user, channel, err := parseNotificationCursor("")
	if err != nil {
		t.Errorf("the empty cursor must mean \"start of the walk\", not an error, got %v", err)
	}
	if user != "" || channel != "" {
		t.Errorf("the empty cursor must produce empty halves, got (%q, %q)", user, channel)
	}
}
