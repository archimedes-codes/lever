package web

import (
	"strings"
	"testing"
)

// TestParsePreferenceInstanceIDAcceptsTheCreateSentinelAndCanonicalUUIDs pins
// the two valid identity shapes: version zero with no incarnation, and a
// nonzero version with a standard, non-nil UUID. Uppercase hexadecimal is
// normalized so the value submitted by a form matches the store's text form.
func TestParsePreferenceInstanceIDAcceptsTheCreateSentinelAndCanonicalUUIDs(t *testing.T) {
	for _, tc := range []struct {
		name            string
		raw             string
		expectedVersion int64
		want            string
	}{
		{name: "create has an empty id", raw: "", expectedVersion: 0, want: ""},
		{name: "canonical UUID", raw: preferencesTestInstanceID, expectedVersion: 1, want: preferencesTestInstanceID},
		{name: "uppercase hex is normalized", raw: strings.ToUpper(preferencesTestInstanceID), expectedVersion: 1, want: preferencesTestInstanceID},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parsePreferenceInstanceID(tc.raw, tc.expectedVersion)
			if err != nil {
				t.Fatalf("parsePreferenceInstanceID(%q, %d) returned %v", tc.raw, tc.expectedVersion, err)
			}
			if got != tc.want {
				t.Errorf("parsePreferenceInstanceID(%q, %d) = %q, want %q", tc.raw, tc.expectedVersion, got, tc.want)
			}
		})
	}
}

// TestParsePreferenceInstanceIDRejectsInvalidSnapshots pins the fixed invalid
// response's parser half. In particular, a version and id must describe the same
// snapshot: version zero never carries an id, and a nonzero version never has an
// empty id. Malformed UUID text is rejected rather than passed to the adapter.
func TestParsePreferenceInstanceIDRejectsInvalidSnapshots(t *testing.T) {
	for _, tc := range []struct {
		name            string
		raw             string
		expectedVersion int64
	}{
		{name: "nonzero version with empty id", raw: "", expectedVersion: 1},
		{name: "version zero with id", raw: preferencesTestInstanceID, expectedVersion: 0},
		{name: "wrong length", raw: "123e4567-e89b-42d3-a456", expectedVersion: 1},
		{name: "missing hyphens", raw: "123e4567e89b42d3a456426614174000", expectedVersion: 1},
		{name: "wrong hyphen positions", raw: "123e4567-e89b42d3-a456-426614174000", expectedVersion: 1},
		{name: "non hexadecimal text", raw: "123e4567-e89b-42d3-a456-42661417400g", expectedVersion: 1},
		{name: "nil UUID", raw: "00000000-0000-0000-0000-000000000000", expectedVersion: 1},
		{name: "braces are not standard UUID text", raw: "{123e4567-e89b-42d3-a456-426614174000}", expectedVersion: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := parsePreferenceInstanceID(tc.raw, tc.expectedVersion); err == nil {
				t.Errorf("parsePreferenceInstanceID(%q, %d) = %q, nil; want an error", tc.raw, tc.expectedVersion, got)
			}
		})
	}
}
