package store

import (
	"strings"
	"testing"
)

const (
	identityTestUUID      = "123e4567-e89b-42d3-a456-426614174000"
	identityTestUUIDUpper = "123E4567-E89B-42D3-A456-426614174000"
)

func TestNormalizeNotificationCredentialInstanceID(t *testing.T) {
	for _, tc := range []struct {
		name  string
		raw   string
		want  string
		valid bool
	}{
		{name: "canonical", raw: identityTestUUID, want: identityTestUUID, valid: true},
		{name: "uppercase normalized", raw: identityTestUUIDUpper, want: identityTestUUID, valid: true},
		{name: "empty create sentinel", raw: "", want: "", valid: false},
		{name: "nil UUID", raw: "00000000-0000-0000-0000-000000000000", want: "", valid: false},
		{name: "malformed", raw: "not-a-uuid", want: "", valid: false},
		{name: "braces", raw: "{123e4567-e89b-42d3-a456-426614174000}", want: "", valid: false},
		{name: "missing hyphens", raw: "123e4567e89b42d3a456426614174000", want: "", valid: false},
		{name: "wrong length", raw: "123e4567-e89b-42d3-a456-42661417400", want: "", valid: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, valid := normalizeNotificationCredentialInstanceID(tc.raw)
			if got != tc.want || valid != tc.valid {
				t.Errorf("normalizeNotificationCredentialInstanceID(%q) = (%q, %v), want (%q, %v)", tc.raw, got, valid, tc.want, tc.valid)
			}
		})
	}
}

func TestNotificationCredentialIdentitySQLIncludesIncarnation(t *testing.T) {
	for name, sql := range map[string]string{
		"read":   readNotificationCredentialSQL,
		"write":  writeNotificationCredentialSQL,
		"insert": firstWriteSQL,
		"delete": deleteNotificationCredentialSQL,
		"list":   listNotificationCredentialsAfterSQL,
	} {
		if !strings.Contains(sql, "instance_id::text") && name != "delete" {
			t.Errorf("%s projection must return instance_id::text: %s", name, sql)
		}
	}
	predicateBlock := func(sql string) string {
		normalized := strings.Join(strings.Fields(sql), " ")
		start := strings.Index(normalized, "WHERE ")
		if start < 0 {
			return ""
		}
		block := normalized[start:]
		if end := strings.Index(block, " RETURNING "); end >= 0 {
			block = block[:end]
		}
		return block
	}
	want := "WHERE user_id = $1 AND channel = $2 AND instance_id = $3 AND version = $4"
	for name, sql := range map[string]string{
		"write":  writeNotificationCredentialSQL,
		"delete": deleteNotificationCredentialSQL,
	} {
		if got := predicateBlock(sql); got != want {
			t.Errorf("%s predicate block = %q, want %q; got statement:\n%s", name, got, want, sql)
		}
	}
	if !strings.Contains(firstWriteSQL, "gen_random_uuid()") {
		t.Error("insert must generate a fresh instance id")
	}
}
