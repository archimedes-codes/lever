package web

import (
	"fmt"
	"strings"
)

// parsePreferenceInstanceID validates the incarnation snapshot submitted with a
// preference form. Version zero and an empty id are the create sentinel; every
// other snapshot must pair a nonzero version with a standard, non-nil UUID.
// Uppercase hexadecimal is normalized so the value matches the store's text
// representation. The caller reads the raw value with r.PostFormValue only.
func parsePreferenceInstanceID(raw string, expectedVersion int64) (string, error) {
	if raw == "" {
		if expectedVersion == 0 {
			return "", nil
		}
		return "", fmt.Errorf("web: preferences instance id is empty at nonzero version")
	}
	if expectedVersion == 0 {
		return "", fmt.Errorf("web: preferences instance id is present at version zero")
	}
	if len(raw) != 36 || raw[8] != '-' || raw[13] != '-' || raw[18] != '-' || raw[23] != '-' {
		return "", fmt.Errorf("web: preferences instance id is not standard UUID text")
	}
	for i := range raw {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			continue
		}
		c := raw[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return "", fmt.Errorf("web: preferences instance id contains non-hexadecimal text")
		}
	}
	normalized := strings.ToLower(raw)
	if normalized == "00000000-0000-0000-0000-000000000000" {
		return "", fmt.Errorf("web: preferences instance id is the nil UUID")
	}
	return normalized, nil
}
