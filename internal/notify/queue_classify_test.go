package notify

import (
	"net/http"
	"testing"
	"time"
)

// Tests for queue_classify.go's header parser: the Retry-After arithmetic that
// httpclassify.go delegates to. parseRetryAfterSeconds lives beside the queue's
// own classification in queue_classify.go, so its guard is pinned here rather
// than in httpclassify_test.go, whose subject is the transport verdict table.

// TestParseRetryAfterSecondsIsNeverNegative pins the guard: a negative or elapsed
// wait is zero rather than a negative duration, because QueueNext would add it to
// a floor and a negative floor is a retry storm.
func TestParseRetryAfterSecondsIsNeverNegative(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	for _, value := range []string{"", "  ", "-5", "0", "abc", now.Add(-time.Hour).Format(http.TimeFormat)} {
		if got := parseRetryAfterSeconds(value, now); got < 0 {
			t.Errorf("parseRetryAfterSeconds(%q) = %v, want a non-negative duration", value, got)
		}
	}
	if got := parseRetryAfterSeconds("65", now); got != 65*time.Second {
		t.Errorf("parseRetryAfterSeconds(\"65\") = %v, want 65s", got)
	}
}
