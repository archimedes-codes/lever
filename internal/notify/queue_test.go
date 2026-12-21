package notify

import (
	"errors"
	"fmt"
	"testing"
)

// Tests for the queue's SEAMS: the sentinel the store can surface and the
// interfaces DrainOne works through. The policy tests (QueueNext, fullJitter,
// classOf and the constants) live in queue_policy_test.go; the classification
// tests live in queue_classify_test.go; the loop's contract lives in
// queue_loop_test.go and the lease arithmetic in queue_lease_test.go.

// TestErrQueueTableMissingIsItsOwnValue pins that the sentinel is a sentinel and
// not a string: a caller branches on it with errors.Is and never by text.
func TestErrQueueTableMissingIsItsOwnValue(t *testing.T) {
	if ErrQueueTableMissing == nil {
		t.Fatal("ErrQueueTableMissing is nil")
	}
	wrapped := fmt.Errorf("notify: claim: %w", ErrQueueTableMissing)
	if !errors.Is(wrapped, ErrQueueTableMissing) {
		t.Error("errors.Is did not match the wrapped sentinel")
	}
	if errors.Is(wrapped, ErrChannelDisabled) || errors.Is(wrapped, ErrNotConfigured) {
		t.Error("ErrQueueTableMissing matched another sentinel in the package")
	}
}
