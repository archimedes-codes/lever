package notify

import (
	"context"
	"time"
)

// QueueClassProviderPace is the fixed nonterminal error class recorded when a
// claimed row is deferred because one or more of its fan-out pacing keys are
// currently reserved or cooling down. It is never parked, never increments
// send_attempts or infra_attempts, and carries zero secrets.
const QueueClassProviderPace = "provider_pace"

// QueuePacer is the durable provider-pacing seam *store.PG satisfies
// structurally without internal/notify importing internal/store.
type QueuePacer interface {
	// ReserveProviderPacing atomically reserves all keys for lease. If any key
	// is reserved or cooling down, acquired is false and wait is the remaining
	// delay computed by the database clock.
	ReserveProviderPacing(ctx context.Context, keys []string, lease time.Duration) (token string, wait time.Duration, acquired bool, err error)
	// ReleaseProviderPacing clears the reservation fenced by token and
	// monotonically advances cooldown_until for any key with a positive delay.
	ReleaseProviderPacing(ctx context.Context, token string, cooldowns map[string]time.Duration) error
	// PurgeProviderPacing deletes idle pacing rows older than retention whose
	// cooldown and reservation have elapsed.
	PurgeProviderPacing(ctx context.Context, retention time.Duration) (int, error)
}

// pacingKeysOf extracts the non-empty pacing keys from a combined fan-out.
func pacingKeysOf(channels []PacedChannel) []string {
	keys := make([]string, 0, len(channels))
	for _, ch := range channels {
		if ch.Key != "" {
			keys = append(keys, ch.Key)
		}
	}
	return keys
}

// computeProviderCooldowns maps per-channel attempt outcomes into per-key
// provider cooldown durations:
//   - Succeeded, disabled, or permanently failed channels earn cooldown 0.
//   - Retryably failed channels with RetryAfter > 0 earn that exact RetryAfter,
//     even on partial success or an exhausted final attempt.
//   - Retryably failed channels without RetryAfter earn min(rowDelay, QueueBackoffBase)
//     when the row itself is being rescheduled (decision == QueueRetry and rowDelay > 0).
func computeProviderCooldowns(attempts []channelAttempt, decision QueueDecision, rowDelay time.Duration) map[string]time.Duration {
	if len(attempts) == 0 {
		return nil
	}
	cooldowns := make(map[string]time.Duration, len(attempts))
	for _, a := range attempts {
		if a.key == "" {
			continue
		}
		var delay time.Duration
		if a.err != nil && !a.disabled && causeDecision(a.outcome.Cause) == QueueRetry {
			if a.outcome.RetryAfter > 0 {
				delay = a.outcome.RetryAfter
			} else if decision == QueueRetry && rowDelay > 0 {
				delay = rowDelay
				if delay > QueueBackoffBase {
					delay = QueueBackoffBase
				}
			}
		}
		if prev, ok := cooldowns[a.key]; !ok || delay > prev {
			cooldowns[a.key] = delay
		}
	}
	return cooldowns
}
