package notify

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"
)

// channelAttempt records the per-key outcome of one channel call inside
// sendPaced so deliver can compute per-key provider cooldowns without altering
// Fanout's combined any-success and mixed-fanout retryability contract.
type channelAttempt struct {
	key      string
	disabled bool
	outcome  QueueOutcome
	err      error
}

// sendPaced runs the single canonical sequential fan-out over channels,
// returning per-key attempt outcomes alongside the aggregate error. Fanout.Send
// delegates here so both paths share one implementation of validation,
// ErrChannelDisabled skipping, any-success completion, and mixed-fanout retry
// classification.
func sendPaced(ctx context.Context, logger *slog.Logger, channels []PacedChannel, msg Message) ([]channelAttempt, error) {
	if err := msg.Validate(); err != nil {
		return nil, &validateOutcomeErr{err: err}
	}
	if logger == nil {
		logger = slog.Default()
	}

	enabled := 0
	delivered := 0
	worst := CauseUnknown
	var worstWait time.Duration
	transient := CauseUnknown
	var transientWait time.Duration
	hasTransient := false

	attempts := make([]channelAttempt, 0, len(channels))
	for _, ch := range channels {
		err := ch.Notifier.Send(ctx, msg)
		if err == nil {
			delivered++
			attempts = append(attempts, channelAttempt{key: ch.Key})
			continue
		}
		if errors.Is(err, ErrChannelDisabled) {
			logger.Debug("notify: fanout skipped a disabled channel", "error", err)
			attempts = append(attempts, channelAttempt{key: ch.Key, disabled: true, err: err})
			continue
		}
		enabled++
		failed := outcomeFromError(err)
		attempts = append(attempts, channelAttempt{key: ch.Key, outcome: failed, err: err})

		failedSeverity := causeSeverity(failed.Cause)
		worstSeverity := causeSeverity(worst)
		if failedSeverity > worstSeverity {
			worst = failed.Cause
			worstWait = failed.RetryAfter
		} else if failedSeverity == worstSeverity && failed.RetryAfter > worstWait {
			worstWait = failed.RetryAfter
		}
		if causeDecision(failed.Cause) == QueueRetry {
			if !hasTransient {
				transient = failed.Cause
				transientWait = failed.RetryAfter
				hasTransient = true
			} else {
				retryableSeverity := causeSeverity(transient)
				if failedSeverity > retryableSeverity {
					transient = failed.Cause
					transientWait = failed.RetryAfter
				} else if failedSeverity == retryableSeverity && failed.RetryAfter > transientWait {
					transientWait = failed.RetryAfter
				}
			}
		}
		logger.Error("notify: fanout: a channel failed",
			"error", fmt.Errorf("notify: %T", err), "cause", classOf(failed.Cause))
	}

	if delivered > 0 {
		return attempts, nil
	}
	if enabled == 0 {
		return attempts, fanoutErr{err: fmt.Errorf("notify: fanout: every channel is disabled: %w", ErrChannelDisabled)}
	}

	cause, retryAfter := worst, worstWait
	if hasTransient {
		cause, retryAfter = transient, transientWait
	}
	return attempts, &fanoutAllFailedErr{
		enabled:    enabled,
		cause:      cause,
		retryAfter: retryAfter,
	}
}
