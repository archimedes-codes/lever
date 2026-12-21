package notify

import (
	"context"
	"log/slog"
)

// Log is a Notifier that writes the message to the application log instead of
// delivering it anywhere. It is the default notifier, which is what lets lever
// run end to end with no SMTP configured: notifications are visible in the
// log rather than silently dropped or silently "sent".
type Log struct {
	logger *slog.Logger
}

// NewLog returns a log-backed notifier. A nil logger falls back to
// slog.Default, so callers can pass whatever they have.
func NewLog(logger *slog.Logger) *Log {
	if logger == nil {
		logger = slog.Default()
	}
	return &Log{logger: logger}
}

// Send logs msg at info level. It validates first so the log stays honest
// about what was actually notified, and returns the validation error.
//
// The recipient is NEVER logged: the log notifier is the default on a
// deployment with no SMTP, and its records go to the application log, which
// ADR 0008 extends to PII — no user's address in any log line. The Body is
// logged because the point of the dev notifier is to let a developer read the
// notification; a deployment that must not log bodies should configure the
// email channel instead.
func (l *Log) Send(_ context.Context, msg Message) error {
	if err := msg.Validate(); err != nil {
		return err
	}

	l.logger.Info("notify",
		"kind", string(msg.Kind),
		"subject", msg.Subject,
		"body", msg.Body,
	)
	return nil
}
