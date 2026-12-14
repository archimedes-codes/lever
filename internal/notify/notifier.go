// Package notify is the outbound notification seam. Lever tells a human when a
// session has a question or finishes; which channel that travels over is a
// detail behind the Notifier interface.
//
// Email is the first channel. Discord, Slack and Pushover will arrive as
// further Notifier implementations, which is the only reason Send takes a
// Kind: a push notification renders differently from an email.
package notify

import (
	"context"
	"errors"
	"fmt"
)

// Kind identifies which event a notification reports. The set is deliberately
// small: these are the two moments in an Archimedes session that warrant
// interrupting a human.
type Kind string

// The notification kinds lever emits.
const (
	// KindQuestion means a session is blocked waiting for a human answer.
	KindQuestion Kind = "question"
	// KindFinished means a session completed its work.
	KindFinished Kind = "finished"
)

// Valid reports whether k is one of the kinds lever emits.
func (k Kind) Valid() bool {
	switch k {
	case KindQuestion, KindFinished:
		return true
	default:
		return false
	}
}

// Message is a channel-neutral notification. Channel implementations map
// these fields onto whatever their transport offers; anything channel
// specific belongs in that implementation, not here.
type Message struct {
	// To is the recipient address in the current channel's terms — an email
	// address today, a channel or device id for later channels.
	To string
	// Subject is a one-line summary. Optional on channels without a subject
	// line, where the implementation may truncate or ignore it.
	Subject string
	// Body is the full message.
	Body string
	// Kind is the event being reported.
	Kind Kind
}

// Validate reports whether the message carries the minimum every channel
// needs. It runs before any transport work so a malformed message fails the
// same way regardless of configuration.
func (m Message) Validate() error {
	if m.To == "" {
		return fmt.Errorf("notify: message To is required")
	}
	if m.Subject == "" {
		return fmt.Errorf("notify: message Subject is required")
	}
	if m.Body == "" {
		return fmt.Errorf("notify: message Body is required")
	}
	if !m.Kind.Valid() {
		return fmt.Errorf("notify: message Kind %q is not a known kind", m.Kind)
	}
	return nil
}

// Notifier delivers a Message. Implementations must be safe for concurrent
// use: the server calls Send from request-handling goroutines.
//
// Send returns an error when delivery definitely did not happen. A later card
// that adds retries or a queue will wrap this interface rather than change it —
// which is exactly what Retry does, and why Email.Send carries a deadline and a
// protocol rather than a policy.
type Notifier interface {
	// Send delivers msg, honouring ctx for cancellation and deadlines.
	Send(ctx context.Context, msg Message) error
}

// ErrNotConfigured means the notifier lacks the configuration it needs to
// deliver. Callers treat it as "this channel is off", never as success: a
// silently dropped notification is worse than a failed one.
var ErrNotConfigured = errors.New("notify: not configured")
