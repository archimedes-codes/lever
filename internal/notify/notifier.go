// Package notify is the outbound notification seam. Lever tells a human when a
// session has a question or finishes; which channel that travels over is a
// detail behind the Notifier interface.
//
// Email is the first channel. Discord, Slack and Pushover are further Notifier
// implementations — discord.go, slack.go and pushover.go, one file per channel as
// the four-step procedure in ARCHITECTURE.md asks — and Send takes a Kind because
// a push notification renders differently from an email. A queued delivery sits
// behind all of them: queue_policy.go holds the retry policy, queue_loop.go holds ONE
// delivery pass (DrainOne), and cmd/lever owns the goroutine and the tick that runs
// it — there is no loop in this package, because the one that used to be here
// (Queue.Run) had no production caller.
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
	// To is the recipient address in the current channel's terms, and the terms
	// DIFFER per channel — which is the one field a channel author has to read
	// twice. An email address for Email, a verified one resolved by the store. A
	// DISCORD CHANNEL ID and a SLACK CHANNEL ID for the two webhook channels,
	// because an incoming webhook addresses a channel rather than a person:
	// Discord's channel_id is fixed at webhook creation and Slack's URL "is
	// specific to a single user and a single channel", so per-user send is
	// impossible over either. A PUSHOVER USER KEY for Pushover, which is the only
	// one of the four that can target a human at all.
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
// use: the server calls Send from request-handling goroutines, and the queued
// delivery path calls it from the notification worker's goroutine — one worker and
// one in-flight send per channel, so a channel that is safe for the first is safe
// for the second and no channel may keep per-send state of its own.
//
// Send returns an error when delivery definitely did not happen. Two wrappers now sit
// on this interface rather than changing it, and both were added by the queue card:
// Retry re-attempts a transport failure on the synchronous path, and Queue does the
// same for the durable one — it takes a Notifier, reads a Cause off the error a channel
// returns when the error carries one (queue_classify.go's outcomeCarrier), and never infers one
// from the error's text. Fanout sits in front of both, delivering one message to every
// configured channel and succeeding if ANY of them did.
//
// THE CALLERS ARE TWO, AND THE SECOND ONE IS NEW: a request goroutine on the
// synchronous fallback path, and the notification worker's goroutine on the queued one.
// Both are covered by the concurrency requirement above, and the worker is the one that
// bounds a channel — one worker, one in-flight send per channel.
type Notifier interface {
	// Send delivers msg, honouring ctx for cancellation and deadlines.
	Send(ctx context.Context, msg Message) error
}

// ErrNotConfigured means the notifier lacks the configuration it needs to
// deliver. Callers treat it as "this channel is off", never as success: a
// silently dropped notification is worse than a failed one.
var ErrNotConfigured = errors.New("notify: not configured")
