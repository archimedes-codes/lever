package notify

import "context"

// QueueChannelResolver resolves the per-user notification channels a queued
// row should be delivered over, in addition to the deployment channels the
// Queue was constructed with.
//
// THE SEAM IS DRAWN HERE AND IN cmd/lever, and the line is deliberate:
// internal/notify owns the POLICY and the PASS, and cmd/lever owns the
// CREDENTIALS. The resolver is an interface rather than a concrete type
// because internal/notify must not import internal/store (the row shapes
// differ) or internal/notifycred (the cipher is a composition-root concern).
// cmd/lever's notifyCredentialResolver is the production implementor; tests
// hand it a fake.
//
// A resolver that returns an error is a STORE/READ failure, not a row failure:
// the queue logs the error's TYPE and routes the row through infrastructure
// recovery (a reschedule with full-jitter backoff and the fixed class
// "infrastructure") rather than parking it. Broken credentials are skipped by
// the adapter itself (it returns only the channels it could build), so the
// queue never sees them.
type QueueChannelResolver interface {
	// ChannelsForUser returns the paced channels for one user's enabled per-user
	// channels, in a fixed order. Each PacedChannel carries its opaque non-secret
	// pacing key ("user:<channel>:<instance_id>"). An empty slice means the user
	// has no usable per-user channels; that is normal, not an error.
	ChannelsForUser(ctx context.Context, userID string) ([]PacedChannel, error)
}
