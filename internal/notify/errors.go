// Package notify — the ONE sentinel a channel returns that this package's own
// callers branch on, and the reason it lives in a file of its own rather than beside
// the Notifier interface.
//
// THERE WAS A SECOND ONE AND IT IS GONE. ErrPermanent was exported with a doc
// describing a verdict no code produced: `grep -rn ErrPermanent` outside this package
// and its tests returns nothing, no channel returned it, and classifySentinel's arm
// for it was unreachable — so it was a sentinel no caller could ever receive, wearing
// a doc that described behaviour the tree does not have. A permanent verdict is
// already expressible and already produced: a channel's HTTP status is classified by
// classifyTransport into CauseHTTP4xx, which QueueNext rule 6 parks, and Pushover's
// and Discord's body verdicts carry CauseHTTP4xx for the same reason. Removing the
// sentinel removes the dead arm with it rather than leaving a reader to work out why
// nothing emits it.
//
// WHY A FILE OF THEIR OWN. ARCHITECTURE.md's four-step procedure for adding a
// channel (:247-259) names four files: the interface (notifier.go), the new
// channel's own file, cmd/lever's buildNotifier, and the mirrored test file. Two
// sentinels a channel author must return are not part of that list, and the third
// one — ErrNotConfigured — is deliberately NOT here: it stays in notifier.go,
// because ARCHITECTURE.md:252-253 tells a channel author to "return
// ErrNotConfigured when the settings are missing", and moving the sentinel into a
// file the procedure does not name would make that instruction point somewhere a
// reader will not look. So the file holds TWO sentinels while the classifier in
// httpclassify.go maps THREE, the third being notifier.go's.
//
// WHY ErrChannelDisabled IS NOT ErrNotConfigured. Before a fan-out there was one
// answer to "why did nothing get delivered", so one sentinel was enough. With a
// fan-out the two answers differ and a caller has to tell them apart:
// ErrNotConfigured is "this notifier cannot deliver anything", which parks a
// queued row on attempt 1 (queue_policy.go's CauseConfig); ErrChannelDisabled is "this
// ONE channel is off", which is skipped so the other channels can still answer.
// Collapsing them would mean a deployment with Discord configured and Slack not
// parks every Slack-kind notification instead of sending the Discord one.
//
// ARCHITECTURE.md:252-253 says "return ErrNotConfigured when the settings are
// missing", which does not carry ErrChannelDisabled; that line predates the
// fan-out and a later card corrects it. This file is the half of the correction
// that is code.
package notify

import "errors"

// ErrChannelDisabled means the channel is not configured, so a fan-out skips it
// rather than failing the send.
//
// It is DISTINCT from ErrNotConfigured on purpose — see the file's doc for the
// two answers and why a fan-out needs them apart. The channel constructors
// (NewDiscord, NewSlack, NewPushover) return THIS for an empty credential, not
// ErrNotConfigured, and classifySentinel maps it onto CauseChannelDisabled, which
// QueueNext rule 3 parks on attempt 1.
var ErrChannelDisabled = errors.New("notify: channel disabled")
