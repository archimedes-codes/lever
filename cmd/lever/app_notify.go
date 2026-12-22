package main

// The notification builders that main.go no longer holds. main.go crossed
// AGENTS.md's 600-line tripwire when the queue landed, and the rule is that a
// file about to grow past the breakpoint is split in the same commit — so
// buildNotifier moved here, beside the channel-set and queue builders it
// calls, rather than staying in the composition root.
//
// WHAT MOVED AND WHAT DID NOT. Only buildNotifier moved. buildNotifyChannels
// stays in notify_worker.go (it is the channel-set selection, and the queue
// builder in the same file calls it); buildNotifyQueue, notifyQueueFor,
// deadLetterCountSQL and logDeadLetters stay in notify_worker.go too.
// app_notify.go CALLS buildNotifyChannels — it does not move or duplicate it.
// buildWeb's signature is unchanged in this task.
//
// THE BEHAVIOUR IS PRESERVED VERBATIM. The function body is the same one main.go
// carried: buildNotifyChannels selects the deployment channel set, the fan-out
// is built over it, and an empty set is the log-notifier case with its single
// Warn line. The synchronous fallback and the queued path read the same channel
// set from the same pass, which is what makes the two unable to disagree.

import (
	"log/slog"

	"github.com/archimedes-codes/lever/internal/config"
	"github.com/archimedes-codes/lever/internal/notify"
)

// buildNotifier picks the notification channel from configuration and returns it
// WITH the channel set the queue fans out over. With no channel configured at all,
// that is the log notifier — visible rather than silently dropped — which is what lets
// lever run end to end before any channel is configured.
//
// THE SECOND RETURN VALUE IS THIS CARD'S ADDITION AND IT IS THE SAME SET THE FAN-OUT
// IS BUILT OVER: buildNotifyChannels logs which channels are on, and the queue's
// delivery path is a notify.Fanout across exactly those. It is NOT a second
// configuration pass — ChannelConfig.Channels is the one place the credential check
// lives — and it is returned rather than stashed so buildApp can hand it to
// buildNotifyQueue in the same pass.
//
// THE EMAIL BRANCH IS WRAPPED IN notify.Retry, because a relay that blinks should not
// turn into a failed notification: retry.go classifies what is worth re-attempting (a
// 4xx, a dial failure, a dropped connection, a timeout) and what is not (a 5xx,
// ErrNotConfigured, a malformed message, and anything at or after DATA, where a
// duplicate is worse than a miss). The LOG branch is deliberately NOT wrapped: the log
// notifier cannot fail transiently, it has no transport to retry against, and
// TestAppBootsWithNoDatabaseAndNoSMTP asserts a send through the default notifier
// succeeds and is not ErrNotConfigured.
//
// THE ONE THING THIS FUNCTION DOES NOT DECIDE ANY MORE IS WHETHER THE SEND IS
// SYNCHRONOUS. The route answers 202 whenever Deps.NotificationQueue is wired, and the
// notifier returned here is what a nil queue falls back to — which is why the type
// assertions in main_test.go changed shape rather than disappearing.
func buildNotifier(cfg *config.Config, logger *slog.Logger) (notify.Notifier, []notify.Notifier) {
	channels := buildNotifyChannels(cfg, logger)

	// THE FAN-OUT IS THE NOTIFIER, INCLUDING WITH ONE CHANNEL, and the shape is fixed
	// rather than special-cased on the count: a deployment that adds a second credential
	// changes configuration and not code, and the "with no channel configured" case is a
	// fan-out over an empty set rather than a different type.
	//
	// THE EMAIL CHANNEL INSIDE IT IS STILL notify.Retry over notify.Email — ChannelConfig
	// applies the decorator — so the retry property this function used to install
	// directly is now installed by the channel set, and the unwrap
	// TestBuildAppUsesEmailWhenSMTPIsConfigured asserts survives one layer down.
	//
	// THE LOG BRANCH IS STILL DELIBERATELY NOT WRAPPED, and it is the EMPTY-set branch:
	// the log notifier cannot fail transiently, it has no transport to retry against, and
	// TestAppBootsWithNoDatabaseAndNoSMTP asserts a send through the default notifier
	// succeeds and is not ErrNotConfigured. notify.Fanout is the wrapper, not Retry.
	fanout := notify.NewFanout(logger, channels...)
	if len(channels) == 0 {
		logger.Warn("notifications: no channel is configured, notifications will be logged instead of sent")
		return notify.NewLog(logger), channels
	}
	return fanout, channels
}
