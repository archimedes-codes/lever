---
status: accepted
date: 2026-12-24
amended: 0018-notification-queue-recovery-accounting.md
superseded-by:
---

# Notification queue uses nonblocking retries, durable PostgreSQL provider pacing, and multi-process safe draining

**Scope and relationship to earlier records.** This ADR amends ADR 0018 decision 4 ("Provider retry
pause behavior is unchanged: the worker still pauses inside `deliver`") while leaving ADRs 0009,
0016, 0017, and 0018 intact as accepted history. It resolves cards #41, #43, and #45: nonblocking
provider retry scheduling, durable cross-process provider pacing, server-authoritative delay
scheduling, strict `Retry-After` overflow guards, and the supported multi-process worker topology.

## Decisions

### 1. Nonblocking provider retry scheduling

`q.pause`, `q.sleep`, and `notify.QueueSleep` are removed from `internal/notify`. After
`RescheduleNotification` returns a row to `pending` with its `not_before` delay and
`last_error_class`, `deliver` returns immediately so `DrainOne` proceeds to the next claimed row in
the batch. A long `Retry-After` on one user's provider (for example, Discord's 65 s) never blocks
unrelated rows or consumes shutdown drain budget.

### 2. Durable PostgreSQL provider pacing (`0015_notification_provider_pacing.sql`)

Migration `0015_notification_provider_pacing.sql` adds `notification_provider_pacing` keyed by an
opaque, non-secret `pacing_key text PRIMARY KEY`, with nullable `cooldown_until timestamptz`,
nullable `reserved_until timestamptz`, nullable `reserve_token uuid`, and `updated_at timestamptz`
indexed for idle-row cleanup (`notification_provider_pacing_purge_idx`).

- **Why durable PostgreSQL rather than in-memory:** cooldowns and in-flight reservations survive
  process restarts and coordinate multiple `lever` processes draining `notification_queue`
  concurrently without requiring an unenforced single-process invariant.
- **No-DB boot invariant preserved:** when `LEVER_DATABASE_URL` is unset, `*store.Disabled` is
  used, `buildNotifyQueue` returns `nil`, the log notifier handles synchronous sends, and
  `/healthz` answers normally.
- **Deadlock-free atomic reservation:** `ReserveProviderPacing` deduplicates and sorts `keys`
  lexicographically before locking with `ORDER BY pacing_key FOR UPDATE`. If any key has remaining
  `cooldown_until > now()` or `reserved_until > now()`, the short transaction rolls back without
  modifying any row and returns `(acquired: false, wait: ceil(maxWaitSeconds))`. Otherwise it
  writes a single `gen_random_uuid()` `reserve_token` and `reserved_until = now() + $2::interval`
  across all keys and commits before any network send.
- **Pre-send and post-send fencing:** if `MarkSendAttempted` fails or reports a lost claim after
  reservation succeeded, `deliver` immediately releases the reservation with zero cooldowns. After
  a send, `deliver` writes the row outcome (`CompleteNotification`, `ParkNotification`, or
  `RescheduleNotification`) FIRST while the reservation holds, then calls `ReleaseProviderPacing`
  under `context.WithoutCancel(ctx)` bounded by `QueueHTTPTimeout`. Release updates are fenced by
  `reserve_token` and monotonically advance `cooldown_until`; a stale token after lease expiry is a
  zero-row no-op, and a release error is logged by `%T` only and never alters the row outcome.
- **Idle-row purge:** `DrainOne` invokes `PurgeProviderPacing(ctx, QueueDeadLetterRetention)` after
  `PurgeNotifications`, deleting only rows whose `updated_at` is older than retention AND whose
  `cooldown_until` and `reserved_until` are null or elapsed.

### 3. Canonical non-secret pacing identity (`PacedChannel`)

`Notifier.Send(ctx, msg) error` is unchanged. `notify.PacedChannel{Key, Notifier}` pairs each
queued channel with its canonical non-secret key:

- Deployment channels (`ChannelConfig.PacedChannels`): `"deployment:email"`, `"deployment:discord"`,
  `"deployment:slack"`, `"deployment:pushover"` in fixed order.
- Per-user channels (`QueueChannelResolver.ChannelsForUser`): `"user:<channel>:<instance_id>"`,
  reusing ADR 0017's random `notification_credentials.instance_id` (stable across updates and
  re-wrap, fresh across delete+recreate).

No webhook URL, token, user key, recipient address, or plaintext hash ever enters `pacing_key`.

**Explicit residual limits:**
- Two distinct users who independently store the same webhook URL or Pushover token receive
  distinct `instance_id`s and are not cross-coordinated (plaintext hashing is rejected to avoid
  creating a secret-derived verifier).
- Synchronous non-queue sends (no-DB fallback and `POST /v1/notifications/test`) bypass queue
  pacing.

### 4. Whole-row deferral and per-key cooldown extraction

Before `MarkSendAttempted`, `deliver` reserves all pacing keys in the combined fan-out as one
atomic unit. If any key is reserved or cooling down, the whole row is rescheduled with fixed
nonterminal class `QueueClassProviderPace = "provider_pace"` and the database-computed wait,
consuming neither `send_attempts` nor `infra_attempts`. Skipping cooled channels is rejected
because ADR 0016's any-success completion on a sibling channel would permanently drop the skipped
channel.

`sendPaced` (`internal/notify/fanout_paced.go`) is the single shared fan-out implementation (both
`Fanout.Send` and `deliver` run through it), preserving ADR 0016's any-success contract and ADR
0018's mixed-fanout retry classification while returning per-key outcomes:

- Succeeded, disabled, or permanently failed channels record cooldown `0`.
- Retryably failed channels carrying `RetryAfter > 0` record that exact `RetryAfter` — even on
  partial success or an exhausted final attempt.
- Retryably failed channels without `RetryAfter` record `min(rowDelay, QueueBackoffBase)` when the
  row itself is rescheduled (`QueueRetry`), pacing subsequent rows for that failing provider
  without penalizing unrelated rows with an attempt-7 exponential backoff.

### 5. Server-authoritative clock, claim predicate guard, and `Retry-After` overflow bounds

- `RescheduleNotification` and `RescheduleInfrastructure` take `delay time.Duration` and compute
  `not_before = now() + GREATEST($n::interval, interval '0')` in PostgreSQL so application-to-DB
  clock skew cannot schedule a durable wait in the past.
- `claimNotificationsSQL`'s expired-lease arm also requires `not_before <= now()`.
- `QueueNext` continues to honor `Retry-After` as a strict floor with no early-retry cap;
  `parseRetryAfterSeconds` and `verdict429` reject negative/`NaN`/`-Inf` values as `0` and clamp
  overflows/`+Inf`/multi-year values at `maxRetryAfterDuration = 365 * 24 * time.Hour`.

### 6. Multi-process notification worker topology (card #45)

Multiple `lever` processes sharing one PostgreSQL database **are supported** for notification queue
delivery and provider pacing:

- `ClaimNotifications` distributes due and expired-lease rows with `FOR UPDATE SKIP LOCKED` and
  fences every outcome write on `status = 'sending' AND attempts = $n`.
- `notification_provider_pacing` coordinates per-provider reservations and cooldowns durably across
  all processes.
- `notification_queue_control` (ADR 0020) pauses and resumes claims atomically across all
  processes.

Multi-process safety for notification delivery does **not** make in-memory subsystems cluster-wide:
rate-limit buckets (`internal/ratelimit`), control presence leases (`internal/presence`), and
open control streams (`server.ControlStreams`) remain per-process (documented explicitly in
`docs/deployment.md`).

## Consequences

- Unrelated notification rows are no longer head-of-line blocked by one provider's `Retry-After`.
- Provider cooldowns survive restarts and coordinate multiple workers against one database.
- A stopped-writer maintenance cutover is required when applying migrations `0015` and `0016`
  because old workers ignore `notification_provider_pacing` and `notification_queue_control`
  (procedure recorded in `docs/deployment.md`).
- Direct dependency count remains at four (`chi/v5`, `pgx/v5`, `x/time`, `go-oidc/v3`).
