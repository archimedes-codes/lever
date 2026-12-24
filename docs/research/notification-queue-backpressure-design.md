---
status: current
last-verified: 2026-12-23
verified-by: local code grounding across internal/notify, internal/store, and cmd/lever + explicit owner approval on 2026-12-23
task: tsk_1c4d6f72-6d40-4faa-8a17-dce4a7950840
---

# Notification queue backpressure and provider retry scheduling (approved design)

**Settled question:** how should provider retry scheduling and backpressure work so a long provider wait does not block unrelated rows, while credential identity, fan-out behavior, restart/multi-process safety, clock authority, `Retry-After` bounds, deferral classification, leases, and duplicate semantics remain explicit and safe?

**Approval and provenance:** Grounded against the codebase and `docs/research/notification-queue-backpressure-evidence.md`. On 2026-12-23 the owner approved the recommended architecture (**durable Postgres provider pacing with whole-row deferral + nonblocking provider retries**) and **strict `Retry-After` floor with overflow/malformed guards**, resolving all six blockers recorded on card `tsk_1c4d6f72-6d40-4faa-8a17-dce4a7950840` (#41).

**Topic slug for planning:** `notification-queue-backpressure`

## Settled terminology

- **Provider retry pause (removed):** the synchronous `q.pause(ctx, notBefore)` sleep in `internal/notify/queue_loop.go` after `RescheduleNotification`, which blocks the worker goroutine and all subsequent rows in a claimed batch.
- **Provider cooldown:** the earliest PostgreSQL `timestamptz` (`cooldown_until`) at which a provider pacing identity may next be used after a retryable provider failure.
- **Row scheduling:** the durable `status = 'pending'` and `not_before` state on `notification_queue` controlling when a row may next be claimed.
- **Pacing identity (`pacing_key`):** an opaque, non-secret string identifying a provider credential scope (`deployment:<channel>` or `user:<channel>:<instance_id>`). Never carries secrets, URLs, tokens, user keys, recipient addresses, or plaintext hashes.
- **Delivery gate:** the atomic, durable all-key reservation against `notification_provider_pacing` executed before `MarkSendAttempted`.
- **Whole-row deferral:** returning a claimed row to `pending` with `last_error_class = 'provider_pace'` and `locked_until = NULL` when any pacing key in its fan-out is busy or cooling down, consuming neither `send_attempts` nor `infra_attempts`.
- **Worker isolation:** separate worker pools partitioned by channel, owner, or queue. Out of scope here (tracked separately if ever needed).
- **Queue pause:** an operator-controlled barrier halting new claims across the queue. Out of scope here (tracked in follow-up card #44).

## Chosen architecture and decisions

### 1. Nonblocking provider retry scheduling

- Remove `q.pause`, `q.sleep`, and `QueueSleep` from `internal/notify`. After `RescheduleNotification` writes `status = 'pending'`, `not_before`, `last_error_class`, and `locked_until = NULL`, `deliver` returns immediately so `DrainOne` proceeds to the next claimed row in the batch.
- Shutdown drain (`cmd/lever/notify_worker_loop.go`) keeps its bounded `LEVER_SHUTDOWN_TIMEOUT` deadline for in-flight HTTP/SMTP sends and store calls, and updates its stale comments that referenced retry pauses sleeping up to `QueueBackoffCap`.
- Record this reversal of ADR 0018 decision 4 in a new ADR (`docs/decisions/0019-notification-queue-nonblocking-provider-pacing.md`), leaving ADR 0009, 0016, 0017, and 0018 as accepted history.

### 2. Durable Postgres provider pacing (`0015_notification_provider_pacing.sql`)

- Add migration `internal/store/migrations/0015_notification_provider_pacing.sql` creating `notification_provider_pacing`:
  - `pacing_key text PRIMARY KEY`
  - `cooldown_until timestamptz` (nullable; `NULL` means no active cooldown — avoids PostgreSQL 16 `-infinity` timestamp subtraction errors)
  - `reserved_until timestamptz` (nullable; `NULL` means not currently reserved)
  - `reserve_token uuid` (nullable; fence token identifying the active reservation holder)
  - `updated_at timestamptz NOT NULL DEFAULT now()`
  - Index `notification_provider_pacing_purge_idx` on `(updated_at)` for idle-row cleanup.
- **Why durable Postgres (and not in-memory):** survives process restarts and coordinates multiple `lever` processes sharing one PostgreSQL database without requiring an unenforced single-process invariant.
- **No-DB boot invariant preserved:** when `LEVER_DATABASE_URL` is unset, `*store.Disabled` is used, `buildNotifyQueue` returns `nil`, the log notifier handles synchronous sends, and `/healthz` answers normally.
- **Cutover:** rolling upgrades with mixed old/new workers are unsafe because old workers sleep locally and ignore `notification_provider_pacing` while new workers enforce durable pacing and pass `delay` intervals to `RescheduleNotification`/`RescheduleInfrastructure`. Document the stopped-writer cutover for migration `0015` in `docs/deployment.md`.

### 3. Pacing identity (`PacedChannel` seam)

- Keep `Notifier.Send(ctx, msg) error` unchanged so synchronous senders and channel implementations stay clean.
- Add `PacedChannel{Key string, Notifier Notifier}` in `internal/notify`.
- Canonical non-secret keys:
  - Deployment channels: `"deployment:email"`, `"deployment:discord"`, `"deployment:slack"`, `"deployment:pushover"` (built by `ChannelConfig.PacedChannels(logger)` / `ChannelPacedChannels(cfg, logger)` in fixed order: email, discord, slack, pushover).
  - Per-user channels: `"user:<channel>:<instance_id>"` (e.g., `"user:discord:<uuid>"`), where `<instance_id>` is `store.NotificationCredentialRow.InstanceID` from ADR 0017 (random UUID, stable across updates and re-wrap, fresh on delete+recreate).
- Update `QueueChannelResolver.ChannelsForUser(ctx, userID)` to return `([]PacedChannel, error)`.
- **Explicit residual scope limits:**
  - Two distinct users who independently store the same webhook URL or Pushover token receive distinct `instance_id`s and are not cross-coordinated; plaintext secret hashing is rejected because it creates a secret-derived verifier and rotation surface.
  - Synchronous non-queue sends (no-DB fallback, operator probes) bypass the queue pacing table.

### 4. Fan-out fidelity and whole-row deferral

- Preserve ADR 0016 combined fan-out (deployment channels followed by per-user channels, every enabled channel attempted, any single acceptance completes the row, no per-channel durable retry state).
- Add an internal structured execution path (`sendPaced` in `internal/notify/fanout_paced.go`) that runs the exact same sequential fan-out semantics as `Fanout.Send` while returning per-key `channelAttempt` records alongside the aggregate `error`.
- **Whole-row deferral:** before `MarkSendAttempted`, reserve ALL pacing keys in the resolved combined fan-out as one atomic unit. If any key is reserved or cooling down, reschedule the whole row with `last_error_class = "provider_pace"` and the database-computed remaining wait, consuming neither `send_attempts` nor `infra_attempts`, and move on to the next claimed row.
  - **Explicit trade-off:** one cooling channel in a multi-channel row delays healthy channels in that same row until the cooldown clears. Skipping cooled channels is rejected because any-success completion on another channel would silently drop the skipped channel permanently.
- **Per-key cooldown extraction on completion/failure:**
  - Succeeded, disabled, or permanently failed channels (`CauseConfig`, `CauseValidate`, `CauseChannelDisabled`, `CauseHTTP4xx`, `CauseRedirect`) record cooldown `0` (clear reservation only).
  - Retryably failed channels (`CauseHTTP429`, `CauseHTTP5xx`, `CauseTimeout`, `CauseDNS`, `CauseRefused`, `CauseTLS`, `CauseTransport`, `CauseUnknown`):
    - If `outcome.RetryAfter > 0`: set that key's cooldown to `outcome.RetryAfter` — **even on partial success** (e.g., Discord returned `429 Retry-After: 65s` while Slack accepted) or on an exhausted 8th attempt!
    - Else if the whole row is being rescheduled (`decision == QueueRetry` and `notBefore > 0`): set that key's cooldown to `min(notBefore, QueueBackoffBase)` so a batch of rows targeting a 5xx-failing provider is paced briefly without penalizing unrelated rows with an old row's attempt-7 exponential backoff.
    - Else: cooldown `0`.
- **Compatibility with PR #21 (`1ec9962`, mixed fan-out retry classification):** `sendPaced` reuses `causeDecision` and the mixed retryable-group aggregation already shipped in `internal/notify/fanout.go` and `internal/notify/queue_policy.go` (single shared fan-out implementation with `Fanout.Send`), so a permanent 401 beside a transient 429 retries under the transient cause AND records the transient key's `RetryAfter` cooldown while releasing the permanently failed key with cooldown `0`.

### 5. Atomic reservation, fencing, and crash safety

- **Deadlock-free lock order:** `ReserveProviderPacing` deduplicates and sorts `keys` lexicographically before locking rows (`ORDER BY pacing_key FOR UPDATE`), making lock-order deadlocks impossible across concurrent workers.
- **Short transaction, zero network I/O:**
  1. `INSERT INTO notification_provider_pacing (pacing_key) SELECT unnest($1::text[]) ON CONFLICT (pacing_key) DO NOTHING`
  2. `SELECT` max positive remaining wait across `cooldown_until > now()` and `reserved_until > now()` with `WHERE pacing_key = ANY($1::text[]) ORDER BY pacing_key FOR UPDATE`
  3. If a concurrent `PurgeProviderPacing` deleted an idle row between steps 1 and 2 (`lockedCount < len(keys)`), loop back and re-run steps 1–2 inside the same transaction (bounded, e.g., up to 2 retries) until all `len(keys)` rows are locked.
  4. If any key has remaining wait `> 0`: roll back without modifying any row and return `(token: "", wait: ceil(maxWaitSeconds), acquired: false, err: nil)` (clamping `maxWaitSeconds` defensively against `int64` overflow).
  5. Otherwise: `UPDATE` all keys in one statement with a single `gen_random_uuid()` `reserve_token` and `reserved_until = now() + $2::interval` (`QueueLease`), verify `acquiredCount == len(keys)`, commit, and return `(token, 0, true, nil)`.
- **Pre-send failure cleanup:** if `MarkSendAttempted` returns `(false, nil)` (claim lost) or `(false, err)` (store error) after reservation succeeded, immediately release the reservation with zero cooldowns so the keys are not held for `QueueLease`.
- **Post-send outcome ordering & fenced release:**
  1. Write the row outcome (`CompleteNotification`, `ParkNotification`, or `RescheduleNotification`) FIRST while the reservation token still holds `reserved_until > now()` against concurrent workers.
  2. Immediately call `ReleaseProviderPacing(ctx, token, cooldowns)` using `context.WithoutCancel(ctx)` bounded by `QueueHTTPTimeout` so a shutdown cancellation does not strand reservations.
  3. Each key update is fenced by `WHERE pacing_key = $1 AND reserve_token = $2::uuid`, clears `reserved_until = NULL, reserve_token = NULL`, and monotonically advances `cooldown_until` (`cooldown_until < now() + $3::interval`). A stale token after lease expiry is a zero-row no-op.
  4. A `ReleaseProviderPacing` error is logged by `%T` only and NEVER turns an accepted send into a retry or alters the row outcome; `reserved_until` expiry is crash recovery.
  5. Crash expiry of `reserved_until` can never bypass a future `cooldown_until`, because `ReserveProviderPacing` checks both columns independently.
- **Idle pacing row purge:** `PurgeProviderPacing(ctx, retention)` deletes rows where `updated_at < now() - $1::interval` AND `(cooldown_until IS NULL OR cooldown_until <= now())` AND `(reserved_until IS NULL OR reserved_until <= now())`, invoked after `PurgeNotifications` in `DrainOne` so deleted credentials do not accumulate unbounded rows.

### 6. Server-authoritative clock, strict `Retry-After` floor with overflow guard, and claim predicate

- **PostgreSQL `now()` authority:** change `RescheduleNotification` and `RescheduleInfrastructure` to take `delay time.Duration` instead of `notBefore time.Time`, writing `not_before = now() + GREATEST($n::interval, interval '0')`. Application-to-database clock skew can never place a durable wait in the past.
- **Strict `Retry-After` floor + overflow/malformed guard:**
  - `QueueNext` keeps `maxDuration(fullJitter(QueueBackoffBase, attempt), out.RetryAfter)` with NO early-retry safety cap.
  - Guard `parseRetryAfterSeconds` (`internal/notify/queue_classify.go`) and `verdict429` (`internal/notify/httpclassify.go`) against malformed inputs (`<= 0`, `NaN`, `-Inf`) returning `0` and against `int64` / `float64` overflow (`+Inf`, `seconds > 31536000`, `when.Sub(now) > 365*24h`, huge JSON floats like `1e20`) clamping at `maxRetryAfterDuration = 365 * 24 * time.Hour` instead of wrapping to negative or zero durations.
- **Expired-lease claim predicate guard:** update `claimNotificationsSQL` so the expired-lease arm also requires `not_before <= now()`:
  ```sql
  WHERE (status = 'pending' AND not_before <= now())
     OR (status = 'sending' AND not_before <= now() AND locked_until IS NOT NULL AND locked_until < now())
  ```
- **Fixed nonterminal deferral class:** `QueueClassProviderPace = "provider_pace"`. Not a new `Cause` enum value, never parked, never increments `send_attempts` or `infra_attempts`, carries zero secrets.

## Rejected alternatives

- **Keep worker-blocking `q.pause`:** causes head-of-line blocking across unrelated rows and consumes shutdown drain budget.
- **Remove `q.pause` alone (no pacing):** allows the next row in the batch or another process to immediately hit a rate-limited provider during `Retry-After`.
- **In-memory pacing only:** lost on process restart and cannot coordinate multiple `lever` processes without an unenforced single-process invariant.
- **Skip cooled channels / per-destination retry rows:** skipping cooled channels silently drops them on partial success; durable per-destination retry state reverses ADR 0016's row-level any-success contract.
- **Plaintext credential hashing for cross-user deduplication:** introduces a secret-derived verifier and rotation surface.
- **Early-retry safety ceiling on `Retry-After`:** contradicts honoring `Retry-After` as a strict floor; overflow guards alone prevent wraparound and absurd multi-year values without early retries on valid waits.
- **Worker pools per channel/owner & operator pause/resume:** deferred to separate cards (#44, #45).

## Out of scope

- Operator queue pause/resume control and key-compromise runbook changes (follow-up card #44).
- Multi-process worker pool topology / partitioning (follow-up card #45).
- Synchronous HTTP fallback or operator probe pacing.
- Cross-user coordination when two users independently configure identical secrets.

## Next step

Produce the grounded Specify spec + implementation plan for `notification-queue-backpressure` covering migration `0015`, PostgreSQL clock + claim guard, `store_notify_pacing.go`, `PacedChannel` / `sendPaced` / `QueuePacer`, nonblocking `deliver` + overflow guards, `cmd/lever` wiring, ADR 0019 + `docs/deployment.md`, and full unit + real-Postgres integration verification.
