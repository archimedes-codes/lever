---
status: current
last-verified: 2026-12-23
verified-by: local code research — 5 parallel angles; official PostgreSQL/RFC and queue-system documentation, 2026-12-23
task: tsk_1c4d6f72-6d40-4faa-8a17-dce4a7950840
---

# Notification queue backpressure: evidence for the architecture decision

**Settled question:** how should provider retry scheduling and backpressure work so a long provider wait does not block unrelated rows, while credential identity, fan-out behavior, restart/multi-process behavior, timing, classification, leases, and duplicate semantics remain explicit?

This is an evidence report, not an approved design or implementation plan. It supersedes no earlier report. At the time this report was written, `docs/research/notification-queue-backpressure-design.md` was `status: proposed`; the owner subsequently approved the design on 2026-12-23 (`status: current`), as noted in the resolution section below.

## Executive summary

Removing the worker sleep after `RescheduleNotification` is a small, coherent change, but it does **not** enforce a provider cooldown. A later row can immediately use the same provider credential. The current fan-out also hides per-channel failures when another channel accepts, and returns only one aggregate cause/wait when all channels fail. Therefore a correct provider-pacing gate needs structured per-channel attempt outcomes without changing row-level any-success completion.

There are three coherent scopes:

1. **Durable Postgres provider pacing with whole-row deferral** — the only option that covers restart and multiple processes sharing one database. It preserves the combined fan-out when a row runs, but can delay otherwise healthy channels in that same row. It requires structured fan-out outcomes, non-secret pacing identities, atomic all-key reservations, and a new migration.
2. **Enforced single-process/single-worker pacing with in-memory state** — smaller, but cannot survive restart or coordinate another process. A comment or systemd unit alone is not enforcement, and synchronous notifier calls are outside a queue-only gate.
3. **Nonblocking row scheduling only** — smallest and directly fixes the reported head-of-line blocking, but explicitly does not provide provider-wide backpressure or guarantee the provider's requested wait across rows.

Whole-row deferral is the best fit with the current combined-fan-out/any-success contract. Skipping only cooled channels can permanently omit a channel when another channel accepts; durable per-destination delivery state would be a much larger contract reversal.

## Findings

### 1. Fan-out and deferral semantics

- `DrainOne` processes a claimed batch sequentially, and the provider-retry arm currently reschedules and then sleeps: `internal/notify/queue_loop.go:193-245,424-440`.
- `RescheduleNotification` already writes `pending`, `not_before`, and `locked_until=NULL` under the claim fence: `internal/store/store_notify_queue.go:246-253`. Infrastructure recovery already uses nonblocking scheduling: `internal/notify/queue_loop.go:459-492`.
- `Fanout.Send` calls every enabled channel sequentially and returns success when any channel accepts: `internal/notify/fanout.go:144-190`. ADR 0016 requires this combined fan-out and says failed channels are not independently retried: `docs/decisions/0016-notification-credentials-and-queued-routing.md:39-45`.
- On partial success, the current API returns `nil`; failed channels and their waits are only logged. On all failure, it returns one aggregate cause and one wait, and can discard a transient channel's wait when a permanent cause wins: `internal/notify/fanout.go:168-190,233-281`.
- Whole-row deferral before `MarkSendAttempted` preserves the fan-out whenever the row runs and consumes no provider budget. It can delay healthy channels in that row, so this trade-off must be explicit.
- Skipping only cooled channels changes the fan-out contract and can omit a cooled channel permanently if another channel accepts. Durable per-destination delivery state would additionally reverse row-level any-success semantics and require new schema, retention, and recovery behavior.

**Evidence-based recommendation:** use whole-row deferral if pacing is adopted; do not silently skip channels or add per-destination delivery rows in this change.

### 2. Pacing identity

- `Notifier` exposes only `Send`; notifiers hold secret material but no public identity: `internal/notify/notifier.go:84-107`, `internal/notify/discord.go:38-42`, `slack.go:38-42`, `pushover.go:45-50`.
- `QueueChannelResolver.ChannelsForUser` returns only `[]Notifier`: `internal/notify/queue_resolver.go:23-27`. The composition root discards `NotificationCredentialRow.InstanceID` when constructing notifiers: `cmd/lever/notify_resolver.go:83-168`.
- Per-user credential `instance_id` is random, stable across updates and re-wrap, and changes on delete+recreate: `docs/decisions/0017-notification-credential-instance-identity.md:31-55`; `internal/store/store_notification_credentials.go:89-139`.
- `version` changes on every write, including enable/disable and re-wrap, so it is not a stable pacing identity.
- Deployment channels have one environment credential per channel kind and no persistent identity. A fixed deployment/channel label is stable across restarts but does not distinguish credential replacement except through process restart.
- Two users can store the same secret under different instance IDs; nothing links those rows. A per-instance identity therefore does not provide global serialization for identical credentials shared across users. Hashing plaintext credentials was rejected because it creates a derived verifier/secret and a new rotation surface without solving the deployment identity problem.

**Evidence-based recommendation:** use an opaque, non-secret pacing key carried outside `Notifier.Send`: per-user `(channel, instance_id)` and deployment `deployment:<channel>`. Define shared identical credentials across different per-user rows as a residual limit unless a separate identity design is approved. Do not use raw secrets, sealed values, URLs, tokens, user keys, recipient addresses, or plaintext hashes as keys.

### 3. Restart, multi-process behavior, and reservation lifecycle

- The existing claim supports multiple row consumers with `FOR UPDATE SKIP LOCKED`, but that protects rows, not provider credentials: `internal/store/store_notify_queue.go:134-148`.
- One ticker goroutine exists per process: `cmd/lever/notify_worker_loop.go:153-170`. No enforced single-process/single-worker invariant was found. `lever.service` is one systemd unit, but that is not enforcement against another process sharing the database: `lever.service:102-126`.
- An in-memory cooldown disappears on restart and is per process. A queue-only gate also does not cover synchronous request/probe sends, which the `Notifier` contract permits concurrently: `internal/notify/notifier.go:86-103`.
- A durable Postgres pacing table can coordinate restarts and processes, but requires atomic all-key reservation, an owner/fence token, separate in-flight reservation expiry and provider cooldown expiry, fenced release/update, short transactions, and a stopped-writer cutover. No transaction or row lock may be held across a provider send.
- PostgreSQL documents `SKIP LOCKED` for queue-like consumers and row locks for serialization: https://www.postgresql.org/docs/current/sql-select.html#SQL-FOR-UPDATE-SHARE and https://www.postgresql.org/docs/current/explicit-locking.html . Cloud Tasks likewise separates task scheduling from queue rate limits: https://docs.cloud.google.com/tasks/docs/configuring-queues .

**Evidence-based recommendation:** if provider pacing must survive restart or work across processes, choose durable Postgres pacing; do not claim an in-memory gate provides that guarantee. If a single-process deployment is intentionally chosen instead, enforcement and restart exceptions must be explicit.

### 4. Clock, Retry-After, and deferral classification

- Claims and leases use database `now()`, while provider and infrastructure reschedules currently compute `not_before` with Go `time.Now()`: `internal/store/store_notify_queue.go:134-148,274-295`; `internal/notify/queue_loop.go:429,470-473`.
- `parseRetryAfterSeconds` has no duration-overflow guard; Discord's floating-point body wait is also uncapped: `internal/notify/queue_classify.go:120-150`; `internal/notify/httpclassify.go:332-348`.
- `QueueNext` treats `RetryAfter` as a floor over jitter and does not cap it: `internal/notify/queue_policy.go:242-289`. A cap that permits early retry contradicts an unconditional “never earlier than requested” guarantee; the design must choose one rule.
- The fixed error-class discipline is Go-side, not a database CHECK: `internal/notify/queue_policy.go:357-386`; `internal/store/migrations/0009_notification_queue.sql:355`. A gate deferral needs a new fixed nonterminal class such as `provider_pace`; it must not increment `infra_attempts` or be treated as a provider send.
- The expired-lease claim arm currently ignores `not_before`: `internal/store/store_notify_queue.go:136-137`. Normal reschedule produces `pending + locked_until=NULL`, but any design that leaves a row `sending` with a future `not_before` can be reclaimed early. The claim predicate must require `not_before <= now()` in both workable arms if that combined state is possible.

**Evidence-based recommendation:** use database time for durable scheduling and cooldown comparisons. Do not cap a provider-requested wait silently. If a safety cap is desired, it must be an explicit policy with a fixed class/metric and an explicit statement that early retry is possible. Add overflow guards for header and Discord body waits.

### 5. Lease, duplicate, and accounting safety

- `attempts` is the claim fence, `send_attempts` is the provider-send budget, and `infra_attempts` is pre-send infrastructure accounting: `docs/decisions/0018-notification-queue-recovery-accounting.md:35-82`.
- A gate deferral before `MarkSendAttempted` must leave `send_attempts` and `infra_attempts` unchanged. A crash after send authorization before the provider call conservatively consumes one send attempt; this existing at-least-once window must remain.
- Provider acceptance followed by a crash or ambiguous outcome can duplicate a channel send; no channel offers an idempotency key: `docs/decisions/0009-notification-queue-and-deployment-scoped-channels.md:34-65`.
- Reservation release/update failure after a provider response cannot safely turn the row into a new send. It should be logged by type only and leave the existing row outcome intact; reservation expiry provides recovery. Pacing must not become a reason to resend an accepted notification.

### 6. Required safety coverage

At minimum, the eventual plan must prove:

- a long provider wait does not sleep the worker or block an unrelated credential's row;
- a same-scope row is deferred before send authorization and consumes no provider or infrastructure budget;
- partial fan-out success still completes the row while retryable failed channels receive the correct cooldown;
- all-failed outcomes preserve current row classification while retaining per-channel cooldown information internally;
- concurrent processes cannot both reserve the same pacing identity;
- reservation release/update is fenced and crash expiry cannot bypass a future cooldown;
- a `sending` row with expired lease and future `not_before` is not claimed early;
- application/Postgres clock skew cannot make a durable wait land in the past;
- oversized and malformed `Retry-After` values cannot overflow or produce immediate sends;
- no credential, recipient, sealed value, or raw error text enters pacing keys, logs, classes, or metrics;
- restart and multiple processes behave according to the chosen topology, and no-DB boot remains healthy.

## Evidence and credibility

Primary local evidence is the current Go implementation, migrations, ADRs 0009/0016/0017/0018, and existing unit/integration tests. These are direct observations with file:line citations above. External sources are official PostgreSQL, RFC, and cloud queue documentation; they support general mechanisms, not lever-specific behavior. No runtime tests were executed during this research.

## Unresolved contradictions and dated resolutions

**Resolved 2026-12-24 — Retry-After safety cap.** The historical evidence below records that the
proposed design simultaneously said a wait must never be earlier than requested and permitted a
safety cap allowing early retry. That question is no longer open: the approved design and ADR 0019
decision 8 choose a strict `Retry-After` floor with malformed and overflow guards, and no
early-retry safety cap. The citations above are preserved as the evidence at the time of research.

- **Historical position, resolved above:** the proposed design simultaneously said a wait must never
  be earlier than requested and permits a safety cap that allows early retry. One rule must win.
- Whole-row deferral preserves the fan-out when it runs but can delay healthy channels in that row. This is a semantic trade-off, not a contradiction to hide.
- Per-instance identity does not coordinate identical credentials stored under different per-user rows. The design must either accept this residual scope or choose a different identity model.
- ADR 0018 decision 4 preserved provider worker pauses when this report was written; ADR 0019
  decision 1 superseded that scoped decision on 2026-12-23 and made provider retries nonblocking.

## Gaps and next step

The design choice is no longer open: the approved design and ADR 0019 select durable Postgres
pacing with nonblocking provider retries. The remaining work is implementation verification, not
selecting among the scopes considered above.
