---
status: current
last-verified: 2026-12-22
verified-by: local code research — 3 parallel angles, PR #13 review commit d0ad8e1 and current head d2cfc044 comparison, 2026-12-22
task: tsk_266032ac-93ef-4add-bfc4-1f98ab69e7a0
---

# Notification queue recovery for per-user credential resolver failures

**The settled question:** how should per-user credential resolver/store infrastructure failures affect queue attempt accounting, deployment-channel fallback, and terminal handling so that repeated lease reclamation cannot exhaust the provider send-attempt budget or lose an accepted notification before any provider attempt?

**Evidence scope:** PR #13 was reviewed at `d0ad8e1`. Its current head is `d2cfc0448e52e926a9ebcb7b298381247316723a`; the queue, fan-out, resolver, and relevant ADR behavior inspected here is unchanged between those commits. Citations below are commit-qualified so they remain reproducible after PR #13 changes. This is a research report, not an approved implementation design.

## Executive summary

The reported failure is real. `notification_queue.attempts` is incremented by every claim, including reclamation of a `sending` row whose lease expired. A per-user resolver/store error returns before any provider send, and the row remains `sending`; its next claim increments `attempts` again. Once the post-claim value exceeds the queue maximum, `DrainOne` parks it as `attempts_exhausted` before address or credential resolution and before any channel call. Thus a credential-store outage can consume the entire budget without one provider attempt (`d0ad8e1:internal/store/store_notify_queue.go:131-145`; `d0ad8e1:internal/notify/queue_loop.go:215-228,299-305`).

The recommended direction for the follow-up design is to **decouple provider-send accounting from claim/fence accounting**:

1. Keep the existing claim counter as the claim-generation/fencing mechanism unless the design explicitly replaces it with an equivalent generation token.
2. Add a separate durable **send-attempt** count, incremented only when a claim is known to proceed to provider fan-out.
3. Treat a confirmed pre-send resolver/store/read failure as an infrastructure retry: reschedule with bounded backoff, do not increment send attempts, and never park solely because infrastructure retries accumulated.
4. Give infrastructure retries their own finite bound or retention/age policy so a permanent outage cannot leave a nonterminal row claimable forever. The exact bound and resulting operator-visible terminal state are design decisions, not settled by this report.
5. Do **not** send deployment-only fallback after a resolver error. That would depart from the approved combined-fan-out/any-success contract and can either omit user channels or duplicate deployment sends on a later full retry.

Simply not incrementing `attempts` at claim time, decrementing it after resolver failure, or calling the existing reschedule method is not sufficient: the claim counter currently fences stale worker outcomes, and existing reschedule does not prevent the next claim from incrementing it.

## Findings

### 1. The claim counter, not provider outcome accounting, drives the reported loss

The claim selects both due `pending` rows and expired `sending` rows and executes `attempts = q.attempts + 1` unconditionally (`d0ad8e1:internal/store/store_notify_queue.go:131-145`). Its own contract says a reclaimed row gets no free attempt and that the counter is a property of claims (`d0ad8e1:internal/store/store_notify_queue.go:93-97,173-179`). `NotificationRow.Attempts` is likewise the post-claim count (`d0ad8e1:internal/store/store_notify_queue_rows.go:83-99`).

`DrainOne` checks `row.Attempts > q.max` immediately after claiming and parks with `attempts_exhausted` before `deliver` performs resolution or sending (`d0ad8e1:internal/notify/queue_loop.go:191-228`). A row exactly at the cap is not parked there; it receives one final delivery opportunity (`d0ad8e1:internal/notify/queue_loop.go:215-223`).

The resolver-error path logs the error type and returns without completion, parking, rescheduling, lease refresh, or provider send (`d0ad8e1:internal/notify/queue_loop.go:292-305`). The existing unit test explicitly pins those outcomes and the secret-free log (`d0ad8e1:internal/notify/queue_loop_delivery_test.go:175-206`). Because the row remains `sending`, lease reclamation takes the claim's second arm and increments `attempts` again (`d0ad8e1:internal/store/store_notify_queue.go:80-97,131-145`). Repeated resolver failures can therefore produce a ninth claim with `max=8`, which parks before any send.

The store schema has only `attempts`, `max_attempts`, status, schedule, lease, error class, and timestamps; it has no independent send counter, claim generation, or infrastructure counter (`d0ad8e1:internal/store/migrations/0009_notification_queue.sql:347-374`).

### 2. The claim counter is also a correctness fence, not merely a budget

Completion, reschedule, park, and lease refresh all require `status = 'sending' AND attempts = <claimed value>` (`d0ad8e1:internal/store/store_notify_queue_rows.go:145-158,181-192`; `d0ad8e1:internal/store/store_notify_queue.go:234-274`). If worker A's lease expires, worker B reclaims the row and increments the count, A's late outcome becomes a no-op rather than clobbering B's claim.

Therefore “do not increment `attempts`” or “decrement it when resolution fails” is not a safe local fix:

- A claim that does not change `attempts` can reuse the same fence value across claims.
- Decrementing after a pre-send error makes the accounting dependent on a best-effort database write that may itself fail during the outage.
- Existing integration tests intentionally pin reclamation at `attempts=2` and describe the consumed claim as the cost of at-least-once recovery (`d0ad8e1:internal/store/store_notify_queue_integration_test.go:680-714`; `d0ad8e1:internal/store/store_notify_queue_retry_test.go:53-56,147-168`).

A correct change must either preserve the claim counter as a fence and introduce independent send accounting, or replace every fence with an equivalent claim-generation mechanism. The latter is a larger queue-state-machine change, not a resolver-only patch.

### 3. Rescheduling alone does not solve the accounting problem

`RescheduleNotification` returns the row to `pending`, sets `not_before`, records a fixed class, and clears the lease, but deliberately does not write `attempts` (`d0ad8e1:internal/store/store_notify_queue.go:147-179,242-249`). The next claim increments the same counter again. Existing integration coverage proves the cycle claim → reschedule → reclaim ends at `attempts=2` (`d0ad8e1:internal/store/store_notify_queue_retry_test.go:63-117,147-168`).

Consequently, “reschedule without consuming the send budget” is the correct desired **behavior**, but the current store operation does not implement it. It needs either:

- separate send-attempt accounting plus an independent claim fence; or
- a redesigned claim/generation scheme that distinguishes infrastructure retries from provider attempts.

A separate infrastructure counter alone is also insufficient if every claim still increments `attempts` and the cap still reads `attempts`. The cap must stop consulting the claim counter, and the infrastructure counter must be durable if it is to bound recovery across workers and restarts.

Pre-send failures have no provider side effects, so retrying them cannot duplicate a send from that claim. Post-send completion failure or worker crash remains ambiguous and must retain the approved at-least-once duplicate window (`d0ad8e1:docs/decisions/0009-notification-queue-and-deployment-scoped-channels.md:34-65`). The design must not classify every non-outcome-write failure as “definitely pre-send”: a failed completion write happens after provider acceptance.

### 4. Store/read failures must remain distinct from deterministic bad credentials

The production resolver returns immediately on `ReadNotificationCredential` error, discarding any channels already constructed (`d0ad8e1:cmd/lever/notify_resolver.go:83-98`). This implements the resolver contract that store/read failure is queue infrastructure, not a row failure (`d0ad8e1:internal/notify/queue_resolver.go:17-25`; `d0ad8e1:cmd/lever/notify_resolver.go:33-36`). ADR 0016 decision 5 repeats that rule (`d0ad8e1:docs/decisions/0016-notification-credentials-and-queued-routing.md:43-45`).

By contrast, a missing/disabled row, malformed JSON, undecryptable ciphertext, incomplete credential, or invalid pinned-host URL is logged and skipped only for that channel while the other channels continue resolving (`d0ad8e1:cmd/lever/notify_resolver.go:99-113,126-168`). ADR 0016 explicitly approves that per-channel skip (`d0ad8e1:docs/decisions/0016-notification-credentials-and-queued-routing.md:43-45`).

Global key-configuration failure needs an explicit classification decision. The resolver is disabled when the cipher is unconfigured, which supports deployment-channels-only operation (`d0ad8e1:cmd/lever/notify_resolver.go:59-71`), but the cipher distinguishes `ErrNotConfigured` from `ErrUndecryptable`; the production adapter currently skips every `buildFromRow` error rather than separating global key failure from a bad row (`d0ad8e1:cmd/lever/notify_resolver.go:102-110,128-132`; `d0ad8e1:internal/notifycred/notifycred.go:134-146,252-305`). ADR 0016 also records that key loss without re-wrap manifests as per-user channel skip, not row failure (`d0ad8e1:docs/decisions/0016-notification-credentials-and-queued-routing.md:55-59`). The follow-up design should not silently broaden the reported store/read bug into a new decrypt-policy decision without recording that choice.

### 5. Deployment-only fallback conflicts with combined any-success fan-out

When resolution succeeds, the queue builds one fan-out over deployment channels followed by resolved user channels (`d0ad8e1:internal/notify/queue_loop.go:299-315`). ADR 0016 decision 4 requires that combined fan-out and says any one acceptance completes the row; failed channels are not independently retried (`d0ad8e1:docs/decisions/0016-notification-credentials-and-queued-routing.md:39-41`). `Fanout.Send` calls every supplied channel and returns success as soon as the aggregate has at least one acceptance (`d0ad8e1:internal/notify/fanout.go:138-185`).

If resolution fails, no channel set is known to be complete. A deployment-only send therefore has three undesirable possibilities:

- a deployment acceptance completes the row while user channels were never attempted, changing the approved routing semantics;
- if the row is left for later full recovery instead, the deployment channel may be sent again and duplicate the earlier acceptance;
- adding per-channel delivery/retry state to avoid those outcomes would replace the approved any-success contract with a new durable per-channel state machine.

The evidence-supported behavior is to retain **no provider send on a known resolver error** and retry resolution later. This delays delivery during an outage but does not falsely report delivery or silently drop user channels. Deterministic broken individual credentials remain skippable under ADR 0016.

### 6. Dead-letter, retention, and operator-inspection constraints remain applicable

Only terminal `sent` and `dead` rows are purged, using `finalized_at` older than the cutoff (`d0ad8e1:internal/store/store_notify_queue_rows.go:194-212`). A row left indefinitely `pending` or `sending` is never purged and is invisible to the dead-letter count. The approved retention policy is 14 days for terminal rows (`d0ad8e1:internal/notify/queue_policy.go`; `d0ad8e1:internal/store/store_notify_queue_rows.go:175-179`; `d0ad8e1:docs/decisions/0009-notification-queue-and-deployment-scoped-channels.md:206-210`). An infrastructure-retry design therefore needs an explicit nonterminal age/bound policy; simply retrying forever creates an unbounded nonterminal row and no automatic cleanup path.

Parked rows are retained, not deleted, and use a fixed `last_error_class`, never raw error text (`d0ad8e1:internal/store/store_notify_queue_rows.go:160-192`). The reason is secrecy: a Discord/Slack webhook URL can be the credential and can appear inside a wrapped HTTP error (`d0ad8e1:internal/store/store_notify_queue.go:218-220`; `d0ad8e1:internal/notify/queue_policy.go:328-369`). Resolver errors should likewise be logged by type only, with fixed metadata, as the current tests require (`d0ad8e1:internal/notify/queue_loop_delivery_test.go:196-205`).

The existing `CONTEXT.md` enumeration defence requires a parked row's class to remain a fixed vocabulary and never a per-human cause (`d0ad8e1:CONTEXT.md`, Notification property ②; `d0ad8e1:docs/decisions/0016-notification-credentials-and-queued-routing.md:43-45`). A single fixed class such as `infrastructure` is compatible with that constraint if a terminal infrastructure state is ultimately chosen. Distinct database usernames, credential states, or per-user causes must not become stored classes.

Operator inspection remains deliberately narrow: park logs, boot dead-letter count, and documented operator SQL, with no website inspection route or per-user dead-letter view (`d0ad8e1:docs/decisions/0016-notification-credentials-and-queued-routing.md:51-53`). If infrastructure retry is allowed to become terminal, its logging/counting/inspection behavior must be designed rather than assumed to fit `attempts_exhausted`.

### 7. Documentation impact depends on the chosen semantics

ADR 0016 decision 5 already says store/read failure is infrastructure and leaves the row for lease recovery; it does **not** say that the claim counter may exhaust the send budget. Correcting the accounting to match that rule does not itself reverse the ADR, but changing the queue's counter/fence contract is surprising enough and has a real trade-off that merits an addendum or new ADR recording the final decision (`d0ad8e1:docs/decisions/0016-notification-credentials-and-queued-routing.md:43-45`; `d0ad8e1:docs/decisions/0009-notification-queue-and-deployment-scoped-channels.md:34-65`).

A deployment-only fallback would directly conflict with ADR 0016 decision 4 and require an amendment/new decision. A new terminal infrastructure class or changed retention behavior would also require updates to the fixed-class and operator-inspection records. No plan should be written until the design session settles these points.

## Evidence

### Primary local evidence

All citations use commit `d0ad8e1` unless stated otherwise. The current PR head `d2cfc044` was diffed against it; the relevant queue/fan-out/resolver/ADR files have no behavioral diff. `d2cfc044` adds credential-instance-identity work and ADR 0017, which does not change this queue-accounting analysis.

- `internal/store/store_notify_queue.go:80-179,234-274` — claim/reclamation accounting, reschedule behavior, and stale-worker fences.
- `internal/store/store_notify_queue_rows.go:83-99,121-212` — row contract and completion/park/purge statements.
- `internal/notify/queue_loop.go:191-228,242-369` — cap check, resolver failure path, lease refresh, provider send, and outcome writes.
- `internal/notify/queue_policy.go:185-272,328-369` — retry/park policy and fixed error-class mapping.
- `internal/notify/queue_resolver.go:5-25` — resolver infrastructure-error contract.
- `internal/notify/fanout.go:130-275` — combined any-success fan-out and aggregate causes.
- `cmd/lever/notify_resolver.go:25-36,59-169` — production store/read versus broken-credential behavior.
- `internal/notify/queue_loop_delivery_test.go:175-206` — existing resolver-error outcome and secret-free logging pin.
- `internal/store/store_notify_queue_retry_test.go:37-56,63-168` — real-Postgres claim/reschedule/reclaim coverage and expected counter behavior.
- `internal/store/store_notify_queue_integration_test.go:680-714` — expired-lease reclamation and no-free-attempt pin.
- `internal/store/migrations/0009_notification_queue.sql:335-374` — durable schema and terminal-retention constraints.
- `docs/decisions/0009-notification-queue-and-deployment-scoped-channels.md:34-65,161-174,202-210,226-256` — delivery guarantee, fixed classes, retention, fan-out.
- `docs/decisions/0016-notification-credentials-and-queued-routing.md:35-59` — per-user routing, combined any-success fan-out, infrastructure failure, broken-channel skip, and operator-only dead letters.

### Research method and credibility

Three independent local-code angles were dispatched in parallel: retry accounting, resolver/fan-out semantics, and dead-letter/operator/ADR impact. The main agent directly re-read the load-bearing source and ADR passages above. This is primary source evidence from the PR itself; no external web claims are needed for the recommendation. No tests were executed because this session is research-only and the report identifies code behavior by inspection rather than claiming a runtime reproduction.

## Unresolved contradictions

None among the primary sources. There is a semantic mismatch between the code and the card's desired outcome: the code documents `attempts` as a claim counter and ADR 0016 documents resolver failure as infrastructure, while the cap treats claim count as a send budget. The follow-up design must resolve that mismatch explicitly rather than preserving both interpretations.

## Gaps

The following require a follow-up **design approval** before implementation planning:

1. Choose the final queue state machine: retain `attempts` as the claim fence and add `send_attempts`, or replace the fence with a separate claim generation. Do not silently suppress/decrement the existing counter.
2. Define when a send attempt is counted, especially immediately before fan-out versus after the lease-refresh succeeds, and how a crash in that window is accounted.
3. Define a finite infrastructure-retry bound, maximum age, or operator intervention policy; nonterminal rows are not covered by the 14-day terminal purge.
4. Classify global decrypt/key-configuration failures separately from deterministic per-row credential failures if their behavior should differ.
5. Decide whether a terminal infrastructure state needs a fixed error class and how it appears in logs, dead-letter counts, retention, and operator SQL.
6. Specify regression coverage: repeated resolver failures through lease reclamation and beyond the old cap, no provider calls, no attempt-budget exhaustion, recovery after the store returns, and unchanged stale-worker fencing. Include the real-Postgres integration path because claim fencing and SQL state transitions are database behavior.
7. Next step: have a person approve or revise this recommended direction, then run a design session to settle the state machine and produce the implementation plan.
