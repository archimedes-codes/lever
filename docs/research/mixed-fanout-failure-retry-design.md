---
status: current
last-verified: 2026-12-23
verified-by: design review against the lever source tree
task: tsk_b5d9d3da-9d28-43f2-8dd0-7f15eedb7ce9
---

# Mixed fan-out failure retry semantics

## Decision

When every enabled channel in a fan-out fails, the aggregate outcome is retryable if **any enabled channel failed transiently**, even when another enabled channel failed permanently. Select the most severe cause within the transient group and preserve that group's maximum `RetryAfter` as the queue's backoff floor.

If every enabled channel fails permanently, preserve the existing most-severe permanent aggregate and park on the first provider attempt.

This is aggregate retryability, not independent per-channel delivery. A retry runs the whole combined fan-out again. The existing any-success rule remains authoritative: one accepted channel completes the queue row and prevents another attempt.

## Settled terminology

- **Fan-out:** one sequential send attempt to every enabled deployment and per-user channel.
- **Any-success:** one channel acceptance completes the notification queue row.
- **Provider-send budget:** the durable `send_attempts` count, not the claim/fence `attempts` count.
- **Aggregate retryability:** the queue's decision for one whole-fan-out failure; it is not a durable per-channel delivery state.

The current behavior is visible in `internal/notify/fanout.go`: `causeSeverity` ranks permanent causes above transient causes, and `fanoutAllFailedErr.QueueOutcome` returns that single selected cause. The queue's provider budget is checked using `send_attempts` in `(*Queue).DrainOne` at `internal/notify/queue_loop.go`, and `QueueNext` applies the provider-cap rule at `internal/notify/queue_policy.go`.

## Aggregation rules

The all-failed fan-out outcome is derived from the per-channel outcomes collected during that single send:

| Enabled-channel outcomes | Aggregate decision | Aggregate cause and wait |
| --- | --- | --- |
| At least one accepted | Success; complete the row | No failure outcome; do not retry |
| No enabled channels | Park immediately | `channel_off`; no provider send is authorized |
| Every enabled channel failed permanently | Park immediately | Existing most-severe permanent cause; no retry wait |
| At least one transient failure and no acceptance | Retry while provider budget remains | Most severe cause **within the transient group**; maximum `RetryAfter` within that group's severity group |

Disabled channels remain skipped rather than counted as failed. Message validation remains a deterministic `validate` failure. Unknown causes retain their existing retryable catch-all classification.

Channel order must not affect the decision. A permanent 401 beside a transient 503 retries; reversing the channels produces the same decision.

## Queue boundaries

No change is required to the signature or eight-rule dispatch of `QueueNext`. The design instead calls for a small internal cause-decision helper shared by `QueueNext` and fan-out aggregation. This prevents the queue's permanent/transient interpretation from being reimplemented independently.

The queue worker continues to:

1. check `SendAttempts >= max` before delivery;
2. authorize a provider send through `MarkSendAttempted`;
3. increment the local `SendAttempts` value after authorization;
4. classify the fan-out error through its existing outcome carrier;
5. call `QueueNext` with the post-send provider count; and
6. reschedule or park according to that result.

A mixed outcome therefore consumes one provider-send unit per failed fan-out, just like any other provider failure. The eighth failed provider send parks the row. A row reclaimed with an already-spent provider budget parks as `attempts_exhausted` without another send.

The selected transient cause remains the parked row's class when the provider budget is exhausted, consistent with ADR 0018 decision 2. Dead-letter retention remains 14 days (`QueueDeadLetterRetention` at `internal/notify/queue_policy.go`). No new terminal class, replay mechanism, schema, or per-channel retry state is introduced.

## Interface and file boundaries

Implementation changes are confined to `internal/notify`:

- `fanout.go`: replace most-severe-overall selection with transient-group selection whenever a transient failure exists; preserve all-disabled, validation, success, and credential-stripping behavior.
- `queue_policy.go`: factor the existing cause-to-decision mapping into an internal helper shared with fan-out aggregation; retain `QueueNext` as the public queue-policy entry point.
- `fanout_test.go`: cover mixed causes in both channel orders, all-permanent parking, all-transient compatibility, any-success, and credential-safe aggregate text.
- `queue_policy_test.go`: pin the shared cause decision and provider-cap override.
- `queue_loop_test.go` or the most directly related existing queue-delivery test file: prove mixed failures reschedule, then park at the provider-send cap without a ninth send.

No store migration, queue-store interface change, HTTP handler change, or synchronous API contract change is required. The synchronous fallback continues to answer its existing fixed 502 response when the notifier returns an error; queued retries do not alter that wire contract.

## Documentation amendment

Amend ADR 0018 decision 7 (`docs/decisions/0018-notification-queue-recovery-accounting.md`, the "Amendment — mixed fan-out retry classification" paragraph) so it no longer states that provider permanent/transient outcomes are completely unchanged. Record the new mixed-fan-out rule while preserving its counter, fencing, infrastructure-recovery, any-success, and no-independent-channel-retry decisions.

Update directly affected comments in `internal/notify/fanout.go` and `internal/notify/queue_policy.go`. A separate ADR is not required because this is a scoped amendment to an existing accepted queue contract, not a new architectural decision.

## Rejected alternatives

### Park on any permanent failure

This preserves the current severity-first behavior but loses a transient channel's opportunity to succeed and can discard the notification while another enabled destination remains recoverable.

### Track and retry channels independently

This would avoid repeated sends to channels known to fail permanently, but it requires durable per-channel outcome state, partial-fan-out completion, credential-change handling, and a more complex claim/fence contract. It is disproportionate to the current row-level provider budget and at-least-once delivery model. Whole-fan-out retries may duplicate sends to channels that failed ambiguously; that is already the accepted risk of the queue's at-least-once contract.

### Add a mixed-outcome queue rule or terminal class

This would duplicate policy already expressed by the aggregate cause and add another operator-facing state without improving the budget bound. The existing transient cause and eighth-send parking behavior are sufficient.

## Regression acceptance criteria

The implementation is complete only when tests prove:

- permanent + transient retries and selects the transient cause;
- transient + permanent retries identically when channel order is reversed;
- all-permanent failures still park on the first provider attempt;
- all-transient selection, severity, and `RetryAfter` flooring remain unchanged;
- one acceptance still returns success and prevents queue retry;
- repeated mixed failures reschedule until `send_attempts` reaches eight, then park without a ninth provider send;
- the exhausted mixed row retains the selected transient class and remains subject to the existing retention sweep;
- aggregate errors and logs still contain no channel error text, recipient address, host, URL, or credential; and
- existing validation, disabled-channel, infrastructure-recovery, and synchronous HTTP tests remain green.

## Open questions / next step

No design questions remain. The next session should produce an implementation plan from this document, using test-first changes in `internal/notify` and the scoped ADR 0018 amendment. It should also create any requested follow-up cards before merging PR #13; this design does not itself merge or modify PR #13.
