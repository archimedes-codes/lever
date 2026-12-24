---
status: accepted
date: 2026-12-23
amended:
superseded-by:
---

# Notification queue recovery separates the claim fence, the provider-send budget, and pre-send infrastructure accounting

**Scope and relationship to earlier records.** This record owns the counter, fencing, and recovery
semantics of `notification_queue` after PR #13. Its evidence base is the external research report
`docs/research/notification-queue-credential-resolver-recovery.md` (commit-qualified against PR #13
head `d2cfc0448e52e926a9ebcb7b298381247316723a`) and PR #13 itself
(`d2cfc0448e52e926a9ebcb7b298381247316723a`); both are evidence and design input, not design
approval, and neither is added or edited here. ADR 0009
(`0009-notification-queue-and-deployment-scoped-channels.md`) and ADR 0016
(`0016-notification-credentials-and-queued-routing.md`) remain accepted history and are NOT
rewritten: this record extends their queue contract without editing that history. The executable
contract is migration 0014
(`internal/store/migrations/0014_notification_queue_recovery_attempts.sql`), the fenced store
methods in `internal/store/store_notify_queue.go`, and the worker policy in
`internal/notify/queue_policy.go` and `internal/notify/queue_loop.go`.

**The decision, in one line.** `notification_queue` now carries three counters with three separate
jobs: `attempts` remains the monotonically increasing claim/fence counter that every outcome
statement is fenced on; `send_attempts` is the only value used for the provider budget and provider
retry backoff; and `infra_attempts` is the durable pre-send infrastructure count that drives
nonterminal infrastructure backoff. A confirmed pre-send address/resolver/lease/send-authorization
failure is rescheduled with full-jitter infrastructure backoff and never parks a row, and a process
crash between a successful send authorization and the provider send conservatively consumes one
send attempt — the unavoidable at-least-once window.

## Decisions

**1. The three counters are separate, and no counter may stand in for another.**

`attempts` still increments on every claim, including expired-lease reclamation, and every outcome
statement — completion, reschedule, park, lease refresh, send authorization, and infrastructure
reschedule — keeps its existing `status='sending' AND attempts=$n` fence. The claim's `RETURNING`
reads the post-increment value, so the first claim reports 1. `attempts` is exclusively the
stale-worker fence: it identifies which claim an outcome belongs to, and a late outcome from a
reclaimed claim is a no-op rather than a clobber of the reclaiming worker's row.

`send_attempts` is the only value used for provider budget checks and provider retry backoff. The
pre-delivery check in `DrainOne` is `row.SendAttempts >= q.max` (with `q.max` defaulting to
`QueueMaxAttempts` = 8, first send included), and `deliver` passes the post-send `send_attempts`
count to `QueueNext`, whose rule 8 parks when that count reaches the cap. The claim SQL does NOT
exclude capped rows; this single check covers every way a row arrives with a spent budget.

`infra_attempts` is the durable pre-send infrastructure count, incremented only by
`RescheduleInfrastructure`. It drives infrastructure backoff and is observable on the row; it has
no cap and no terminal state.

**2. A send is authorized by a fenced store write before the provider is called, and the crash
window between that write and the send conservatively consumes one send attempt.**

Immediately after the existing successful `RefreshNotificationLease` and before constructing and
sending the message, the worker calls the new fenced `MarkSendAttempted(ctx, id, attempts)` store
method. Its SQL increments `send_attempts = send_attempts + 1` only while the row is still
`sending` at the claim's `attempts` value; it has no locking clause. The boolean reports whether one
row changed:

- `(false, nil)` means the claim was lost between the refresh and the authorization. No send
  occurs and no infrastructure failure is recorded — the reclaiming worker owns the row and its
  budget, and skipping is the at-least-once answer.
- `(true, nil)` means the send is authorized. Only then does the worker increment its local
  `row.SendAttempts` copy, because `deliver` receives its row by value and provider policy must
  receive the same post-send count the database now holds.
- An error from `MarkSendAttempted` is a confirmed pre-send infrastructure failure and goes
  through the infrastructure recovery path of decision 3.

A process crash between a successful `MarkSendAttempted` and `inner.Send` conservatively consumes
one send attempt: the authorization landed, so the database holds a send that may never have
reached the provider. This is the unavoidable at-least-once window, and it is recorded here rather
than papered over. An empty combined fan-out is the exception: after a successful lease refresh it
parks `channel_off` directly, without calling `MarkSendAttempted` or incrementing `send_attempts`,
because there is no provider send to authorize. The pre-delivery check is `row.SendAttempts >= q.max`: a row below the cap gets
one final send, and the eighth provider failure parks with its provider cause (for example
`http_5xx`) rather than `attempts_exhausted`. A row reclaimed at `send_attempts == max` — the
eighth send's outcome write never landed, or a crash after the authorization — parks rather than
being sent a ninth time, because another send would duplicate a notification the user may already
have received.

**3. Infrastructure-only failures never dead-letter a row, and there is no infrastructure cap and
no infrastructure dead-letter class.**

Four confirmed pre-send infrastructure errors route through the worker's recovery helper:
address-lookup errors, per-user resolver errors, lease-refresh errors, and send-authorization
errors. Each calls `RescheduleInfrastructure`, whose SQL sets `status='pending'`, `not_before` to
the computed backoff, `infra_attempts` to the new count, `last_error_class` to the fixed class
`infrastructure`, and `locked_until=NULL`, fenced by `id=$1 AND status='sending' AND attempts=$2`.
It does not modify `attempts` or `send_attempts`. Zero rows affected is a stale-outcome no-op, not
an error.

There is **no infrastructure cap and no infrastructure dead-letter class**. A row does not park
because infrastructure retries accumulated: repeated resolver, store, or lease outages reschedule
with full-jitter backoff indefinitely rather than parking the row. If the infrastructure reschedule
write itself fails, the worker logs a second type-only ERROR line mirroring the provider-reschedule
failure and leaves the row for lease recovery; the original failure's line is never replaced, and
no row is ever parked because the store blinked.

**4. Infrastructure backoff does not pause the worker.**

`not_before` controls the next claim; the worker continues with other rows instead of sleeping
inside `deliver`. The backoff is `fullJitter(QueueBackoffBase, nextInfra)` reusing the existing
`QueueBackoffBase` (30 s) and `QueueBackoffCap` (15 min) constants — no new knob and no new
configuration variable. Provider retry pause behavior is unchanged: the worker still pauses inside
`deliver` after a provider retry reschedule, because that pause is what makes `Retry-After` mean
"not before" for the synchronous channel budget.

**5. The operator vocabulary is fixed: `infrastructure` appears only in `last_error_class` on
nonterminal rows and is never a park class.**

Pending infrastructure retries use the single fixed class `infrastructure`. Logs contain fixed row
metadata (kind, user id, claim count), counters (`attempts`, `send_attempts`, `infra_attempts`),
and error types (`%T`) only. Deterministic row/channel outcomes keep their existing classes
(`validate`, `config`, `channel_off`, and the provider classes). No raw error text, recipient
address, credential, or per-human cause is stored or logged — the Discord/Slack webhook URL is the
credential, and a wrapped HTTP error can carry it, so type-only logging is structural, not a
truncation. The fixed-class rule is what keeps the `CONTEXT.md` enumeration defence intact: a
row's class can never tell a caller which humans have unverified addresses.

**6. Existing rows start both counters at zero, and this can grant a fresh provider budget and
duplicate a prior ambiguous send.**

Migration 0014 adds `send_attempts` and `infra_attempts` as `integer NOT NULL DEFAULT 0`. Every
existing row, including terminal rows, receives both new defaulted counters at zero rather than
treating historical claims as proven sends — claims do not prove sends, because a credential
resolver or store error returns before any provider call. Terminal rows' `status` and
`finalized_at` are not changed.

The consequence is stated plainly: zero-initializing can grant a row a fresh provider budget it
never had under the old single-counter semantics, and it can duplicate a prior ambiguous send —
a row whose send was accepted but whose completion write never landed now starts with
`send_attempts = 0` and may be sent again. That is consistent with the existing at-least-once
contract (ADR 0009 decision 1): none of the three channels offers an idempotency key, so the
duplicate window on a worker crash or a fresh budget is the owner-accepted trade, not a defect to
engineer away.

**7. Deterministic outcomes, the combined fan-out, and global credential behavior are unchanged, except for the mixed all-failed fan-out cause selection below.**

Invalid kind still parks `validate`; an address miss still parks `config`; an empty combined
fan-out still parks `channel_off`, after the lease refresh confirms the claim and without a send
authorization or `send_attempts` increment. Provider permanent/transient outcomes use `send_attempts`
and the existing eight `QueueNext` rules without changing any permanent/transient rule, except that
when every enabled channel in the combined fan-out fails with mixed retryability, the retryable-cause
selection rule in the amendment below determines the reschedule or park class. The combined
deployment + per-user fan-out and its any-success semantics are unchanged: one `Fanout` over the
deployment channels followed by the resolved user channels, any one acceptance completing the row,
and failed channels not independently retried. **No deployment-only fallback is added**: a resolver
error still prevents the combined fan-out from running, because a partial channel set is not a
complete one and sending deployment-only would either omit user channels or duplicate deployment
sends on a later full retry. Global decrypt/key behavior remains governed by ADR 0016 decision 8
and is unchanged, and broken per-row credential skipping (undecryptable, malformed, incomplete, or
invalid a channel skips only itself) remains unchanged.

**Amendment — mixed fan-out retry classification (the exception to decision 7's otherwise-unchanged
all-failed cause-selection rule).** `QueueNext`'s public signature, its eight rules, and provider-send
accounting are unchanged. When every enabled channel fails and at least one failed retryably under
`causeDecision` (the shared classification `QueueNext` also uses), the aggregate carries the most severe
**retryable** cause and preserves the maximum `RetryAfter` within the selected cause's severity group — a transient 503 beside a
permanent 401 now reschedules with class `http_5xx` instead of parking with `http_4xx`. Only when every
failure is permanent does the previous most-severe permanent aggregation apply, so an all-401 fan-out
still parks on attempt 1. Existing counters, fencing, infrastructure recovery, any-success completion,
the absence of independent per-channel retries, the no-deployment-only-fallback rule, and the global
credential behavior are all preserved. Design rationale:
`docs/research/mixed-fanout-failure-retry-design.md`.

**8. This ADR records the contract change; ADR 0009 and ADR 0016 remain accepted history.**

ADR 0009 and ADR 0016 are not edited. This record owns the counter/fence separation, the fenced
send authorization, the conservative crash-window accounting, the nonterminal infrastructure
recovery path, and the zero-initialized migration defaults. The notification retry documentation
in `CONTEXT.md`, `README.md`, and `docs/api-v1.md` is updated to match: "attempt cap" now means
provider sends, not claims.

## Consequences

- **Infrastructure-only rows are not covered by the 14-day terminal purge.** The retention sweep
  purges only terminal `sent` and `dead` rows whose `finalized_at` is older than
  `QueueDeadLetterRetention` (14 days). A row stuck in `pending` or `sending` because of a
  prolonged infrastructure outage is never purged and is invisible to the `dead_letters: N` boot
  count. There is no new operator route and no manual replay is introduced: operator inspection
  remains park logs, the boot dead-letter count, and documented operator SQL, exactly as ADR 0016
  decision 7 records. A permanent infrastructure outage therefore leaves a durable nonterminal row
  that the operator must observe through the row's `last_error_class='infrastructure'` and
  `infra_attempts` counter, not through any new lever surface.
- **A resolver outage delays delivery rather than losing the notification.** The row remains
  claimable and nonterminal through repeated reclamation, `send_attempts` stays zero throughout
  the outage, and once the resolver recovers the combined fan-out runs and the row completes. This
  is the behavior the research report's finding 1 described as broken under the old single-counter
  semantics.
- **The provider budget still bounds real provider failures.** Actual provider failures consume
  `send_attempts` and still park at `QueueMaxAttempts` (8); the eighth provider failure parks with
  its provider cause, and a ninth claim never reaches `Send`. Claim count alone can never park a
  zero-send row.
- **Stale counter writes cannot clobber a reclaiming worker.** Both `MarkSendAttempted` and
  `RescheduleInfrastructure` are fenced by `status='sending' AND attempts=$n`, so a late write from
  an old claim is a no-op after reclamation.
- **The 0014 cutover requires a stopped-writer window, not a rolling upgrade.** Old and new queue
  workers must not overlap: old workers use `attempts` as the provider cap, while new workers use
  `send_attempts`, so concurrent old and new workers apply different accounting to the same rows.
  There is no safe rolling or zero-downtime sequence for this queue accounting change. Stop all old
  serving, queue, and writer processes before applying the migrations, confirm both 0013 and 0014
  are recorded in `schema_migrations`, and start only the new binary afterward. The operator
  procedure is recorded in `docs/deployment.md`.
