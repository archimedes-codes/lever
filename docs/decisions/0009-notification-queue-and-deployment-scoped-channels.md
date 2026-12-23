---
status: accepted
date: 2026-12-14
superseded-by:
---

# Notification delivery moves behind a durable Postgres queue, the route answers `202`, and channel credentials are deployment-scoped rather than per-user

**The evidence base is `docs/research/notifications-v2-queue-and-channels.md`**, six researcher
angles dated 2026-12-14, marked `status: current`. It is not edited by this record. The schema this
record lands is `internal/store/migrations/0009_notification_queue.sql`, whose numbered section
comments argue each shape decision in full, exactly as ADR 0008 points at its own migration.

**The decision, in one line.** `POST /v1/notifications` writes a row to `notification_queue` and
answers `202`; a background worker claims rows and sends them; the address is resolved at DELIVERY
rather than at submission; and the three new channels (Discord, Slack, Pushover) are configured with
deployment-scoped credentials in the environment rather than per-user credentials sealed in the
database.

**This record AMENDS two of `CONTEXT.md`'s four locked `Notification` properties and REVERSES one
decision recorded in `internal/notify/retry.go`.** Nothing else is touched: the recipient is still
ADR 0008's verified OIDC email of record, the prose is still lever's, and `Notifier` is still the
seam every channel implements.

**AND THE RECORD GREW WHILE THE CARD THAT LANDED IT WAS BEING BUILT, which is worth one paragraph
here rather than a second record.** Three things are recorded below in `## Consequences` that were
open when the decisions above were written, because they are the same subject rather than a new one:
the DELIVERY SHAPE is a fan-out rather than a routing tree, the worker's TICK is the one new
`LEVER_` variable, and the prose MOVED PACKAGES without changing. Each names the claim it corrects,
including the one this record's own first draft got wrong about the worker's seam.

## Decisions

**1. The delivery guarantee flips from "zero duplicates over slightly more reliability" to
at-least-once, and the flip is the record's whole subject.**

`internal/notify/retry.go:50-56` records an OWNER decision, and it is quoted here verbatim before it
is reversed, because a reversal that reads as a quiet contradiction is exactly the thing
`docs/decisions/` exists to prevent (ADR 0007's rule, which 0008's section 4 restates):

> AND TERMINAL, EXPLICITLY: ANY failure at or after DATA was accepted. The
> relay may already hold the message, and the stdlib cannot tell a lost
> verdict from a queued one — dataCloser.Close discards the DotWriter's
> Close, which is the flush that would have reported a failed body write,
> so a body that never reached the relay can be reported as accepted. The
> owner's decision is zero duplicates over slightly more reliability.

**The decision is reversed for the queue path only.** `retry.go` itself is NOT edited and must not
be: the synchronous send it decorates is still the synchronous send, and the operator probe still
goes straight through it. What changes is lever's claim about what the real route means — not "the
relay accepted it" but "lever holds it, and will try".

**AND THE HONEST NEW CLAIM IS NARROWER THAN "AT-LEAST-ONCE".** It is *at-least-once to the channel,
with a duplicate window on a worker crash*. The reason the window cannot be closed is that the two
legs are not symmetric:

- the producer→queue leg **can** be idempotent — Postgres, a unique constraint, one transaction;
- the worker→channel leg **cannot**, because **none of the three channels offers an idempotency
  key**. Discord's `nonce` is a Create-Message field and not a webhook field, Pushover's `timestamp`
  is display-only, and Slack has neither.

The cheapest mitigation is a lease well above normal send duration, which NARROWS the window without
closing it. `retry.go`'s post-`DATA` ambiguity is not dissolved by a queue; it is RELOCATED from the
SMTP relay to the worker, and the fourth error class the research names — a failure after `DATA`
that cannot be classified from information lever has — is unclassifiable before and after.

**2. The queue is a TABLE and not a library, and the board was not asked for a library.**

Adopting River would cost **two direct module paths** (`river` and `river/riverdriver/riverpgxv5`)
and drag **five modules** lever does not have today into the build (`jackc/pgerrcode`,
`robfig/cron/v3`, `tidwall/gjson`, `tidwall/sjson`, `stretchr/testify`), under MPL-2.0. `AGENTS.md`
reserves a FIFTH direct dependency for the board; `internal/settings` and `internal/sync` were both
built to zero dependencies on purpose; and River runs its clients INSIDE the process, which collides
with the boot property this feature has to survive.

The cost of hand-rolling is stated rather than hidden: **no UI, no periodic-job scheduler, no
insert-time dedupe, no cross-language client, and the retry/rescue/park state machine is lever's bug
to find.** What it buys is a queue whose schema lever owns, in a file lever can argue about, with
the dependency count staying at four.

**Throughput is not the constraint and saying so plainly is what stops a broker being reintroduced.**
Postgres queues do 10⁴–10⁵ jobs/s; lever's binding constraint is a 10-connection pool
(`MaxConns = 10`) against a 10 s SMTP send deadline. Postgres is not the bottleneck at any plausible
lever volume, so "no new infrastructure" costs nothing here.

**3. `status` is a `text` column with a `CHECK`, and it is the first `CHECK` in this schema.**

`grep -c 'CHECK ('` over 0001–0008 returns **ZERO**, and `CREATE TYPE` appears nowhere in the tree.
Every state lever models today is a **nullable timestamp** (`devices.revoked_at`,
`pairing_codes.consumed_at`) because each names ONE event, and "not yet" is already the absence of a
stamp. That encoding is the right one for a single event and it cannot express four states.

The rejected alternative is two nullable timestamps, and it fails on the FOURTH state rather than on
style: a nullable-timestamp encoding can say "not started", "started and not finished" and
"finished", but it **cannot say "pending but LEASED"**, which is the state a worker crash has to
leave a row in for the next worker to find. Three states need two columns; four need one.

The citable precedent is River's `river_job`, whose `status` includes `discarded` plus
`finalized_at`, tied by a CHECK constraint — and **there is no separate `dead_lettered_at` column in
River's schema**. `finalized_at` carries BOTH terminal states and `status` says which, which is the
shape 0009 lands: `CHECK (status IN ('pending','sending','sent','dead'))` and
`CHECK ((status IN ('sent','dead')) = (finalized_at IS NOT NULL))`. The second is what makes a parked
row guaranteed purgable, which is the property the retention below rests on.

**4. `SKIP LOCKED` is SCOPED, not bypassed — and the three existing pins are left alone.**

The ban is real and it is pinned in three test files:

> `store_pairing.go`: "FOR SHARE is wrong (two shared locks both succeed). SKIP LOCKED is wrong (it
> would silently take a DIFFERENT code, which a claim must never do)."

> `store_settings.go`: "no SKIP LOCKED (it would silently take a DIFFERENT row, which a CAS must
> never do), and no FOR UPDATE, which here would hold a row lock across a device's network latency"

Both are right where they are written, because a claim of ONE KNOWN CODE and a CAS are both
key-addressed. PostgreSQL's own documentation sanctions the token for the other case:

> "Skipping locked rows provides an inconsistent view of the data, so this is not suitable for
> general purpose work, but can be used to avoid lock contention with multiple consumers accessing a
> queue-like table."

River draws the line lever needs, in one file: `FOR UPDATE SKIP LOCKED` for `JobGetAvailable`, and
plain `FOR UPDATE` — no SKIP LOCKED — for `JobCancel` and `JobDelete`. Key-addressed operations take
`FOR UPDATE`; "give me work" takes `SKIP LOCKED`. **lever's existing ban is that same rule applied to
the half of the problem lever had before 0009.**

The invariant that REPLACES the ban is one sentence: **a row is never handed to two workers at
once.** No caller asks for a particular queue row, so "silently take a different row" IS the work
distribution rather than a correctness failure. No existing pin was edited, because none of the
three is about this table; the scoping is argued in 0009's section 6 and pinned in both directions
by `migrations_queue_test.go` (the token is NOT in the DDL) and `store_notify_queue_test.go` (it is
on EXACTLY ONE statement).

The version floor is not a constraint: `SKIP LOCKED` is PostgreSQL 9.5 and lever's schema floor is 13
with the suite tested on 16 (ADR 0003).

**5. Channel credentials are DEPLOYMENT-SCOPED, and that is a DEFERRAL rather than a refusal.**

Card C configures one credential per channel in the environment, with the hostnames pinned in code.
Card D — per-user channel configuration on the website — is **filed as a backlog card, not
refused**, and the difference matters because D is the more expensive of the two by a wide margin:
a new secret-at-rest class (a webhook URL is a bearer credential in URL form), the tree's first
website form carrying a secret in its body, a new leaf crypto package, and a key-custody decision
that has to be argued against `LEVER_SETTINGS_MASTER_KEY`.

Deployment-scoped means **no secret-at-rest class, no new website form, no key decision and no SSRF
surface at all** — the destination is a compile-time constant, which is OWASP SSRF Case 1 ("the
application can only reach identified and trusted applications") by construction. The two recent
advisories on exactly this shape (CVE-2026-100858 in `heym`, CVE-2026-46548 in NocoDB, both Slack
and Discord webhook nodes) are the reason the guard has to live on the CLIENT and not on input
validation, and both are needed.

**Card D is still the answer to the question the card as written asked.** "A signed-in user can
configure and receive notifications" needs D, and the tree cannot decide D on its own: it needs a
key-custody answer that no source supplies, and reusing `LEVER_SETTINGS_MASTER_KEY` would attach a
new permanent failure mode to an old key while board card #35 is already open on that key's
rotation debt. C before D is a real choice rather than a deferral tactic: it gets the three vendors'
contracts — the part most likely to be wrong — into production against real webhooks before the
schema, the key and the UI are built on top of them.

**6. Two of `CONTEXT.md`'s four locked `Notification` properties are AMENDED, one is RESTATED, and
one survives unchanged.**

| # | Property | Verdict here |
|---|---|---|
| ① | "The recipient is resolved, never supplied" | **Survives, and is strengthened.** The queue makes resolution MORE server-side: the row holds a `user_id` and the address is resolved at delivery, so a device cannot choose who is notified by any route. |
| ② | "A miss is a `204` and nothing is sent" | **AMENDED.** 204 was the answer for "no address"; with a queue the acceptance is a `202`. The four-cause collapse is an ENUMERATION DEFENCE and it survives: a queue must not turn "unaddressable" into a distinguishable answer, or a dead-letter row leaks which humans have no address. **The route answers 202 or 204, and which one it answers is itself information: 204 means "nothing was queued".** |
| ③ | "The prose is lever's" | **Survives unchanged and is restated rather than weakened.** A queued row carries a KIND and no message, so the prose is composed on the synchronous path only. "Different channels render differently" is already true and handled by `Message.Kind`; "different channels get different prose" is not on the table, and a per-channel template would be the first `text/template` import in the tree. |
| ④ | "One honest submission, not a delivery guarantee" | **AMENDED — this is decision 1.** Its last sentence is a factual claim about the tree that the queue made false, and the tree already pre-authorised the amendment: `docs/research/notifications-v1-delivery-and-contract.md:216` says "202 becomes correct the day a queue lands". `CONTEXT.md`'s `Notification` entry now carries the amendment inline, *hereby amended, deliberately and with a record* — the mechanism it used for "There are no passwords anywhere". **"Not delivered, not bounce visibility" STAYS TRUE** — a queue gives lever's own send outcomes, not the far side's. |

The amendment mechanism is the one `CONTEXT.md:141-145` already uses for the encryption password —
"*hereby **amended, deliberately and with a record**, rather than quietly contradicted*" — and
ADR 0008 gains an `## Addendum` for the same reason, because its decision 1's recipient is now
resolved at *delivery* rather than at *submission*.

## Consequences

- **The route's status list grew by one, and the 202's body is `null`.** `respondJSON` marshals for
  every status except 204 and 304, so a 202 through it carries the four bytes `null`. That is a
  decision rather than an accident: there is no representation worth returning (no id is exposed,
  the row is internal), and inventing a body shape for the tree's FIRST 202 would be a new API
  contract in a card whose subject is delivery. It is pinned by a test rather than discovered from a
  client.
- **The probe keeps `204` and keeps sending synchronously**, because probing is an operator asking
  "does this work *now*". It also has no owner to queue: it takes its address from the body, and
  `notification_queue.user_id` is `NOT NULL` with a foreign key to `users`.
- **The 204 miss arm stays 204 and stays indistinguishable**, on both paths. A queue must not turn
  "unaddressable" into a distinguishable answer.
- **`store_users.go`'s header prediction fired, and it is corrected in the same commit**: "a second
  file would earn its place when an outbox or a cooldown made the subject real rather than now." The
  outbox landed as `store_notify_queue.go`; `NotifyAddress` stays in `store_users.go` because it is
  still a `users` column read.
- **Two migration-count pins moved to 9**, and neither is findable by grepping for "migration
  count": `migrations_test.go`'s `TestProvisioningMigrationIsDiscovered` and
  `migrations_email_test.go`'s `TestUsersEmailMigrationIsDiscovered` both hard-code the count. A
  card that adds 0010 has to move both.
- **The queue makes a filed gap WORSE rather than better, and it is named here rather than
  discovered later.** Today `POST /v1/notifications` is bounded only by `ThrottleBacklog(256, 128,
  5s)` — a *concurrency* bound. With a queue, one device can fill the queue and starve every other
  human's notifications, and the backlog now SURVIVES A RESTART. The per-device enqueue budget stays
  a backlog card, and `docs/api-v1.md` §11 names it beside the "No per-user quota" line.
- **`last_error_class` is a CLASS and never `err.Error()`.** `url.Error.Error()` embeds the full
  request URL, and for Discord and Slack that URL *is* the credential. The in-tree precedent is
  `errLogNotifyFailed`, which renders `fmt.Errorf("notifications: %T", err)` — the error's type and
  none of its text.
- **Retention is 14 days and it has an owner.** River's `DiscardedJobRetentionPeriod` is 7 days and
  AWS's guidance for a dead-letter queue is a tail LONGER than the source queue's (4 d source, 14 d
  DLQ). Azure is explicit that "cleanup needs an owner and a retention policy"; the owner here is the
  existing background sweeper set. A parked row is durable PII in a tree that already flags recipient
  addresses in logs as a problem.
- **The worker is `cmd/lever`'s and not `internal/server`'s**, per the rule stated in four files: a
  sweeper started in the server package would outlive the store it sweeps, which is a use-after-close
  rather than a leak and no health check shows it. It is a FIFTH sweeper, joined by
  `runBackgroundSweepers`, with the typed-nil conversion in a NAMED function
  (`notifyQueueFor`) and NO capability interface re-declared for it. THE EARLIER DRAFT OF THIS
  RECORD SAID "REACHED THROUGH A CAPABILITY INTERFACE", AND THAT WAS WRONG TWICE OVER:
  `internal/notify` already declares the seam — `QueueStore` and `QueueAddress`, both satisfied
  structurally by `*store.PG` — so a second interface in `cmd/lever` would be two seams for one job;
  and `backgroundSweepers` holds a CONCRETE `*notify.Queue` precisely so the typed-nil conversion has
  somewhere to land. What the record got right is the reason the conversion is a FUNCTION: an inlined
  assertion is unreachable by every test in `cmd/lever`, and a nil `*store.PG` assigned into an
  interface field makes the field NON-nil while holding a nil pointer — `pairingSweeperFor`'s
  argument, verbatim. It is joined FIRST of the five, because it holds pool references across a
  send.

- **THE FAN-OUT IS THE DELIVERY SHAPE, AND IT IS A FAN-OUT AND NOT A ROUTING TREE.** Every
  configured channel receives every notification, in a fixed order, and the send succeeds if ANY ONE
  of them accepted it (`internal/notify/fanout.go`). The evidence is that fan-out is the default
  every surveyed product ships (GitHub, Alertmanager, PagerDuty, Home Assistant, n8n, ntfy) and that
  per-kind routing exists only where there are MANY kinds — **none of the six has two**, and at two
  kinds a routing matrix is a boolean per channel. A routing tree with matchers, inheritance and
  `continue` would be schema for a query lever cannot express with one two-valued label, and every
  product that has one has users who author the routing logic.

  Two consequences worth recording because they look like omissions. **(a) The partial-failure arm
  carries NO wrapped channel error** — `fmt.Errorf("notify: fanout: %d of %d enabled channels
  failed", …)` with no `%w` — because a wrapped channel error's text can carry a webhook URL and
  that URL *is* the credential (decision 8's `last_error_class` rule, applied one layer up). The
  per-channel causes reach the journal one line each, as a Cause and an error TYPE. **(b) The
  all-disabled arm DOES wrap**, through `fanoutErr` rather than a bare `fmt.Errorf`, because
  `fmt.Errorf`'s `%w` does not implement `QueueOutcome()` and the error would degrade to
  `CauseTransport` — which RETRIES a permanent fact, the exact bug `QueueNext` rule 3 exists to
  prevent. `fanoutErr` holds its wrapped error in a NAMED field and not as an embedding, because a
  struct that embeds an error interface promotes `Error()` and then `errors.As(err, &carrier)`
  reports true for ANY interface target — a silent degradation rather than a compile error.

  **CORRECTION, added by the review that followed this card, and it is a bug rather than a wording
  change.** Consequence (a) above is what SHIPPED, and it was wrong in the direction (b) exists to
  prevent: the all-failed arm returned a bare `fmt.Errorf` with no `QueueOutcome()`, so it degraded
  to `CauseTransport` and `QueueNext` RETRIED it — a row whose every channel answered 401 was
  rescheduled eight times before parking, spending the whole budget on a permanent fact. The arm now
  carries a cause: the MOST SEVERE per-channel cause seen, on a `fanoutAllFailedErr` struct, with
  the counts as the text and NO channel error's text attached (decision 8 still holds — the cause is
  a field, not a `%w`). `causeSeverity` orders the causes by permanence so that a 401 beside a 503
  aggregates to the 401.
  **SUPERSEDED for mixed permanent/retryable fan-outs:** ADR 0018's amendment
  (`0018-notification-queue-recovery-accounting.md`, decision 7) changes the all-failed selection
  rule so that when at least one channel failed retryably, the aggregate carries the most severe
  *retryable* cause instead — a transient 503 beside a permanent 401 now reschedules rather than
  parking. The sentence above describes ADR 0009's original most-severe-overall selection (correct only when every failure is permanent) and is
  kept as accepted history; the mixed rule above is the current contract.
  The rule (b) states is therefore the rule for BOTH error arms, and the
  record above is corrected here rather than rewritten because the ADR is what the card decided.

- **ONE NEW `LEVER_` VARIABLE, AND IT IS A TICK RATHER THAN A POLICY.** `LEVER_NOTIFY_QUEUE_INTERVAL`
  (default `5s`) is the worker's tick; every other number in the delivery path — the batch limit, the
  attempt budget, the claim lease, the backoff base and cap, the retention, the send timeout — is a
  constant beside its use in `internal/notify`, on `retry.go`'s stated ground that nothing reads them
  as a decision input. A tick is the exception because an operator tuning delivery latency has
  nothing else to turn, which is `retry.go`'s own ground for exporting `RetryAttempts`
  (`internal/notify/retry.go:123-135`). Zero is
  REFUSED at load time: zero here means the queue never drains while the route still answers `202`,
  which is the worst possible reading and the opposite of `LEVER_CLAIM_INTERVAL`'s zero.

  The four channel credentials (`LEVER_DISCORD_WEBHOOK`, `LEVER_SLACK_WEBHOOK`,
  `LEVER_PUSHOVER_TOKEN`, `LEVER_PUSHOVER_USER`) are registered in the same pass and are validated
  for SHAPE NEVER: the host is pinned inside `internal/notify`, so a second rule in `internal/config`
  could only drift from the pin, and a wrong host is refused at send time with `CauseConfig`. All
  four render as `[set]`/`[unset]` in `Safe()`, because a webhook URL is a bearer credential in URL
  form and a Pushover user key names a human.

- **The prose MOVED PACKAGES and did not change.** The two fixed subject/body pairs left
  `internal/server/handlers_notifications.go` for `internal/notify/channelconfig.go`, because
  `notify.QueueProse` needs an implementor, `cmd/lever` cannot reach an unexported function in
  another package, and duplicating two literals would be the drift the move exists to prevent. The
  authority is that file's own comment: "THE COMPOSITION HAPPENS HERE AND IN ONE PLACE … so the two
  routes cannot drift into different wording for the same kind." `notify.Prose` is the only copy in
  the tree, the switch is the same switch, and property ③ above is unchanged by the address.

  **CORRECTION, added by the review that followed this card, and it is an address rather than a
  decision:** the pairs now live in `internal/notify/prose.go`. That file is a split of
  `channelconfig.go` taken when the file crossed the 600-line tripwire, because the review found
  the two literals were not PINNED anywhere — every prose assertion in the tree compared against
  `notify.Prose{}.Prose(kind)`, the value under test, so rewording both literals left the suite
  green. `internal/notify/prose_test.go` now spells the four literals out and compares them, which
  is the assertion the tree was missing. Nothing above changes: one copy, one switch, no
  interpolation, and the wording is the same wording.
- **`/readyz` does NOT gain a queue field.** A probe asking "should traffic be routed here" must not
  be answered by a backlog: a queue backlog is not unhealthiness.
- **Retry budgets are refused in writing.** At single-digit notifications per hour, a token bucket
  would add state, a sweeper and a test surface to bound a load that cannot occur. The per-row
  attempt cap IS the budget, the same thing SQS's `maxReceiveCount` is.
- **`retry.go`'s ramp is NOT "fixed" for the queue.** Its linear-with-jitter ramp is correct for a
  2.25 s synchronous budget and is pinned numerically by `retry_timing_test.go`. Full jitter is the
  right shape for a queue and it belongs to the worker card, not to this one.
- **Nothing in this record closes the two open questions the research left.** The duplicate window
  on a worker crash is narrowed by the lease and cannot be closed by any channel lever has; and
  revocation semantics for an already-enqueued row are ADR 0002's no-cache rule about the *token*,
  which says nothing about a queued intent naming a `user_id`.