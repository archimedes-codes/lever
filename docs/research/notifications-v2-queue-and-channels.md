---
status: current
last-verified: 2026-12-14
verified-by: web research + local tree — 6 dispatched angles, 2026-12-14, plus first-hand verification of every local claim the recommendation leans on
task: tsk_93ff0ab5-88f5-4ee4-ac04-a3df1d4e3932
---

# Notifications v2: a durable queue and three channels, and why it is four cards

**The settled question** (one sentence, so a later "this answered the wrong thing" is cheap to
spot): *what does it take to move notification delivery behind a durable Postgres queue and to add
Discord, Slack and Pushover behind `internal/notify`'s `Notifier` interface — including per-user
channel configuration on the website — and is that one card or several?*

Three constraints were fixed before any research ran, and every finding sits inside them:

1. **No new infrastructure.** lever runs Postgres and nothing else — no Redis, no broker. The queue
   is Postgres or it is not happening.
2. **The settled four direct dependencies stay four** (`chi/v5`, `pgx/v5`, `x/time`, `go-oidc/v3`).
   `AGENTS.md:150-151` reserves a fifth for the board.
3. **`AGENTS.md:111-113` stays true**: the server boots with no Postgres and no SMTP, `/healthz`
   answers, the log notifier is used.

## Executive summary

**Everything the card asks for is buildable, with no new dependency and no new infrastructure — and
it is not one card. It is four, and the split is forced by two decisions that are not the card's to
make.**

Four findings carry the whole report:

### 1. The queue is cheap and the library is not. Hand-roll it.

A Postgres queue is one SQL statement, a lease column and a fifth background goroutine. It is
buildable from `pgx/v5` plus the standard library, and the shape is not speculative — River, Solid
Queue, pgmq and graphile-worker all converge on it.

Adopting River instead would cost **two direct module paths** (`river` and
`river/riverdriver/riverpgxv5`) and drag **five new modules** into the build that lever does not have
today (`jackc/pgerrcode`, `robfig/cron/v3`, `tidwall/gjson`, `tidwall/sjson`, `stretchr/testify`),
under MPL-2.0. That is precisely the category of decision `AGENTS.md` reserves for the board, and
the last two features (`internal/settings`, `internal/sync`) were built to zero dependencies on
purpose. **Recommendation: no library.** The cost of hand-rolling is named in §Findings 2: no UI, no
periodic scheduler, no insert-time dedupe index, and the retry/rescue/dead-letter state machine is
lever's bug to find.

All three channels are the same story. Discord, Slack and Pushover are each one `POST` with a small
body and a status code — `net/http` + `encoding/json` (+ `net/url` for Pushover's form encoding).
Every candidate SDK either drags a websocket library and/or `x/crypto` (`discordgo`, `slack-go`),
has no context support (`gregdel/pushover` — it uses `http.DefaultClient`, so it cannot honour
`Send(ctx, …)`), drags a CLI framework (`arcanericky`), or is GPL-3.0 (`invisiblethreat`).
**No channel needs a fifth dependency either.**

### 2. The strongest argument for the queue is not durability — it is that the three channels
### cannot be retried inside a request at all.

`internal/notify/retry.go:99-117` sets the whole retry budget: **3 attempts, 500 ms base, worst case
2.25 s of pausing**, and its doc says so in as many words — "the worst case is 2.25 s of pausing on
top of three sends, **which is inside any handler budget**" (`retry.go:124-126`).

Now the vendors' own numbers:

| Channel | Documented wait after a retryable failure | Source |
|---|---|---|
| Slack | `429` + `Retry-After: 30` (docs' own example) | api.slack.com/apis/rate-limits |
| Discord | `429` with `retry_after` as float seconds; docs' example is 65 s; "**rate limits should not be hard coded**" | discord.com/developers/topics/rate-limits |
| Pushover | after a 5xx: "you can repeat your same request again, but **no sooner than 5 seconds**" | pushover.net/api |

Every one of those is **longer than lever's entire retry budget**. A channel-agnostic "honour
Retry-After" implementation cannot be built inside `Retry` — it would have to sleep 30–65 s in a
request handler, or classify 429 as permanent and silently drop the notification. **The queue is
where these three channels become retryable**, and that argument is stronger than the durability one
because it is a hard incompatibility rather than an improvement.

The same dissolves a stated limit already in the tree: `retry.go:111-116` accepts that "a 3-attempt
policy loses to a greylisting receiver BY DESIGN: **that is a stated limit of a synchronous
notifier, not a defect to fix by lengthening the budget**". A queue has no handler to lengthen the
budget of. `not_before` is the fix the comment rules out.

### 3. `Message.To` cannot mean the same thing on all three channels, and this is the real fork.

Verified from the vendors' docs:

- **Discord** and **Slack** incoming webhooks address a **channel, not a person**. Discord's
  `Webhook.channel_id` is fixed at creation; Slack's URL is "specific to a single user and a single
  channel". **Per-user send is impossible over an incoming webhook** on both.
- **Pushover** addresses a **user key**, optionally narrowed to a device — the only one of the three
  that can target a human at all.

lever's `Message.To` is produced by `store.PG.NotifyAddress` from `users.email`
(`internal/store/store_users.go:459-476`). There is no column for a per-user channel identifier
today. So "per-user channel integrations" — which the card asks for — is **not** a transport card.
It is a **new secret-at-rest class** (a webhook URL is a bearer credential in URL form), a **new
website form that carries a secret in its body** (the tree's first: every existing POST is a revoke
or a `confirm` guard), a **new leaf crypto package**, and a **key-custody decision** that has to be
argued against `LEVER_SETTINGS_MASTER_KEY`.

That is a different size of card from the queue. **It is the reason for the split.**

### 4. The queue reverses a recorded owner decision, and nobody has re-asked it.

`internal/notify/retry.go:50-56` states: "the owner's decision is **zero duplicates over slightly
more reliability**", and it is implemented — any failure at or after `DATA` is terminal, because the
stdlib "cannot tell a lost verdict from a queued one".

A durable queue **reverses that by construction**. And the flip is worse than for SMTP:

- The producer→queue leg **can** be idempotent (Postgres, a unique constraint, one transaction).
- The worker→channel leg **cannot**. Discord's `nonce` is a Create-Message field, not a webhook
  field; Pushover's `timestamp` is display-only; Slack has neither. **None of the three offers an
  idempotency key.**

So the honest new claim is *at-least-once to the channel, with a duplicate window on a worker crash*,
not *at-least-once*. The cheapest mitigation is a lease well above normal send duration, which
narrows the window without closing it. **This is a board question, not an implementation one, and it
should not be answered by accident inside a PR.**

## Recommendation: four cards, in this order

| # | Card | Why it is separate |
|---|---|---|
| **A** | **The durable queue, email only.** Migration `0009`, the store methods, the worker as the fifth background goroutine, the `202` on the real route, and the doc/glossary amendment it forces. | Independent of every new channel. It is the change that reverses `CONTEXT.md`'s locked property ④, so it needs its own ADR and its own review. It also lands the owner's duplicate-vs-loss decision **before** three channels inherit it. |
| **B** | **HTTP transport classification.** Give `internal/notify` a second transport class: status-code taxonomy, `Retry-After` handling, `CheckRedirect`, and a per-channel transient/permanent table. | `retry.go:22-24` justifies itself with "retry is not channel-shaped (a Discord notifier and an SMTP notifier fail differently)" — but its *implementation* classifies on `*textproto.Error`, `io.EOF`, `net.Error.Timeout()` and `syscall` errno. **None of those arms fires for an HTTP channel.** This is a prerequisite, not a side effect. |
| **C** | **The three channels as notifiers** (`discord.go`, `slack.go`, `pushover.go`), **deployment-scoped credentials** (env, one per channel), fixed hostnames in code. | Needs A and B. Deployment-scoped means **no secret-at-rest class, no new website form, no key decision, and no SSRF surface at all** — the destination is a compile-time constant. This is the cheapest honest version of "add three channels" and it is shippable on its own. |
| **D** | **Per-user channel configuration on the website.** The credential-at-rest leaf, the key-custody decision, the channels page and its POST, and the fan-out notifier. | The largest card by a wide margin, and the one with an unresolved fork (§Contradiction 3). It changes `Deps.Notifier` from one never-nil notifier into a per-send selection. |

**C before D is a real choice, not a deferral tactic.** It gets the three vendors' contracts — the
part most likely to be wrong — into production against real webhooks before the schema, the key and
the UI are built on top of them.

## Findings

### 1. The queue: Postgres alone, and the `SKIP LOCKED` question resolved

**The repo bans `SKIP LOCKED` in three test files**, and the ban is correct where it is written:

- `internal/store/store_pairing.go:253-256`: "`SKIP LOCKED` is wrong (it would silently take a
  DIFFERENT code, which a claim must never do)".
- `internal/store/store_settings.go:18-22`: "no `SKIP LOCKED` (it would silently take a DIFFERENT
  row, which a CAS must never do), and no `FOR UPDATE`, which here would hold a row lock across a
  device's network latency".
- Pinned by forbidden-token lists in `store_device_lookup_test.go:81,169` and
  `store_devices_test.go:127`.

Verified: **`SKIP LOCKED` appears in no production SQL in the tree** — only in those tests'
forbidden lists and in comments explaining the ban.

**For a queue the semantics invert, and the inversion is documented by Postgres itself:**

> "Skipping locked rows provides an inconsistent view of the data, so this is not suitable for
> general purpose work, **but can be used to avoid lock contention with multiple consumers accessing
> a queue-like table**."
> — <https://www.postgresql.org/docs/16/sql-select.html#SQL-FOR-UPDATE-SHARE>

No caller asks for a specific queue row; every worker asks for "the next due one, whichever it is",
so "silently take a different row" *is* the work distribution. The invariant that replaces it is
**a row is never handed to two workers at once**.

**River draws exactly the line lever needs, in one file.** Its `river_job.sql` uses a CTE with
`FOR UPDATE SKIP LOCKED` for `JobGetAvailable`, and **plain `FOR UPDATE`, no SKIP LOCKED**, for
`JobCancel` and `JobDelete`
(<https://github.com/riverqueue/river/blob/master/riverdriver/riverpgxv5/internal/dbsqlc/river_job.sql>).
Key-addressed operations take `FOR UPDATE`; "give me work" takes `SKIP LOCKED`. **lever's existing
rule is the same rule applied to the half of the problem lever has today.** The card must therefore
*scope* the ban, not silently bypass it — and the scoping belongs in a comment beside the new
method, because the three test pins will otherwise read as contradictions.

Version floor is not a constraint: `SKIP LOCKED` is PG **9.5**
(<https://www.postgresql.org/docs/9.5/release-9-5.html>) and lever's floors are 13/14
(`docs/decisions/0003-…:127`).

**Two SQL traps worth recording now, both from the maintainers:**

- A scalar subquery with `FOR UPDATE` may be **re-executed per outer row**, so the outer `UPDATE`
  can affect more rows than the subquery's `LIMIT` — Tom Lane: "you're using `FOR UPDATE` on a table
  that's being modified concurrently (including by this query itself), and therefore the guarantee
  disappears" (<https://dba.stackexchange.com/questions/347785/subquery-re-evaluation/347796>).
  **Batch claims go in a CTE**, which is what River does.
- `ORDER BY … id` needs the `id` tiebreaker for a total order (River's claim is
  `ORDER BY priority, scheduled_at, id`), and **no `OFFSET`** — Postgres warns "rows skipped over by
  `OFFSET` will get locked"
  (<https://www.postgresql.org/docs/16/sql-select.html#SQL-FOR-UPDATE-SHARE>).

**The claim must commit before the send.** With `MaxConns = 10` (`internal/store/store.go:146`) and
a 10 s send deadline (`internal/notify/email.go:38`), holding a claim transaction across
`client.Data()`+`Close()` would pin 1 of 10 connections per notification and pin the xmin horizon
behind it. River's docs make the general point: "A long-lived transaction will tie up a Postgres
backend while it's open, and will contribute to database bloat"
(<https://riverqueue.com/docs/reliable-workers>).

**Throughput is not the constraint, and it is worth saying so plainly.** Postgres queues do 10⁴–10⁵
jobs/s (River's author measured ~10k/s on a MacBook Air, <https://brandur.org/river>; an independent
benchmark measured 10.9k/s, <https://hardbyte.github.io/postgresql-job-queue-benchmarking/benchmarks>;
awa's ADR names the broker threshold at *millions*/s,
<https://github.com/hardbyte/awa/blob/main/docs/adr/001-postgres-only.md>). lever's binding
constraint is **the 10-connection pool and a 10 s SMTP deadline** — at 200 ms per send, 10
connections is ~50 notifications/s, three orders of magnitude below Postgres. **Postgres is not the
bottleneck at any plausible lever volume.**

**What Postgres alone genuinely cannot give:** cross-process wake-up without polling (`LISTEN/NOTIFY`
is at-most-once, 8 KB, no backlog — <https://www.postgresql.org/docs/current/sql-notify.html>),
fan-out to independent consumers, durable ordering across queues, replay/history. **None of the four
applies to lever.** And `pgmq`, the one option that packages this as an extension, needs
`CREATE EXTENSION` — which nothing in lever's migrations does today — and supports PG 14–18
(<https://pgxn.org/dist/pgmq/1.13.1>), so it would add a C extension and raise the effective floor.

### 2. The queue's shape, assembled from five implementations

**Minimum column set** (intersection of River, pgmq, Asynq, Solid Queue, graphile-worker):

```
id, user_id, kind, status
not_before        timestamptz NOT NULL DEFAULT now()   -- River's scheduled_at
attempts          int  NOT NULL DEFAULT 0
max_attempts      int
last_error        text                                 -- a CLASS, never err.Error() — see §6
locked_until      timestamptz                          -- the lease
dead_lettered_at  timestamptz
created_at        timestamptz NOT NULL DEFAULT now()
```

**No `to_addr`, no `subject`, no `body`.** The row stores `user_id` and `kind` and resolves the
address at delivery through the existing `notifyAddressSQL` gate
(`internal/store/store_users.go:239-242`). This is the single most valuable schema finding: a
plaintext `to` column would **void the at-rest property for one column** — a `pg_dump`, snapshot,
WAL archive or replica would yield every human's email address, which is exactly the leak
`internal/settings/settings.go:9-20` argues the cipher prevents. Storing `user_id` keeps that
property intact, needs no new key, and is arguably *more* correct: ADR 0008 §5 makes `users.email`
mutable, so an address that changes between enqueue and delivery should be re-resolved, not
frozen.

**Two terminal stamps, not a status enum** — or, if a status column, a `CHECK` tying it to the
terminal timestamp. lever's schema has **no `CREATE TYPE` and no `CHECK` in any of its eight
migrations** (verified); every state in the repo is a nullable timestamp (`devices.revoked_at`,
`pairing_codes.consumed_at`, `sessions.expires_at`). A `status text CHECK (…)` would be the first of
its kind and needs its own argument in the migration file. River's alternative is the citable
precedent: `discarded` + `finalized_at`, tied by a CHECK constraint — **`discarded` *is* the
dead-letter state**, and there is no separate `dead_lettered_at` column in River's schema.

**Indexes**, partial, in lever's own `pairing_codes_live_idx` shape
(`internal/store/migrations/0001_init.sql:57-59`):

```sql
CREATE INDEX … ON <table> (not_before, id) WHERE status = 'pending';
CREATE INDEX … ON <table> (locked_until)   WHERE status = 'sending';
```

Note this **inverts a standing rule**: `docs/research/…` and `0002_users_and_owner.sql:117-119` both
say "no index without a reader", and a dead-letter index has no reader today. A dead-letter
inspector *is* the reader, so the rule permits it rather than forbidding it — worth naming because
it is the first time.

**Lease / stuck recovery — three philosophies, pick one in writing:**

| Model | Who | Recovery bound | Cost of being wrong |
|---|---|---|---|
| Lease column + sweeper | pgmq (`vt`), Asynq (30 s, heartbeat) | the lease | a slow-but-alive worker is rescued wrongly |
| Attempt-timestamp horizon | **River OSS** (1 m timeout, 1 h rescue) | `RescueStuckJobsAfter` | a duplicate |
| Fail-don't-retry on process death | Solid Queue (5 min → `ProcessPrunedError`) | the threshold | **the notification is lost** |

The third is wrong for an outbound queue. **The second is the cheapest that preserves at-least-once**
and needs only `locked_until`, which lever wants anyway for "how long has this been pending".
River's own warning governs the number: "Setting a value too low will result in more duplicate
executions" (<https://riverqueue.com/docs/maintenance-services>). lever's send is bounded at 10 s
(`email.go:38`) plus a 10 s dial (`email.go:24`), so **60 s** cannot fire on a live sender except
under a genuinely wedged process.

**Dead-lettering.** Every library *retains* dead rows rather than deleting them: Asynq archives
("for debugging and inspection purposes", manually replayable), Solid Queue writes a
`solid_queue_failed_executions` record, pgmq archives, River's JobCleaner keeps `discarded` for
**7 days** then deletes (<https://riverqueue.com/docs/maintenance-services>). Azure's definition is
the canonical one — messages "can then be removed from the DLQ and inspected", and "cleanup needs an
owner and a retention policy"
(<https://learn.microsoft.com/en-us/azure/service-bus-messaging/service-bus-dead-letter-queues>).

**Four distinct dead causes, and only one of them is "budget exhausted":**

| Cause | lever precedent |
|---|---|
| Attempt budget exhausted | `RetryAttempts = 3` |
| Permanent provider verdict (HTTP 4xx, 5xx SMTP, `535` AUTH) | RFC 3463 §3 via `retry.go:26-33` |
| **Config fault** (`ErrNotConfigured`) | `retry.go:33-36` — "re-attempting it three times just delays the same answer" |
| Malformed message (`Validate()`) | `retry.go:36-38` — deterministic |

The last three should dead-letter on **attempt 1**, not 3. A Slack webhook that says "revoked" will
never succeed, exactly as `retry.go` already refuses to retry `ErrNotConfigured`. And the fourth
class — post-`DATA` ambiguity — is **unclassifiable from information lever has**, and a queue does
not dissolve it, it *relocates* it.

**A retained dead row is durable PII in a tree that already flags recipient addresses in logs as a
problem** (`internal/server/notifications_log_test.go:15-21`: "THE SECRET HERE IS NOT A KEY AND NOT
A CIPHERTEXT. It is a PERSON'S EMAIL ADDRESS"). River's 7-day `DiscardedJobRetentionPeriod` is the
citable precedent for bounding it. AWS's guidance is the same shape with a longer tail: **retention
longer than the source queue** (4 d source → 14 d DLQ), and **alarm on arrival** — "a DLQ nobody
watches is a log nobody reads"
(<https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-dead-letter-queues.html>).

**Backoff.** lever's current ramp is *linear with equal-ish jitter* (`retry.go:362-372`), which is
right for a 2.25 s budget. For a queue it is the wrong shape. AWS's *Exponential Backoff And Jitter*
is the authoritative source, and its conclusion is that **Full Jitter** — `random(0, min(cap,
base·2^n))` — beats Equal Jitter, which "does slightly more work than 'Full Jitter', and takes much
longer" (<https://aws.amazon.com/blogs/architecture/exponential-backoff-and-jitter>). **Do not "fix"
`retry.go`'s ramp** — it is correct for a synchronous notifier and is pinned numerically by
`retry_timing_test.go:91`.

**Retry budgets are over-engineering here and should be refused in writing.** Google SRE ch. 21 and
the AWS SDK's token bucket both bound retry volume as a fraction of request volume; at single-digit
notifications per hour, a token bucket adds state, a sweeper and a test surface to bound a load that
cannot occur. **The per-row attempt cap *is* the budget** — the same thing SQS's `maxReceiveCount`
is.

**Cost of hand-rolling, stated rather than hidden:** no UI, no periodic-job scheduler, no
`unique_key` insert-time dedupe, no cross-language client, and the retry/rescue/dead-letter state
machine is lever's bug to find. Plus: River runs clients *inside* the process, which collides with
`AGENTS.md:111-113`'s boot property, and would install a `river_job` table whose schema lever does
not own.

### 3. The three channels: contracts verified, and two corrections to my own brief

All three are single-`POST` JSON/form calls. The full table:

| | Success | Retryable | Permanent |
|---|---|---|---|
| **Discord** | `200` + message, or **`204`** when `wait=false` (the default) | `429` (honour `Retry-After`/`retry_after`), `502`, `5xx` | `400`, `401`, `403`, **`404` — "you should not attempt to use it again"**, JSON `50027`, `50035` |
| **Slack** | `200` + plain-text **`ok`** | `429` + `Retry-After` | everything else — `400 invalid_payload`, `403 action_prohibited`, `404 channel_not_found`, `410 channel_is_archived`, `500 rollup_error`, and every named error string |
| **Pushover** | `200` + **`status: 1`** | `500`/no-reply, **but ≥5 s later** | every `4xx` and every `status != 1` — "**repeating your same request will not work, no matter how many times you retry it**" |

**Correction 1 — Pushover's error object is `{status, errors[], request}`, not `{success:false,
request, message}`.** No `success` field exists in the official docs, and a live probe confirmed it:
`POST https://api.pushover.net/1/messages.json` with an invalid token returns `HTTP 400`,
`{"token":"invalid","errors":["application token is invalid, …"],"status":0,"request":"…"}`. The
response **echoes the offending parameter *name***, so a logger that dumps the body dumps a field
named after a secret.

**Correction 2 — Pushover publishes no per-second or per-minute request rate.** The only published
concurrency figure is **≤ 2 simultaneous TCP connections**; the only per-time numerics are the
**5-second floor after a 5xx** and the **monthly quota** (10,000 free / 25,000 Team, reset at 00:00
Central on the 1st, 429 until then). Community "600 requests/min" figures belong to other products.
**A per-minute constant must not be encoded.**

**Three traps that will bite a naive implementation:**

1. **`*url.Error` leaks the credential.** `http.Client.Do` wraps failures as `&url.Error{Op, URL,
   Err}` where `URL` is the full request URL — and for Discord and Slack **the URL path *is* the
   token**. Any `fmt.Errorf("notify: slack: %w", err)` therefore prints a working credential. This
   leak path does not exist for SMTP, which is why lever has never had to face it. Pushover is
   immune (credentials travel in the body).
2. **Slack's success body is not JSON.** `json.NewDecoder(body).Decode(&v)` on `ok` returns
   `invalid character 'o'` — a failure that *looks* like a transport error and would be classified
   retryable by `retry.go`'s existing arms.
3. **Discord's invalid-request ban counts 401/403/429 at 10,000 per 10 minutes**, and Discord's docs
   warn that repeated `404`s earn a temporary restriction. **A retry loop that ignores `retry_after`
   can turn a burst of alerts into an IP-level outage** — for lever's own egress, taking every
   channel down.

**Pushover's `priority: 2` interacts with a queue and must be avoided for now.** Emergency priority
*requires* `retry` (≥30 s) and `expire` (≤10800 s), capped at 50 retries, and Pushover then
re-sends the **same** message server-side until acknowledged. A client-side retry would create a
*second* message, and acknowledgement semantics need a `receipt` column lever does not have.
**Use `priority: 0` (or 1) for both kinds**; `priority: 2` belongs to a card that also adds receipt
storage.

**Rate limits, all verified:** Slack — "no more than one message per second per channel, whether a
message is posted via `chat.postMessage`, an incoming webhook, or one of the many other ways".
Discord — no published number, buckets keyed on `webhook_id + webhook_token`, and "rate limits should
not be hard coded into your app". Pushover — ≤2 concurrent connections plus the monthly quota.

**Consequence worth designing around: one worker, one in-flight send per channel, honouring
`Retry-After`, is both simpler and safer than a worker pool.** The rate limit and the queue become
the same mechanism.

**Formatting is a non-issue for today's prose.** The subject and body are two fixed literal pairs
chosen by a `switch kind` (`internal/server/handlers_notifications.go:217-227`), and
`handlers_notifications.go:14-22` records that "the standard library's template package is imported
by no Go file in the tree". The only escaping any channel *requires* is Slack's `&`/`<`/`>` → HTML
entities, and even that only matters if prose ever varies.

**Testability: no channel publishes a sandbox or a test-send endpoint.** Pushover comes closest with
two *non-consuming* credential checks (`apps/limits.json`, `users/validate.json`) — perfect for a
probe that must not burn quota, but not delivery checks. lever's existing loopback-fake shape
(`email_smtp_fake_test.go` replaces the dialer; `internal/server` uses `httptest`) is the only way to
test any of the three, and it works for all three.

### 4. Credentials at rest: the cipher is right, the key is the contested part

`internal/settings/settings.go` is the in-tree pattern and it is a good one: AES-256-GCM, a
per-user DEK derived by HKDF-SHA-256 with a **versioned domain label** (`dekSalt =
"lever-settings-v1"`, `dekInfoPrefix = "user-settings/"` + userID), a **length-prefixed AAD** binding
`userID`, a version byte in the envelope, and every import standard library — which is why it cost
zero dependencies.

**The shape transfers cleanly.** A credential wants a distinct label (e.g. `"lever-channel-v1"`),
and an AAD binding `userID` **and** the channel row key — the swap attack ("an attacker with write
access can swap row A's credential into row B and your service will happily use it") is exactly what
length-prefixed AAD prevents. Precedent is unanimous in the field: Silo (`enc:v1:`, HKDF with a
"versioned domain label", AAD `table:column:<row key>`, and it explicitly covers notification
webhook URLs), Gitea (`[security] SECRET_KEY` over Actions secrets and 2FA seeds), Paimos
(`secretvault`, per-domain subkeys), Polar (`EncryptedString` + a deterministic hash column for
anything looked up), and QuantumAtlas — **the closest analogue, per-user third-party keys entered on
a dashboard**, where "an exfiltrated `pb_data` alone does not leak the stored third-party keys.
Rotating the system PAT invalidates stored keys; they surface as decryption failures and users simply
re-enter them."

**But the key custody is a real fork, and the arguments against silently reusing
`LEVER_SETTINGS_MASTER_KEY` are strong:**

- **It attaches a *new* permanent failure mode to an *old* key.** Today losing the key loses "every
  user's settings document permanently" (`0006_settings_sync.sql:163-167`). Reused, it would also
  silently disable every human's Discord/Slack/Pushover delivery — and board card **#35** is already
  open on the rotation debt ("no re-wrap path, no key inventory, and losing
  `LEVER_SETTINGS_MASTER_KEY` loses every user's settings permanently").
- **Re-wrapping a *credential* has no safety net.** Losing it means a human must re-type their
  webhook. Gitea is the cautionary tale: "**no built-in key-rotation support**
  (go-gitea/gitea#16832, open since 2021) — swapping the key the naive way silently orphans all of
  that data."
- **The repo's own precedent is to *not* fuse trust models.** `internal/sync/vault.go:32-41` refuses
  to share a package with `internal/settings`: "Sharing a package would fuse two lifetimes… The
  duplicated shape — an AEAD, an AAD builder, a length guard — is the cheaper cost." A channel
  credential is a **third** trust model: operator-rooted, server-readable, **third-party-facing** —
  worse than the settings case, where the plaintext goes back to the owner's browser.

**On "no new `LEVER_` variable" — the convention does not extend to secrets by its own stated
ground.** ADR 0008 decision 7 justifies the rule with "nothing branches on the value". A credential
cipher is the opposite: `LEVER_SETTINGS_MASTER_KEY` already proves the tree will add a `LEVER_`
variable for a secret, complete with a validator that never echoes the value
(`config_validate.go:187-226`) and `Safe()` masking. **The distinction is decision-readability, not
"secrets never get variables."**

**Two non-negotiables from the vendor source regardless.** Slack's own security guidance:
"**No echoing** — Never expose tokens… to the end user, especially in error messages or by echoing
them back to the UI" and "**Link to owner** — Store tokens in a database linked directly to the
owner" (<https://docs.slack.dev/concepts/security>). The second is already delivered by
`HumanFrom` + the SQL ownership predicate; the first means the channels form must render a *masked*
value, never the stored one.

### 5. Open question 1 — fan-out or per-kind routing?

Six products surveyed, read as a progression rather than a menu:

| Product | Model |
|---|---|
| **GitHub** | Per-channel checkbox matrix over a relationship tier, plus per-event checkboxes |
| **Alertmanager / Grafana** | A **routing tree**: matchers over labels → receiver, `continue`, children inherit. Grafana splits the nouns: a *contact point* is where, a *policy* decides which |
| **PagerDuty** | service → escalation policy, plus **urgency** changing *how*, not *where* |
| **Home Assistant** | Destination-first; the automation chooses the target; severity routing is a **user-written template** |
| **n8n / Node-RED** | One error workflow, branch by a hand-written Switch/IF on name or tag |
| **Slack-adjacent SaaS** | Per-event row: an Enabled toggle + a channel picker, defaulting to one default channel |
| **ntfy** | **No routing at all** — the topic is the destination *and* the credential; priority rides on the message |

Four rules the evidence supports:

1. **Every product separates destination/credential from the routing decision.**
2. **Fan-out-to-all-enabled is the universal DEFAULT**; per-destination suppression is the override.
   Nobody ships "pick one channel" as the default.
3. **Routing keyed on event kind exists only where there are many kinds** — GitHub's matrix is ~10
   checkboxes, the SaaS products 3–10 event types, Alertmanager matches over an arbitrary label set.
   **None of them has two.**
4. **Priority/severity is a message property, not a channel property**, in every product that has it.

**Answer: fan-out is the default. A per-(human, channel) boolean is the whole model. A per-kind
column is defensible as an *exclusion*, never as a routing tree.** At two kinds the matrix is 2 × N
— which is a boolean per channel, i.e. GitHub's channel column and ntfy's shape. A routing tree with
matchers, inheritance and `continue` would be schema for a query lever cannot express with one
two-valued label, and **every product that has one has users who author the routing logic** — lever's
users do not author YAML for a control plane.

The genuinely expensive part of this question is *not* the schema. It is that `Deps.Notifier` is one
never-nil notifier chosen at boot from configuration (`cmd/lever/main.go:363-372`), and
`handlers_notifications.go:59-63` explicitly refuses a "no notifier" 503 branch. Per-user channels
turn "the notifier" into "the notifier **for this send**".

### 6. Open question 2 — dead-letter retention and inspection

**Retention: 14 days, purged by the existing sweeper set.** AWS's guidance is a longer tail on the
DLQ than on the source queue; River's is 7 days. Azure is explicit that unbounded accumulation is the
failure mode and that "cleanup needs an owner and a retention policy".

**Inspection: a log line and a documented `psql` query — no web UI in this card.** Three reasons,
each grounded:

1. **No authorisation answer exists.** `internal/web` has six templates, all behind
   `RequireHumanSession`. A DLQ page raises "which human may see *other humans'* notification
   failures?" and lever has no role model to answer it with. `devices.scope` (ADR 0005) is a device
   credential permission and its ADR explicitly rejected putting a taxonomy inside it.
2. **The honest signal needs no metrics.** lever has no metrics today (board card #15 is open). A
   **one-line ERROR log per dead-letter transition** carrying `kind`, `user_id`, `attempts` and the
   error's *type* is greppable with
   `journalctl -u lever -o cat | jq 'select(.msg=="notifications: parked")'`, and a fixed
   `dead_letters: N` in the boot line tells an operator on every restart whether anything is waiting.
3. **`/readyz` must NOT gain a queue field.** `handlers_readiness.go:9-20,41-44` scopes readiness to
   "can this process serve the DB-dependent requests", and `handlers_health.go:38-41` names the rule:
   a probe asking "should traffic be routed here" must not be answered by a backlog. **A queue
   backlog is not unhealthiness.**

**`last_error` is simultaneously a leak surface and the operator's only diagnostic, and the
resolution is a classification, not a string.** It should hold a small fixed vocabulary
(`http_4xx`, `http_5xx`, `http_429`, `timeout`, `dns`, `refused`, `tls`, `channel_disabled`) plus the
status class and attempt count — **never `err.Error()`**, because `url.Error.Error()` embeds the full
URL and for two of the three channels that URL *is* the credential. The in-tree precedent is
`errLogNotifyFailed`, which renders `fmt.Errorf("notifications: %T", err)` — the error's **type and
none of its text** (`handlers_notifications.go:316-330`).

### 7. What reverses, what survives, and the doc debt it creates

**Three of `CONTEXT.md`'s four locked `Notification` properties are amended by this work; one
survives unchanged and must be restated.**

| # | Property (CONTEXT.md:172-199) | Verdict |
|---|---|---|
| ① | "The recipient is resolved, never supplied" | **Amended, narrowed.** The invariant that matters — *a device cannot choose who is notified* — survives if resolution stays server-side and keyed on the caller. But the sentence's second clause is written against email ("a body under lever's own `From:`") and **a Slack webhook has no `From:`**, so the anti-phishing argument must be restated per channel, not inherited. |
| ② | "A miss is a `204` and nothing is sent" | **Amended, and this is the sharpest.** 204 was the answer for "no address"; with a queue it becomes an *acceptance*. The four-cause collapse is an **enumeration defence** and must survive: "no enabled channel" must not become a distinguishable answer, or a dead-letter row leaks which humans have no address. |
| ③ | "The prose is lever's" | **Unchanged — and must be restated, not weakened.** This is the property that makes per-user channels safe, because it is the one keeping a device's words out of lever's identity. **Trap:** a *per-channel* template would be the first `text/template` import in the tree. "Different channels render differently" is already true and already handled by `Message.Kind`; "different channels get different prose" is not on the table. |
| ④ | "One honest submission, not a delivery guarantee" | **Amended — this is the card's whole subject.** Its last sentence ("There is no queue, no outbox and no `202`") is a factual claim about the tree, and the tree already pre-authorises the amendment: "**202 becomes correct the day a queue lands**" (`docs/research/notifications-v1-delivery-and-contract.md:216`). But "not delivered, not bounce visibility" **stays true** — a queue gives lever's own send outcomes, not the far side's. |

**The amendment mechanism is already established**: `CONTEXT.md:141-145` amended "There are no
passwords anywhere" for the encryption password — "*hereby **amended, deliberately and with a
record**, rather than quietly contradicted*". Do the same, and add an `amended:` key + `## Addendum`
to ADR 0008, whose decisions 1 (recipient = the OIDC email) and 7 (no new `LEVER_` variable) are the
two a new ADR must name.

**Twenty-two doc/comment claims become false the moment a queue lands.** The load-bearing ones:

| Claim | Where |
|---|---|
| "No queue, no outbox, no background delivery goroutine, and no 202." | `internal/server/handlers_notifications.go:67-69` |
| "There is no queue, no outbox and no `202`…" | `CONTEXT.md:194-195` |
| "a 3-attempt policy loses to a greylisting receiver BY DESIGN … not a defect to fix by lengthening the budget" | `internal/notify/retry.go:111-116` |
| "few enough that **a handler is not held for a minute**" / "2.25 s … inside any handler budget" | `retry.go:104-106`, `:124-126` |
| "`Send` runs on **request goroutines**" | `ARCHITECTURE.md:261`; `notifier.go:74-75` |
| "A new channel therefore needs **no handler change**" | `ARCHITECTURE.md:273-275` |
| `internal/notify` does not own "who decides to notify, **or when**" | `ARCHITECTURE.md:113` — a queue owns *when* |
| "**ONE seam is left open** … the **four** background sweepers" | `ARCHITECTURE.md:104`, `:373-377` — five now |
| "the group's request-side throttle is 5 s of queueing … a submission that outlives the budget it sits inside" | `internal/notify/email.go:29-33` |
| "a second file would earn its place **when an outbox … made the subject real**" | `internal/store/store_users.go:26-29` — the trigger fires |
| `Notifier`'s "_Avoid_: **webhook** (lever does not call out to a URL a client registered)" | `CONTEXT.md` — **the stated reason becomes literally false** and must be rewritten, not deleted |

**Tests that break by type, not by behaviour** — worth naming so nobody is surprised:

- `cmd/lever/main_test.go:283-317` asserts `app.notifier.(*notify.Retry)` → `retry.Inner().(*notify.Email)`.
  A queue or a fan-out installed between them breaks it by type.
- `internal/server/handlers_notifications_test.go:109-112` asserts `len(sent) != 1` with the comment
  "this route submits one message and **has no queue behind it**".
- `cmd/lever/sweeper_background_test.go:65-69` is "the pin that would fail if a future card added a
  **FIFTH sweeper** and forgot to join it".
- **Migration count pins live in TWO files**, both hard-coding `8`:
  `migrations_test.go:201` and `migrations_email_test.go:114`. Updating one leaves a green build with
  a stale assertion, and neither is discoverable by grepping for "migration count".
- `internal/server/scope_resolver_test.go:502` pins `len(protected) != 11`; any new `/v1` leaf needs
  a `routeScopes` key or it answers **503 `route scope is not declared`** to everyone.
- `internal/web/render_test.go:37-58`'s page list is a **hand-typed literal that has already gone
  stale twice** — its own comment at `:42-45` says so.

### 8. Cost, verified against the tree

**File sizes — two files are within ~30 lines of the tripwire and both are in the blast radius.**
`AGENTS.md:82-84` requires the split **in the same commit** that grows it:

| File | Lines | Headroom |
|---|---|---|
| `cmd/lever/main.go` | **573** | 27 |
| `internal/server/handlers_notifications.go` | **566** | 34 |
| `cmd/lever/sweepers.go` | 428 | — |
| `cmd/lever/web.go` | 532 | — |

A worker builder, three channel builders, their config and the website adapter all land in or near
these. `cmd/lever/sweeper_claim.go` is the in-tree precedent for splitting a subject *out* of
`main.go` rather than appending, and its header records the rule for the header itself: "a number in
a header is stale the first time the file is edited".

**A new `LEVER_` variable costs 6 edits across 4 files, not "~7 across five".** Traced end to end
against `LEVER_PAIRING_SWEEP_INTERVAL`: `config.go` ×3 (field, `Safe()` entry, key constant),
`config_load.go` ×2 (default literal, `l.field`), `.env.example` ×1, `README.md` ×1 — **7 counting a
new `config_<subject>_test.go`**, which every existing knob has. **`config_validate.go` is NOT a site
for a duration knob** (no sweep key appears in it), so ADR 0008 decision 7's "roughly seven
mandatory edits across five files" is directionally right and wrong in its file list. The claim is
also unenforced — no test, CI step or doc outside that one ADR sentence mentions it.

**But a queue cadence is the case where the knob IS justified**, because unlike a send timeout, a
worker tick interval is "a number a decision reads" — and both existing sweepers read theirs from
config and handle zero by waiting on `ctx` (`sweepers.go:71-89`, `:282-300`). **Do not add knobs for
backoff, attempts or retention** — `retry.go:88-98`'s stated ground applies exactly.

**The worker must follow a rule stated in four files.** `cmd/lever/sweepers.go:16-20`: "**WHY
internal/server MUST NEVER START ONE OF THESE.** … A sweeper started in the server package would
outlive the store it sweeps, which is a **use-after-close rather than a leak — and no health check
shows it**." Concretely, a queue worker must:

1. Block until `ctx` is done and **return `ctx.Err()`** (`ratelimit/sweep.go:133-149`).
2. Be started and joined by `runBackgroundSweepers` — a fifth `chan error`, a fifth `joinSweeper`.
3. Be nil-able with a logged no-op, and **not panic on a zero interval** (`time.NewTicker(0)` panics,
   and the no-database boot must survive).
4. Be reached through a **capability interface** naming the method, with the typed-nil conversion in
   a named function (`pairingSweeperFor`, `sweepers.go:190-203`) — an inlined assertion produces a
   non-nil interface holding a nil pointer, and a goroutine would be started to sweep it.
5. **Drain, not drop**, inside `LEVER_SHUTDOWN_TIMEOUT`, joined before `defer a.store.Close()`
   (`main.go:437-449`). A queued intent dropped at shutdown is a silent loss — "worse than a failed
   one" (`notifier.go:86-89`). Note the tree's own caveat: `context.WithoutCancel` keeps the
   *deadline*, so the guarantee holds only while `run`'s context carries none.

**An un-migrated schema is reachable** — `run()` never calls `migrations.Up`, so a deployment can
boot against a schema with no queue table. **A worker must treat its absence as "disabled", not as a
crash-loop**, and the enqueue path must fail the same way, or lever accepts notifications into a
table it cannot read.

### 9. Outbound HTTP: the new security surface, and the fix that removes it

Today lever makes **no outbound HTTP from `internal/notify` at all** — verified: `grep net/http
internal/notify/*.go` (non-test) returns nothing. Its only egress is SMTP to an operator-configured
relay and HTTPS to operator-configured OIDC issuers. **A Discord/Slack/Pushover channel breaks both
invariants at once**: lever becomes an HTTP POSTer, and if credentials are per-user, the destination
could in principle be named by user input.

**OWASP's SSRF sheet splits the defence into two cases and says they "are very different"**
(<https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html>):
Case 1 is "the application can only reach identified and trusted applications — the allowlist
approach is available"; Case 2 is arbitrary destinations. **This card is Case 1 by construction**:
the legitimate destinations are three fixed hostnames.

**Recommendation: pin the hostnames in code and configure only the credential.** Then SSRF is
structurally impossible rather than guarded against — which matters in a tree where **gosec is not
enabled** and, as `notifications_log_test.go:19-21` records, "nothing in the build checks". The
argument in one line: it converts "compromised account ⇒ lever attacks your internal network" into
"compromised account ⇒ lever sends Discord a lot of messages", and the second is bounded by the
vendor's own 429.

Three rules from the sheet that apply regardless:

- **"Do not accept complete URLs from the user because URL are difficult to validate and the parser
  can be abused."**
- **"Disable the support for the following of the redirection in your web client."**
- Normalise hostnames to lowercase ASCII and compare for **exact equality** — never suffix matching,
  where `discord.com.evil.tld` passes `HasSuffix(host, "discord.com")`.

**Go follows redirects by default, with no host check — verified from the stdlib source.**
`Client.CheckRedirect` doc: "If CheckRedirect is nil, the Client uses its default policy, which is to
stop after 10 consecutive requests", and `defaultCheckRedirect` is literally a counter —
`if len(via) >= 10 { return errors.New("stopped after 10 redirects") }; return nil`. The one
mitigation is narrow: sensitive headers are dropped "when following a redirect to a domain that is
not a subdomain match" — but that protects *headers*, and **Discord/Slack webhooks authenticate via
a URL path token, not a header**, so header-stripping is worth nothing here.

**Two recent advisories on exactly this shape**, both involving Slack and Discord webhook nodes:

- **CVE-2026-100858** (CVSS 7.6 HIGH), `heym` < 0.0.109: SSRF in the "Slack, Discord, and Crawler
  workflow nodes … using an unguarded HTTP client … **the credential API validates only that the URL
  is non-empty**", giving non-blind SSRF to loopback, private, link-local and cloud-metadata
  endpoints.
- **CVE-2026-46548**, NocoDB < 2026.04.1: "the request-filtering-agent SSRF protection was
  non-functional in the four notification webhook plugins (**Slack, Discord**, Mattermost, Teams)".

The shared lesson, and the rule to write down: **the guard must live on the client, not on the input
validation, and both are needed.** Concretely: `CheckRedirect: func(…) error { return
http.ErrUseLastResponse }` on every notify client, an explicit `Timeout` (10 s, matching
`sendTimeout`), a bounded body read, and **no `InsecureSkipVerify` with no env var that turns it
on**.

**DNS rebinding: argued, deliberately not built.** The OWASP sheet is explicit that "Domain
allowlisting alone does not prevent DNS rebinding", and the remedy is a `DialContext`/
`ControlContext` that validates resolved IPs while preserving the hostname for SNI and certificate
verification. **For three fixed, public, non-user-controllable hostnames that is not worth building —
but the reasoning must be written where the next reader meets it**, because "we pinned the hostname,
therefore the resolved IP is trusted" is a claim a future reader will otherwise assume was enforced.
The in-tree precedent for that kind of block is `handlers_notifications.go:57-72`'s "WHAT THIS FILE
DOES NOT DO, settled rather than omitted".

**The queue creates a denial-of-service shape that did not exist before.** Today `POST
/v1/notifications` is bounded only by `ThrottleBacklog(256, 128, 5s)` — a *concurrency* bound, which
`docs/research/notifications-v1-delivery-and-contract.md:232-248` already prices as "nothing about
how many emails one device sends over an hour". **With a queue, one device can fill the queue and
starve every other human's notifications**, and the backlog now survives a restart. The per-device
budget is already filed as a backlog card and stays out of scope — but **the queue-starvation DoS
must be named in the card body**, because the queue makes it worse rather than better.

## Evidence

### Local tree (all verified by reading, plus the four greps in §Findings 8)

`internal/notify/{notifier.go,retry.go,email.go,log.go}` ·
`internal/server/{handlers_notifications.go,routes.go,server.go,scope_resolver.go,handlers_health.go,handlers_readiness.go}` ·
`internal/store/{store.go,store_users.go,store_pairing.go,store_settings.go,store_errors.go}` ·
`internal/store/migrations/{runner.go,0001…0008}` · `internal/settings/settings.go` ·
`internal/sync/vault.go` · `internal/web/{routes.go,render.go,middleware.go,handlers_settings.go}` ·
`cmd/lever/{main.go,sweepers.go,sweeper_claim.go,notifications.go,web.go}` ·
`internal/ratelimit/sweep.go` · `AGENTS.md` · `ARCHITECTURE.md` · `CONTEXT.md` · `docs/api-v1.md` ·
`docs/decisions/0006,0007,0008` · `docs/research/{notifications-v1-delivery-and-contract.md,production-hardening.md}`

### Web (official sources first)

**PostgreSQL** — sql-select (`SKIP LOCKED` semantics and the queue-table sanction, the `OFFSET`
locking warning) · transaction-iso (Read Committed re-evaluation) · release-9-5 (`SKIP LOCKED` floor) ·
btree-implementation (13 dedup, 14 bottom-up deletion) · sql-notify (at-most-once, 8 KB, no backlog)
**Vendor APIs** — discord.com/developers (webhook, message, rate-limits, status codes, oauth2) ·
docs.slack.dev (incoming webhooks, rate limits, chat.postMessage, block kit, formatting, security,
changelog 2016-05-17) · pushover.net/api + /api/receipts + the 2026-04-08 app-limits post ·
**one live probe** against `api.pushover.net` (corrections 1 and 2 in §Findings 3)
**Job libraries** — riverqueue.com docs (reliable-workers, job-retries, maintenance-services,
unique-jobs) + `river_job.sql` and `client.go` at source · rails/solid_queue README ·
hibiken/asynq wiki + pkg.go.dev · pgmq.github.io + pgxn.org · worker.graphile.org
**Security** — OWASP SSRF Prevention, Cryptographic Storage, Secrets Management, Key Management cheat
sheets · NVD CVE-2026-100858, CVE-2026-46548 · Go stdlib `net/http/client.go` read from `$(go env
GOROOT)`
**Reliability** — aws.amazon.com/blogs/architecture/exponential-backoff-and-jitter · Google SRE Book
ch. 21 · AWS SQS dead-letter-queues + SDK retry behaviour · Azure Idempotent Consumer +
dead-letter-queues · RFC 3463, RFC 5321, RFC 6647, RFC 9110
**Go modules** — `proxy.golang.org` `@latest`/`@v/<ver>.mod` and the GitHub API for `riverqueue/river`
(v0.51.0 `go.mod`, MPL-2.0), `slack-go/slack` v0.36.0, `bwmarrin/discordgo` v0.29.0,
`gregdel/pushover` v1.4.0, `MicahParks/pushover` v1.0.0, `arcanericky/pushover` v1.0.7,
`invisiblethreat/go-pushover`

**Credibility notes.** Vendor developer docs and PostgreSQL's own docs are primary and carry the
contract claims. River's SQL and `go.mod` are read at source. Pushover's error shape and rate-limit
absence were confirmed by live probe rather than by a third party. **Everything else is secondary**:
Discord's "~5 requests per 2 s per webhook" is community measurement (Discord publishes no number and
says not to hard-code limits); the graphile-worker and Solid Queue numbers came via comparison sites;
the Postgres-queue benchmarks are third-party hardware. Blog-sourced claims are marked as such in the
angle transcripts and are not load-bearing on any recommendation.

## Unresolved contradictions

**1. `SKIP LOCKED` is banned in three test files and is the right primitive here.** Resolved *in
principle* by River's own asymmetry (§Findings 1) — key-addressed ops take `FOR UPDATE`, "give me
work" takes `SKIP LOCKED` — but the resolution is not yet *recorded*. Whoever writes the migration
must scope the ban in a comment, or the three forbidden-token pins read as contradictions to a
correct implementation.

**2. Zero duplicates vs at-least-once.** `retry.go:50-56` records an owner decision; the queue
reverses it by construction and no channel offers an idempotency key to soften it. **Unresolved and
not resolvable from sources — it is the owner's to flip or to keep**, and keeping it means the queue
may not retry across the ambiguous window at all, which is close to not having one.

**3. Where channel credentials live.** Card C (env, deployment-scoped) and card D (per-user, sealed
in the database) are *different cards*, and the card as written asks for D's outcome ("a signed-in
user can configure and receive notifications") without funding D's cost. **Both are defensible; the
tree cannot decide between them**, because D needs a key-custody answer (§Findings 4) that no source
supplies.

**4. `retry.go`'s stated justification stops being true.** `retry.go:22-24` says "retry is not
channel-shaped (a Discord notifier and an SMTP notifier fail differently)". The *principle* survives
— but the *implementation* classifies only on SMTP-shaped errors, so the file's own reasoning now
argues for a change it does not contain. Card B exists because of this.

## Gaps

1. **The owner has never been re-asked about duplicates.** This is the first thing to settle, and it
   gates card A's retry policy. Nothing in the sources can answer it.
2. **No decision on where channel credentials live** (§Contradiction 3). Determines whether this is
   three cards or four, and whether a new secret-at-rest class and a new root key exist at all.
3. **The 202-vs-204 split is undecided.** Today's 204 carries two meanings (submitted; unaddressable
   miss). A queue adds a third ("enqueued, not yet sent"). Whether the real route moves to 202 while
   the probe stays 204, or both move, changes `docs/api-v1.md` §11's status list and every status pin
   in `notifications_*_test.go`.
4. **Revocation semantics for already-enqueued rows.** ADR 0002's no-cache rule is explicit about the
   *token* ("revocation is immediate"); it says nothing about a queued intent naming a `user_id`. Say
   which one is honoured.
5. **Queue-table schema is undesigned** — column list, index shape, retention ownership, and whether
   a status column with a `CHECK` is acceptable in a schema with no `CHECK` anywhere. All of it needs
   arguing in the migration's section comments the way `0008_users_email.sql` argues its five
   sections.
6. **No drain-at-shutdown contract for a worker whose unit of work is longer than a sweep.** The
   `WithoutCancel` precedent keeps the deadline (`sweepers.go:112-125`), so the guarantee degrades
   exactly where a 10 s SMTP send makes it matter.
7. **Metrics are still open (card #15).** If it lands first, the queue's counters belong in its
   hand-rolled registry rather than in log lines — and the two should not be built twice.
8. **River's Postgres floor is not stated as a number in primary sources** ("three most recent
   majors" in the docs; a CI matrix of 14–18 reported second-hand). Immaterial if the library is not
   adopted, and the reason it is recorded rather than dropped.
9. **Nothing was executed.** No `make ci`, no test run, no migration against a database. Every local
   claim is a read of source plus the greps in §Findings 8; every behaviour claim is read, not
   observed. **A `FOR UPDATE SKIP LOCKED` claim-latency measurement under lever's real `MaxConns = 10`
   would replace §Findings 1's inference with a fact**, and the repo's habit supports doing it
   (`docs/research/oidc-subject-scoping.md:277` measured a 200,000-row table on `postgres:16-alpine`).
10. **Discord's numeric webhook rate limit is unpublished** and its total request-body byte cap is
    undocumented. Neither blocks card C, because the rule is to parse the response rather than encode
    a constant.

## Next step

**Settle contradiction 2 and 3 first — both are owner decisions, and together they decide whether
this is three cards or four.** Then plan card A from this report; it is the one that needs no further
decision, and it is the one whose doc debt (`CONTEXT.md` property ④, `ARCHITECTURE.md`'s four
sweepers, the two migration-count pins, `handlers_notifications.go`'s `:67-69` bullet) is only honest
once it lands. Cards B, C and D plan in that order.
