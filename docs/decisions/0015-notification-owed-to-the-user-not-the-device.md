---
status: accepted
date: 2026-12-21
superseded-by:
---

# Queued notifications are owed to the user, not the creating device, and survive device-token revocation

**The evidence base is the immutable external research artifact
`docs/research/notifications-v1-done-when-and-open-gaps.md` at commit
`329b568a64e7d4f2c5f7daacec93191d53209f99`, finding 6 ("Queued rows outlive device revocation"),
read together with `docs/research/notifications-v2-queue-and-channels.md`'s gap #4, which flagged
the same open question without a decision.** That report is cited as an artifact of commit
`329b568`; it is **not present in this branch's `HEAD`** and is not added by this record. Its
`status: current` front matter describes that commit, not the current tree, and it is not edited
here. The report's own §8 classifies "Revocation semantics for queued rows" as **still open — no
decision, and the code does not check**, which is the gap this ADR closes by decision rather than
by code change.

**This record is a tree-refresh adjustment, not a renumbering.** ADR 0014
(`0014-pairing-code-scope-and-the-sync-routes-widened.md`) was free when this card was planned and
is occupied on updated main by the pairing-code scope card, so this record lands as **0015**. No
existing ADR is renumbered, retitled or edited — an accepted ADR is history, and 0005's own rule
("Neither file is edited") is the one this record follows.

**The decision, in one line.** A row in `notification_queue` names a `user_id` and a `kind`, never
a device, so the notification is owed to the **user** and is delivered after the creating device's
token is revoked; revocation is immediate **per request** (ADR 0005) and bounded within one re-check
interval for a **held stream** (ADR 0012), and neither reaches an already-enqueued row — by design.

## Decisions

**1. A queued notification is owed to the user, not to the creating device.**

`notification_queue` carries `user_id text NOT NULL REFERENCES users (id) ON DELETE CASCADE` and
`kind`; it has **no `device_id` column** (`internal/store/migrations/0009_notification_queue.sql`).
The worker's `deliver` re-resolves the recipient address from the owning user and sends; it never
consults the device or its token (`Queue.deliver` in `internal/notify/queue_loop.go`, research finding 6).
The enqueue route authenticates a device, but the durable intent it writes is the **user's**, so
revoking that device between enqueue and delivery does not withdraw the notification. This is the
decision: the queue is a durable outbox for a human, not a per-device message buffer.

**2. Revocation semantics are cited from the ADRs that own them, and ADR 0002 is cited only as
superseded history.**

- **ADR 0005 (`0005-device-token-scope.md`) — per-request revocation.** Verification is a fresh
  `SELECT … WHERE token_hash = $1 AND revoked_at IS NULL` on every protected request with no
  positive cache, so the next request after `RevokeDevice` fails. This is the live, current
  statement of what "revocation is immediate" means in this tree, and it supersedes ADR 0002 in
  full. It governs **requests**, and a queued row is not a request.
- **ADR 0012 (`0012-control-session-push-channel-and-held-connection-revocation.md`) — bounded
  held-stream revocation.** ADR 0002's "immediate" wording is amended for held connections only:
  a held stream is re-checked by device id every 30 s (`ControlDeps.RecheckInterval`, zero meaning
  30 s), and a revoked Target keeps a held stream open for up to one re-check interval. This is the
  live statement for anything that outlives a single request, and it is the correct citation for
  the general principle that lever bounds revocation per surface rather than pretending one
  word covers all of them.
- **ADR 0002 (`0002-device-token-lifetime-revocation-and-scope.md`) — superseded history only.**
  Its "revocation is immediate" sentences were written against requests, before any held connection
  or queue row existed. They are not the citation for queued rows, and quoting them at a queue row
  would be quoting them out of scope — the same correction ADR 0012 records for held streams. This
  record cites 0002 only to name the history it is superseding, never as authority for the
  decision.

**3. No migration, no `device_id`, no delivery-time revocation query.**

This record changes **no schema and no code**. Specifically:

- **No migration.** `notification_queue` keeps its eleven columns; no `device_id` is added, because
  adding one would suggest the row is owed to a device — the exact conflation this ADR exists to
  prevent. The row's owner is `user_id`, full stop.
- **No delivery-time revocation query.** The worker does not re-check `devices.revoked_at` before
  sending, and none is added. A query keyed on a device the row does not name could not even be
  written without inventing a `device_id`; and a revocation check at delivery would make the
  notification's fate depend on the creating device's credential lifetime, which is the device
  ownership this ADR rejects.
- **No change to `NotifyAddress`'s four-cause collapse.** `NotifyAddress`
  (`PG.NotifyAddress` in `internal/store/store_users.go`) still returns one address and one `found` bool, and the
  three causes of a miss — "no email value", "email_verified is not true", "no such user" — remain
  **one indistinguishable answer on purpose**, the enumeration defence ADR 0009 decision 6 restated
  and `CONTEXT.md`'s `Notification` entry pins. This ADR does not touch it, and the queued path's
  parked-row `last_error_class` remains a fixed vocabulary and never a per-human cause.

**4. ADR 0009 remains accepted history, and this record amends nothing in it.**

ADR 0009 (`0009-notification-queue-and-deployment-scoped-channels.md`) decided the queue, the
202, the channels and the retention. Its Consequences close with: *"revocation semantics for an
already-enqueued row are ADR 0002's no-cache rule about the *token*, which says nothing about a
queued intent naming a `user_id`"* — an open question, not a decision. This record answers that
open question forward: the queued intent is owed to the `user_id`, and the token rule does not
reach it. ADR 0009's body, its `status: accepted` and its empty `superseded-by:` are untouched; an
accepted ADR is history, and the correction is recorded here rather than by editing 0009.

## Consequences

- **The residual risk is stated accurately, and it is not "pending rows are purged".** A pending
  (or sending) row **cannot be withdrawn by operator action**: there is no route, no SQL statement
  and no sweeper arm that deletes a non-terminal row on a device's behalf. `purgeNotificationsSQL`
  (`internal/store/store_notify_queue_rows.go`) is
  `DELETE FROM notification_queue WHERE finalized_at < $1 AND status IN ('sent', 'dead')` — it
  removes only old **sent/dead** rows that carry a `finalized_at`, and by ADR 0009's second CHECK
  (`(status IN ('sent','dead')) = (finalized_at IS NOT NULL)`) a pending row never has one, so the
  retention purge **never touches pending rows**. Pending rows are removed only by two paths:
  **owner deletion**, via `user_id … REFERENCES users (id) ON DELETE CASCADE`
  (`0009_notification_queue.sql`), or **parking**, after which the row becomes `dead` with a
  `finalized_at` and is purged once it is older than `QueueDeadLetterRetention` —
  **14 days** (`QueueDeadLetterRetention` in `internal/notify/queue_policy.go`, swept after each
  batch by `Queue.DrainOne` in `internal/notify/queue_loop.go`). This
  record does **not** claim the purge removes pending rows, and a reader who believes it does has
  misread the predicate.
- **A device revoked between enqueue and delivery still produces its notification.** That is the
  decision, not a defect to be quietly fixed later: the row is the user's, and the user is owed it.
  The cost is stated rather than hidden — a device that is revoked because it was lost or
  compromised cannot stop a notification it already triggered, and the user receives mail they did
  not ask for from that device. The alternative (a delivery-time revocation query) is rejected in
  decision 3 because it would make the user's notification hostage to a device credential.
- **The two live revocation citations do not compose into a queue rule.** ADR 0005's per-request
  immediacy and ADR 0012's bounded held-stream re-check are both about credentials in use; neither
  speaks to a row that names no credential. Anyone who needs "a revoked device stops its queued
  notifications" must treat that as a new requirement with its own evidence, not as something
  ADR 0005 or 0012 already decided.
- **`CONTEXT.md` is not edited by this record.** Its `Notification` entry already carries the
  four properties ADR 0009 amended (recipient resolved never supplied, the 204/202 split, the
  four-cause collapse, the durable outbox). None of those four properties is contradicted by
  "owed to the user, not the device" — the entry already says the recipient is the owning
  human's, resolved server-side — so no specific `Notification` pointer is needed here. If a
  future card adds a fifth locked property about queue ownership, this ADR is the record to point
  at.
- **No code, schema or test changed in this commit.** This is a decision record only; the
  done-when gap it closes ("revocation semantics for queued rows — still open") is closed as a
  *decision*, and any future code change that appears to implement device-scoped withdrawal would
  contradict this record and should be treated as a reopening, not a bug fix.
