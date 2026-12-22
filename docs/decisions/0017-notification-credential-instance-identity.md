---
status: accepted
date: 2026-12-22
amended:
superseded-by:
---

# Notification credential identity is a random incarnation UUID plus a CAS version, with a maintenance-window cutover

**Scope and relationship to earlier records.** This record owns the incarnation identity of
`notification_credentials` and the deployment consequence of that identity. Its evidence base is the external design input
`c61a17f:docs/research/notification-credential-instance-identity.md` on
`feature/notification-credential-identity`; that commit-qualified path is not present on this
branch. The record is a design input and is not added or edited here. ADR 0016
(`0016-notification-credentials-and-queued-routing.md`) remains the accepted record for key custody,
cipher domains, and queued routing; this record extends its schema contract without editing or
rewriting that history. The executable contract is migration 0013
(`internal/store/migrations/0013_notification_credential_instance_ids.sql`) and the store methods in
`internal/store/store_notification_credentials.go` and
`internal/store/store_notification_credentials_identity.go`.

**The decision, in one line.** Each row incarnation receives a database-generated random UUID in
`instance_id`, while the existing `version` remains the revision counter. A create mints a fresh id
and starts at version 1; an update preserves the id and increments the version; a delete followed by
a recreate produces a new id. Updates and deletes require the current `(instance_id, version)` pair,
and there is no version-only fallback. The cutover is a maintenance-window operation, not a rolling
upgrade with old writers.

## Decisions

**1. `instance_id` identifies an incarnation; `version` identifies its current revision.**

Migration 0013 adds `notification_credentials.instance_id` as a `uuid`, backfills existing rows with
`gen_random_uuid()`, adds the unique constraint `notification_credentials_instance_id_key`, and makes
the column `NOT NULL`. New rows are inserted with `gen_random_uuid()` and with the literal version 1.
An update changes the sealed value, `enabled`, `version = version + 1`, and `updated_at`; it does not
change `instance_id`.

The id is concurrency metadata, not a credential or an authentication capability. It does not replace
the existing `(user_id, channel)` ownership predicates, and it does not make the sealed value
readable or writable by a caller who does not already have the owner and channel context. The random
value is an identity fence, not a new secret to rotate.

**2. Every non-create write names both halves of the snapshot.**

The store's create sentinel is version zero with an empty expected id, and it creates only when no
row exists for `(user_id, channel)`. The insert generates the id and writes version 1. A competing
create arrives as a primary-key conflict and is reported as `ErrNotificationCredentialConflict`.

For every other write, a nonzero version requires a valid, non-nil UUID and the SQL predicate must
match all of `user_id`, `channel`, `instance_id`, and `version`. For an update, a mismatch or a
missing matching row returns `ErrNotificationCredentialConflict`; it does not fall back to matching
only `version`. Deletes use the same pair predicate when a row exists: a mismatched existing row is
a conflict, while an absent row can be an idempotent no-op. Updates preserve the id and increment
the version.

The website form carries the instance id and version as metadata, and the store and web layers reject
malformed, nil, or inconsistently paired snapshots. The operator re-wrap reads each row's id and
version and passes both back to the CAS write, preserving the row's `enabled` flag. Thus key rotation
and ordinary preference writes use the same incarnation-aware concurrency contract.

**3. The pair is necessary because version alone cannot identify an incarnation.**

A clear/delete removes the row. A later create at the same `(user_id, channel)` can therefore produce
a new row at version 1. If the write predicate checked only the version, a stale snapshot from the
deleted incarnation could match the replacement row. The random id makes that snapshot fail closed:
the old id does not equal the new row's id. This is the reason for adding the id rather than relying
on the existing counter alone.

**4. The alternatives were considered, and the reasons for not choosing them are recorded.**

The evidence base's options compare as follows. “Not chosen” records this ADR's decision; it does not
claim that every alternative is inherently unsound.

| Alternative | What it could provide | Decision here |
| --- | --- | --- |
| A persistent generation or token column | A persistent value that could distinguish incarnations if every create path allocated and preserved it correctly. | **Not chosen.** A sound generation design would need atomic, never-reused allocation and durable counter/reset rules. It would also require separate lifecycle state and cleanup rules. The insert already has a database-generated UUID, so this design needs no generation allocator. A token used as an authorization capability would be a different design; this id is only concurrency metadata. |
| Tombstone rows instead of physical deletion | Evidence that an incarnation was deleted, potentially preserving its identity for later inspection. | **Not chosen.** Tombstones can preserve identity only while retained. They would retain deleted credential metadata or ciphertext, complicate uniqueness and reads, and require a retention and cleanup policy. Purging them can reintroduce identity reuse unless separate generation state remains. The pair predicate already rejects stale snapshots. |
| Session or ownership binding | A way to limit a write to a particular login or owner. | **Not sufficient as a replacement.** Ownership is already enforced by the `(user_id, channel)` predicates. The same user can hold stale tabs in one authenticated session, and the operator re-wrap has no human session. Session binding therefore cannot distinguish a stale form from another writer within the same owner or session; it can complement the incarnation id but cannot replace it. |
| Lock-only serialization | A way to serialize a read-modify-write sequence with row, table, advisory, or unique constraints. | **Not chosen.** The store uses optimistic CAS and deliberately does not hold `FOR UPDATE` locks across the website's round trip. Locks and unique constraints stop concurrent live-row changes, but cannot preserve identity after physical deletion or provide a client-facing incarnation snapshot. Stronger isolation alone likewise cannot supply that identity. |
| Version-only CAS | Detection of ordinary concurrent updates to an existing row. | **Rejected as the identity contract.** It cannot distinguish a deleted incarnation from a recreated row at the same version, so it cannot provide the required fail-closed behavior. |

The chosen random UUID plus version is therefore not presented as the only mathematically possible
design. It is the design that fits the existing insert, CAS, delete, re-wrap, and ownership paths
without adding a generation allocator, retained deletion history, session lifecycle dependency, or
lock held across a request.

**5. Migration is transactional, and the new schema is a precondition for the new binary.**

The migration runner applies each migration and its `schema_migrations` bookkeeping row in one
transaction. A failed migration is rolled back rather than leaving a recorded partial migration. The
operator must nevertheless confirm that `0013_notification_credential_instance_ids.sql` is recorded
before starting the new server.

For rows that exist when 0013 runs, the backfill assigns ids in place. It deliberately leaves the
sealed JSON, `enabled`, `version`, and timestamps untouched. **Rows deleted before the cutover cannot
be backfilled**: there is no row for the migration to assign an id to, and recreating one is a new
incarnation, not recovery of the deleted identity.

A pre-cutover snapshot has no valid incarnation id for the new write path. Saves and disables
with an old, missing, or malformed pair are rejected or conflict rather than falling back to a
version-only match. A delete with an old or missing valid pair returns the fixed missing/no-op
response when no row exists, or conflicts when a replacement row exists; a malformed or otherwise
invalid pair is rejected before a delete. In neither case can a replacement be mutated. After the
backfill, live rows require fresh reads so that the operator and the website obtain the ids that
0013 assigned; cached forms and re-wrap lists from before the cutover are not valid identity sources.

**6. The deployment consequence is a maintenance window with an explicit order.**

Do not start the new server before migration 0013: starting first makes its SQL reference the
undefined `instance_id` column, so the statement fails closed without mutating a row. Old writers
must still be stopped before applying 0013: after the column exists, their version-only CAS remains
unsafe because it cannot distinguish an incarnation. The required order is:

1. Announce the maintenance window; stop all old writer processes and operator re-wrap runs.
2. Install or deploy the new binary without starting any serving or writer process.
3. Apply `./bin/lever -migrate up`, or `make migrate-up` with the intended `DATABASE_URL`, and confirm
   that `0013_notification_credential_instance_ids.sql` is recorded.
4. Start the new binary, smoke-test the website and a dry-run re-wrap, reload old forms, and restart
   the old re-wrap from a fresh list with empty cursors.
5. Resume service only with the new binary and the migrated schema active.

There is **no safe rolling or zero-downtime sequence with old writers**, and there is **no
version-only fallback**. This ordering is an operator procedure; the repository does not enforce it
automatically. The full operator runbook is `docs/deployment.md`, section “Notification credential
instance-id cutover”.

## Consequences

- **Old forms and pre-cutover re-wrap state must be discarded.** They may carry a version but no
  valid incarnation id. Fresh reads are required after migration; resuming an old list is not a safe
  substitute.
- **A stale or mismatched snapshot fails closed.** Saves and disables return a conflict instead of
  writing through a version-only match. Deletes with an old or missing pair return the fixed
  missing/no-op response when no row exists, or conflict when a replacement row exists; in neither
  case can a replacement incarnation be mutated. This includes the delete-and-recreate case where
  the new row happens to have the same version as the old one.
- **Deleted historical rows have no recoverable incarnation.** Migration 0013 can assign ids only to
  rows present at migration time; it cannot reconstruct identities for rows already deleted.
- **The cutover requires downtime for writers.** Old serving, queue, website, and re-wrap writers
  must be stopped before migration, and service resumes only on the new binary with schema 0013
  active. Neither the migration runner nor the store automatically prevents an operator from
  violating that order.
- **Key rotation remains a separate but compatible operation.** The existing master-key runbook still
  applies; its notification re-wrap now carries both `instance_id` and `version` in the CAS while
  preserving `enabled`.
