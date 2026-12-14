-- 0009_notification_queue.sql — one durable queue row per notification lever owes a human.
--
-- ADR: docs/decisions/0009-notification-queue-and-deployment-scoped-channels.md (accepted). It
-- records the four decisions this file lands — the at-least-once flip, the queue-is-a-table
-- decision, the status CHECK as this schema's first, and the SKIP LOCKED scoping — and this file
-- is where each one is ARGUED, in the shape 0008_users_email.sql argues its five sections.
-- Research: docs/research/notifications-v2-queue-and-channels.md, six angles dated 2026-12-14,
-- marked `status: current`. Its Finding 1 settles the SKIP LOCKED question and its Finding 2
-- assembles the column set from five implementations; this file is the part of that research that
-- became schema, and it is the first table in the tree whose columns are a MINIMUM SET rather
-- than the columns a query needed.
--
-- THE FLIP THIS FILE LANDS, stated once so a reader does not meet it for the first time in a
-- store method: internal/notify/retry.go:50-56 records "the owner's decision is zero duplicates
-- over slightly more reliability", and a durable queue REVERSES it by construction. retry.go is
-- not edited here and must not be edited by this file — the synchronous send it decorates is
-- still the synchronous send, and the probe still goes straight through it. What reverses is
-- lever's claim about what POST /v1/notifications means: not "the relay accepted it" but "lever
-- holds it, and will try".
--
-- Eleven columns and two partial indexes, and no third index. The comments are the deliverable as
-- much as the DDL is, for the reason 0006's and 0008's headers give: a reader who opens only this
-- file has to be able to tell why there is no `to` column, why a `text` status with a CHECK is
-- here when this schema has never had a CHECK, why `kind` carries no constraint, and why one index
-- exists where the standing rule would have refused it. Four of those five are decisions with a
-- rejected alternative behind them, and a later card that "helpfully" adds one of them should meet
-- the argument here rather than rediscover it in production.

-- 1. WHAT THIS TABLE IS, AND WHY THE QUEUE IS A TABLE AND NOT A LIBRARY.
--
-- The alternative was a job library, and the board was never asked for one. Adopting River would
-- cost two direct module paths (`river` and `river/riverdriver/riverpgxv5`) and drag five modules
-- lever does not have today into the build (`jackc/pgerrcode`, `robfig/cron/v3`, `tidwall/gjson`,
-- `tidwall/sjson`, `stretchr/testify`), under MPL-2.0. AGENTS.md reserves a FIFTH direct dependency
-- for the board, `internal/settings` and `internal/sync` were both built to zero dependencies on
-- purpose, and River runs its clients INSIDE the process — which collides with the boot property
-- this table has to survive. The cost of hand-rolling is stated rather than hidden and lives in
-- the ADR: no UI, no periodic-job scheduler, no insert-time dedupe, and the retry/rescue/park
-- state machine is lever's bug to find.
--
-- THROUGHPUT IS NOT THE CONSTRAINT, and saying so plainly is what stops the next reader
-- reintroducing a broker: Postgres queues do 10^4-10^5 jobs/s and lever's binding constraint is a
-- 10-connection pool (store.go's MaxConns) against a 10 s SMTP send deadline. Postgres is not the
-- bottleneck at any plausible lever volume, so "no new infrastructure" costs nothing here.
--
-- `user_id text NOT NULL REFERENCES users (id) ON DELETE CASCADE` lands on the SESSIONS side of
-- the asymmetry 0006_settings_sync.sql section 2 states, and the transferable test is 0004's: is
-- the row MEANINGLESS without its owner? A queued notification for a deleted user authenticates
-- nobody and notifies nobody — there is no `users` row to resolve an address from — so it must not
-- survive them. The asymmetry with `devices.user_id`'s `ON DELETE SET NULL` is STRUCTURAL and is
-- the same one 0006 names: for `devices`, "no owner" is a COLUMN VALUE and a column value is
-- something an ON DELETE action can write; for a table keyed on a user, "no owner" is the ABSENCE
-- OF THE ROW. A PRIMARY KEY column is implicitly NOT NULL, so `SET NULL` on `user_id` here is not
-- a rejected option, it is not expressible.
--
-- THE CASCADE IS ALSO A BOUND ON PARKED ROWS — for the rows of a human who is DELETED,
-- which is the only case the FK reaches, a FK being keyed on `user_id`. It is NOT the
-- only bound: the rows that DO accumulate are the terminal ones of humans who still
-- exist, and 14 days of those is the retention the ADR names — PurgeNotifications'
-- cutoff is the only bound on THOSE — and River's 7-day DiscardedJobRetentionPeriod is
-- the precedent for the retention.
--
-- `id uuid PRIMARY KEY DEFAULT gen_random_uuid()` and NOT `gen_random_uuid()::text`, which is the
-- house spelling for an id this tree hands to a caller (upsertUserSQL, deviceSQL, and the pin in
-- store_pairing_claim_test.go). The ::text cast exists to sidestep pgx's uuid scan target, and
-- NOTHING HERE HAS A SCAN TARGET TO SIDESTEP: no route exposes a queue id, no client is ever given
-- one, and the only id that crosses the Go seam belongs to the row itself, read back by the same
-- statement that wrote it. A bare `uuid` is the more honest type for a value with no wire, and a
-- card that later exposes one adds the cast then, with the reason.
--
-- `max_attempts integer NOT NULL DEFAULT 8` and NOT 3. Three is the SYNCHRONOUS budget —
-- retry.go's RetryAttempts, chosen so its worst case stays "inside any handler budget" — and the
-- number this card exists to escape: a channel-agnostic retry policy has to survive a Slack
-- `Retry-After: 30` and a Discord 429 whose documented example is 65 s, and both are longer than
-- the whole of retry.go's 2.25 s.
--
-- WHERE THE NUMBER IS ACTUALLY READ, and the correction matters because the previous
-- version of this paragraph said otherwise. This column's DEFAULT is the single spelling of the
-- schema's number and NO STATEMENT EVER COMPARES AGAINST IT: the attempt cap the worker
-- enforces is notify.QueueMaxAttempts, read off the attempt count the claim returns, and the
-- store's own copy (queueMaxAttempts, unexported) exists only to say what a row nobody has
-- claimed yet carries. Two constants, one value, and the connection between them is a TEST
-- rather than a caller — TestQueueMaxAttemptsMatchesTheMigrationDefault in
-- internal/store/store_notify_queue_test.go reads both. cmd/lever gets no third copy.

-- 2. NO ADDRESS, NO SUBJECT, NO BODY — AND THE LEAK THAT PREVENTS.
--
-- The row stores `user_id` and `kind` and resolves the address AT DELIVERY, through the existing
-- gate. The doc that gate carries is notifyAddressSQL's, in store_users.go, and it is cited rather
-- than restated: "THIS IS THE ONLY READ IN THE TREE THAT PROJECTS THE ADDRESS", behind two
-- predicates each with its own job. Repeating it here would be a second copy of a rule that lives
-- in one place.
--
-- THE AT-REST ARGUMENT, which is the one that decides it. A plaintext `to` column would void the
-- at-rest property for ONE COLUMN: a pg_dump, a snapshot, a WAL archive, a replica or a
-- read-only role would yield every human's email address, which is exactly the leak the cipher in
-- 0006_settings_sync.sql exists to prevent. Storing `user_id` keeps that property intact and needs
-- no new key. It is also arguably MORE correct: ADR 0008's section 5 makes `users.email` the first
-- MUTABLE column in `users`, so a human who changes address at their provider between enqueue and
-- delivery gets the new one — an address frozen into a row is the behaviour that would be wrong.
--
-- THE REJECTED ALTERNATIVE IS A SUBJECT AND A BODY COLUMN, and it is refused for a different
-- reason: prose is lever's (CONTEXT.md's third locked Notification property), so a body column
-- would be a place for a device's words to be stored on the way to being sent under lever's own
-- From:. There is no mechanism to fill one — the composition is a switch over two fixed pairs and
-- the tree imports no template package — so the column would be schema for a value nothing may
-- write.

-- 3. `status` IS A `text` COLUMN WITH A `CHECK`, AND THIS IS THE FIRST `CHECK` IN THE SCHEMA.
--
-- THE PRECEDENT, stated before it is overridden. `grep -c 'CHECK ('` over 0001-0008 returns ZERO,
-- and `CREATE TYPE` appears nowhere in the tree: every state lever models today is a NULLABLE
-- TIMESTAMP — `devices.revoked_at`, `pairing_codes.consumed_at` — because each of those names ONE
-- EVENT, and "not yet" is already the absence of a stamp. That encoding is the right one for a
-- single event and it cannot express four states, which is what this table has.
--
-- THE REJECTED ALTERNATIVE IS TWO NULLABLE TIMESTAMPS (`started_at`, `finalized_at`) and it fails
-- on the fourth state rather than on style: a nullable-timestamp encoding can say "not started",
-- "started and not finished" and "finished", but it CANNOT say "pending but LEASED", which is the
-- state a worker crash has to leave a row in for the next worker to find. Three states need two
-- columns; four need one. That is the whole argument, and it is why the column is here.
--
-- THE CITABLE PRECEDENT IS RIVER, whose `river_job` carries `status` including `discarded` plus
-- `finalized_at`, TIED BY A CHECK CONSTRAINT — and there is NO SEPARATE `dead_lettered_at` column
-- in River's schema. `finalized_at` carries BOTH terminal states and `status` says which, which is
-- exactly the shape below: one timestamp for "this row is done", one column for "how it is done".
--
-- Two constraints, and each is doing a job the other cannot:
--
--   CHECK (status IN ('pending','sending','sent','dead'))
--
-- The vocabulary. Four values, and 'dead' rather than 'discarded' or 'dead_lettered' because the
-- tree already says PARK for this transition (ParkNotification) and a third vocabulary in a
-- comment would be a third thing to keep in step.
--
--   CHECK ((status IN ('sent','dead')) = (finalized_at IS NOT NULL))
--
-- The tie. Without it the two columns can disagree — a row stamped `finalized_at` while still
-- `sending`, which a claim would then re-lease and re-send, or a row `sent` with no stamp, which
-- PurgeNotifications would never see and which would therefore accumulate forever. The tie is the
-- reason a parked row is guaranteed to be purgable, which is the property the retention in the ADR
-- rests on.
--
-- `locked_until timestamptz` nullable and with NO default, for 0008's section 1 reason rather than
-- a new one: NULL means "not leased", and a default would assert every row had just been leased,
-- "which is a lie about data the column cannot know".
--
-- WHAT THE LEASE IS FOR, and the sentence the column's own name does not carry: a worker that
-- claims a row and then DIES must not take the row with it. Three statements write this column —
-- the claim stamps it, and both terminal statements and RescheduleNotification clear it — and the
-- claim's second predicate arm is its only reader: `locked_until < now()` on a `sending` row is
-- "nobody is working on this any more, take it back".

-- 4. `kind` IS UNVALIDATED IN SQL, AND WHY A TWO-VALUE `CHECK` WOULD BE THE WRONG KIND.
--
-- `notify.Kind.Valid()` in internal/notify/notifier.go is the gate, and it is the SAME predicate
-- notify.Message.Validate runs, so a kind that passes the route's notificationKind check cannot
-- fail Validate on that count. The vocabulary lives in ONE place, in Go, where the thing that
-- renders differently per kind is defined.
--
-- THE REJECTED ALTERNATIVE IS `CHECK (kind IN ('question','finished'))`, and it is refused because
-- it is a SECOND place to update when a THIRD KIND LANDS — a card that adds `daily_digest` would
-- have to remember a migration it cannot edit (0008's section 4: "THE PRIVILEGE DOES NOT REPEAT"),
-- and a forgetful one ships a schema that rejects the very rows the new code writes. The
-- asymmetry with section 3 is deliberate and worth naming: a status is lever's own internal
-- state machine with no external vocabulary, so a CHECK there costs nothing to keep correct;
-- `kind` mirrors a Go type that already validates itself, so a CHECK there is pure duplication.

-- 5. THE TWO PARTIAL INDEXES, AND THE ONE THAT HAS A READER THIS FILE DID NOT START WITH.
--
-- THE STANDING RULE, and the shape both indexes follow. 0002_users_and_owner.sql: "an index on a
-- column that is NULL for every row today would be pure write amplification. Add one when a query
-- needs it, not before." 0006's section 7 and 0008's section 3(d) both restate it, and this file
-- arrived justifying BOTH indexes by queries that only half existed — which the review that
-- followed this card caught, and the fix below is the one that makes the claim true rather than
-- the one that softens it.
--
-- WHAT THE CLAIM ACTUALLY READS, and it is both predicates. ClaimNotifications takes
--
--     (status = 'pending' AND not_before <= now())
--     OR (status = 'sending' AND locked_until IS NOT NULL AND locked_until < now())
--
-- so the DUE index serves the first arm and the LEASE index serves the second: a row a worker
-- claimed and never finished — a crash between the claim and the terminal statement — is
-- recovered by the claim that reads its expired lease. There is no stuck-row sweeper and there
-- never was one; before this predicate existed `locked_until` had three writers and NO reader
-- anywhere in the tree, which is the same as saying the lease column was decoration and a worker
-- death orphaned its row permanently. The lease index's reader is the claim.
--
-- WHY THE RULE PERMITS THIS RATHER THAN FORBIDDING IT, and the part of it that still holds. The
-- SECOND index this section argues about is the one over the PARKED rows, and its reader does
-- not exist: a dead-letter INSPECTOR would be the reader for `WHERE status = 'dead'`, and there
-- is no inspector in this card and no card after it that ships one (the ADR names the operator's
-- `psql` query as the whole inspection surface, on the grounds that no authorisation answer
-- exists for a page that shows one human another's failures). So the parked rows are NOT
-- indexed, deliberately, and a future card that builds an inspector adds that index with the
-- reader in hand rather than taking this file's silence as permission.
--
-- THE SHAPE IS 0001_init.sql's `pairing_codes_live_idx`: the predicate columns the query filters
-- on, in a partial index, so the structure covers only the rows the query can ask for. A queued
-- table that has been running for a year is mostly terminal rows, and a full index over
-- `status` would be a structure whose entries are the rows nothing reads.
--
-- `(not_before, id)` AND NOT `not_before` ALONE. The `id` is the TIEBREAKER, and a tiebreaker is
-- what makes "the next due one" a total order rather than an arbitrary pick among ties: River's
-- own claim is `ORDER BY priority, scheduled_at, id`, and a batch claim under `SKIP LOCKED` with
-- no tiebreaker can return a different SET of rows to two workers in a way that makes replay
-- debugging a guess. A `uuid` primary key is already unique, so the tiebreaker costs one column in
-- the index and buys a deterministic order.
--
-- THE USER_ID FK HAS NO INDEX BEHIND IT, on 0006's section 7's stated ground: PostgreSQL does not
-- create one for you, a query that walks the FK from the parent side scans this table, and there
-- is no such query today. Add one when one appears.

-- 6. `SKIP LOCKED` IS SCOPED, NOT BYPASSED — AND BOTH HALVES ARE QUOTED BECAUSE THE THREE PINS IN
-- THIS TREE READ AS CONTRADICTIONS OTHERWISE.
--
-- THE BAN, verbatim, from the two files that state it:
--
--   store_pairing.go: "FOR SHARE is wrong (two shared locks both succeed). SKIP LOCKED is wrong
--   (it would silently take a DIFFERENT code, which a claim must never do)."
--
--   store_settings.go: "no SKIP LOCKED (it would silently take a DIFFERENT row, which a CAS must
--   never do), and no FOR UPDATE, which here would hold a row lock across a device's network
--   latency"
--
-- Both are right where they are written, and they are PINNED — store_device_lookup_test.go and
-- store_devices_test.go carry forbidden-token lists that fail on the token. Nothing in this card
-- edits those pins, because none of them is about this table.
--
-- POSTGRES'S OWN SANCTION, from sql-select: "Skipping locked rows provides an inconsistent view
-- of the data, so this is not suitable for general purpose work, but can be used to avoid lock
-- contention with multiple consumers accessing a queue-like table."
--
-- THE SCOPING IS RIVER'S, and it is a rule rather than an exception: River's `river_job.sql` uses
-- a CTE with `FOR UPDATE SKIP LOCKED` for `JobGetAvailable` and PLAIN `FOR UPDATE`, NO SKIP LOCKED,
-- for `JobCancel` and `JobDelete`. Key-addressed operations take `FOR UPDATE`; "give me work" takes
-- `SKIP LOCKED`. lever's existing ban is that same rule applied to the half of the problem lever
-- had before this file: a claim of ONE KNOWN CODE is key-addressed, and a CAS is key-addressed.
--
-- So the invariant that REPLACES the ban here is one sentence: **A ROW IS NEVER HANDED TO TWO
-- WORKERS AT ONCE.** No caller asks for a particular queue row — every worker asks for "the next
-- due one, whichever it is" — so "silently take a different row" IS the work distribution rather
-- than a correctness failure. Every statement in the queue's two Go files that names a row by id
-- carries NO locking clause at all, for store_settings.go's reason as well as this one: the lease
-- already excludes other workers. The SECOND predicate arm upholds the invariant rather than
-- weakening it — a row is reclaimed only once its `locked_until` has PASSED, which is the
-- database's statement that nobody is working on it — and a row is never handed to two workers at
-- once because the reclaim and the claim are the same statement, under the same SKIP LOCKED.
--
-- THE VERSION FLOOR IS NOT A CONSTRAINT. `SKIP LOCKED` is PostgreSQL 9.5 and lever's schema floor
-- is 13 with the suite tested on 16 (ADR 0003), so the feature is five majors older than the
-- oldest server this schema will run on.

-- 7. NO `OFFSET`, AND NO SCALAR SUBQUERY — TWO TRAPS, BOTH FROM THE MAINTAINERS.
--
-- `OFFSET` IS REFUSED because PostgreSQL's own documentation warns that "rows skipped over by
-- OFFSET will get locked". A claim that pages through a queue with OFFSET therefore locks the rows
-- it is trying to skip over, which is the opposite of what SKIP LOCKED is for, and the pagination
-- it would buy is pagination over a queue whose head changes under it.
--
-- THE BATCH CLAIM GOES IN A CTE AND NOT IN A SCALAR SUBQUERY, because a subquery carrying
-- `FOR UPDATE` may be RE-EXECUTED PER OUTER ROW, so the outer UPDATE can affect more rows than the
-- subquery's LIMIT. Tom Lane, on exactly this shape: "you're using FOR UPDATE on a table that's
-- being modified concurrently (including by this query itself), and therefore the guarantee
-- disappears." The CTE form is the one River uses, and it is pinned by a string test in
-- internal/store rather than trusted to a reader's memory.

-- 8. WHAT THE GO SIDE DOES WITH IT, SO A READER OF THIS FILE CAN FIND THE OTHER HALF.
--
-- internal/store/store_notify_queue.go (the claim and the requeue) and
-- store_notify_queue_rows.go (the row, the enqueue, complete, park, purge) hold all six
-- methods, on `*PG` and NOT on the four-method Store interface — the rule every method
-- since 0002 follows and store_users.go's header states,
-- so `Disabled` gains no stub and "the server boots with no Postgres" holds by construction.
-- The number this file's `max_attempts` DEFAULT spells is queueMaxAttempts in that package, and
-- it is UNEXPORTED because the only caller that could read it does not exist: the attempt cap the
-- worker enforces is notify.QueueMaxAttempts, and no statement in the tree compares against the
-- column. The column's default is what a row nobody has claimed yet carries, and nothing else.
--
--   EnqueueNotification(ctx, userID, kind)      -> section 1's row; `now()` and the two defaults
--                                                  are the column's, not the caller's
--   ClaimNotifications(ctx, limit, lease)       -> section 5's first index, section 6's SKIP
--                                                  LOCKED, section 7's CTE
--   CompleteNotification(ctx, id)               -> section 3's first terminal state
--   RescheduleNotification(ctx, id, notBefore, errorClass)
--                                                -> status back to 'pending', not_before,
--                                                   last_error_class, lease cleared
--                                                  ATTEMPTS IS NOT WRITTEN HERE. The claim
--                                                  increments it and only the claim does, so a
--                                                  reschedule that added it would double-count
--                                                  and park a row at half its budget.
--   ParkNotification(ctx, id, errorClass)       -> section 3's second terminal state
--   PurgeNotifications(ctx, before)             -> the retention this file's CASCADE note names
--
-- THE CLAIM COMMITS BEFORE THE SEND, and the reason belongs here rather than only in a Go doc
-- comment, because it is a property of THIS table: `MaxConns = 10` and a 10 s send deadline mean
-- holding a claim transaction across a notifier's Data()+Close() pins 1 of 10 connections per
-- notification AND pins the xmin horizon behind it. River's docs make the general point — "a
-- long-lived transaction will tie up a Postgres backend while it's open, and will contribute to
-- database bloat". The lease column exists so a crashed worker's row comes back without a
-- transaction staying open to notice — and "comes back" is the claim's SECOND predicate arm
-- (section 5), not a sweeper: a crashed worker runs no statement at all, so the recovery has to
-- be a query that reads `locked_until` rather than a worker that finishes.
--
-- AND `statement_timeout` IS THE ONLY BOUND ON A STALLED QUERY HERE. store.go's poolConfig states
-- that NONE OF ITS FOUR VALUES bounds a slow query, and that the server-side
-- `statement_timeout` (LEVER_DATABASE_TIMEOUT) is what does. A queue worker is the workload most
-- exposed to that, because its queries are the ones that run under contention.

-- 9. WHERE TO READ NEXT, AND WHERE THIS FILE IS CROSS-REFERENCED FROM. A cross-reference note
-- only: the NO-DOWN COMMENT BELOW IS NOT THIS SECTION. It is unnumbered, exactly as 0003 and 0005
-- leave it, and it sits ABOVE the create table rather than as a footer for the reason this file
-- ends on DDL — a migration file must not end on a comment, because a statement scanner reads a
-- trailing comment as an unfinished file. 0006_settings_sync.sql gives its own footer a numbered
-- section ("THE FOOTER BELOW IS POINT 9") because its argument needs the position accounted for;
-- this file needs no such accounting, so the block is unnumbered and no section number is skipped.
--
--   docs/decisions/0009-notification-queue-and-deployment-scoped-channels.md
--       records the four decisions and the two CONTEXT.md properties they amend
--   docs/research/notifications-v2-queue-and-channels.md
--       is the evidence base, and it is NOT edited by this file or by the ADR
--   docs/api-v1.md §11
--       gained a 202 row, and the "enqueued, not yet sent" case moved OUT of its 204
--   internal/store/migrations/migrations_queue_test.go
--       pins this file's shape, including the statements that must NOT appear in it
--   internal/store/store_notify_queue_test.go and its integration twin
--       pin the six statements that read and write it — this file's section 8 names them
--
-- Both migration-count pins move with this file, and neither is findable by grepping for "migration
-- count": migrations_test.go's TestProvisioningMigrationIsDiscovered and
-- migrations_email_test.go's TestUsersEmailMigrationIsDiscovered both hard-code the count. A card
-- that adds 0010 has to move both, and migrations_queue_test.go is where that is written down.

-- There is NO down migration. migrations.Down returns DownUnsupported (runner.go), so this table
-- is permanent and removing it — or dropping a column from it — is a forward-fixing migration, the
-- rule 0008_users_email.sql section 4 records and ADR 0007 withdrew the privilege for. A queued
-- notification that has not been sent is therefore never destroyed by a rollback; it is drained by
-- PurgeNotifications or it stays until an operator intervenes, and that asymmetry (a row a user
-- is owed cannot vanish because someone rolled back a schema) is the reason the table is here at
-- all rather than in a process-local buffer.

// THE TWO INDEXES AND WHAT EACH ONE IS FOR. Both have a reader in the claim and neither
// has one anywhere else in the tree, and saying so is the point: `locked_until` used to
// be written by three statements and read by NONE, which is the same as saying the lease
// was decoration and a worker death orphaned its row forever.
CREATE TABLE IF NOT EXISTS notification_queue (
    id                uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id           text        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    kind              text        NOT NULL,
    status            text        NOT NULL DEFAULT 'pending',
    not_before        timestamptz NOT NULL DEFAULT now(),
    attempts          integer     NOT NULL DEFAULT 0,
    max_attempts      integer     NOT NULL DEFAULT 8,
    last_error_class  text,
    locked_until      timestamptz,
    finalized_at      timestamptz,
    created_at        timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT notification_queue_status_known
        CHECK (status IN ('pending', 'sending', 'sent', 'dead')),
    CONSTRAINT notification_queue_finalized_ties_to_terminal_status
        CHECK ((status IN ('sent', 'dead')) = (finalized_at IS NOT NULL))
);

-- The two indexes are LAST, in 0006's position rather than 0008's: this file ends on DDL, because a
-- migration file must not end on a comment — a trailing comment is read by a statement scanner as
-- an unfinished file. 0006's no-down comment sits above ITS create table for the same reason.
CREATE INDEX IF NOT EXISTS notification_queue_due_idx
    ON notification_queue (not_before, id)
    WHERE status = 'pending';

CREATE INDEX IF NOT EXISTS notification_queue_lease_idx
    ON notification_queue (locked_until)
    WHERE status = 'sending';