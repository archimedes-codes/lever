-- 0010_control_commands.sql — the command ledger for remote control: an idempotency key, not a queue.
--
-- WHAT THIS TABLE IS FOR, in one sentence: a Controller retries a POST it is not sure landed, and the
-- key below is what makes the retry SAFE rather than a second shell command. The table is small and
-- it is deliberately NOT a queue. There is no claim, no lease, no retry and no worker behind it, and
-- the absence is the design: a control session's authority is bounded by its connection, so an
-- UNACKNOWLEDGED COMMAND IS UNKNOWN rather than pending, and nothing here promises it will ever be
-- delivered. Task 3 must not read this table as a queue — the notification queue at
-- 0009_notification_queue.sql is the SHAPE precedent for a keyed insert with a conflict arm, but its
-- at-least-once semantics do NOT transfer.
--
-- THE REJECTED ALTERNATIVES ARE ALL WORSE AND THE RESEARCH NAMES THEM: fire-and-forget cannot answer
-- "did it happen?", which leaves the audit trail unable to close its own loop; at-least-once without
-- dedupe double-executes shell commands. OpenClaw's `chat.send.idempotencyKey` is the shipping
-- precedent — durable across restart, conflict on same-key-different-content — with one caveat
-- carried into store_control.go's header and never softened here: "A duplicate acknowledgment
-- confirms acceptance, not successful completion."
--
-- 1. WHY THE CASCADES, AND WHY ALL THREE OF THEM ARE THE SAME ACTION.
--
-- `user_id`, `target_id` and `controller_id` are all `REFERENCES … (id) ON DELETE CASCADE`, and the
-- test 0004_users_and_owner.sql states decides it for each: is the row MEANINGLESS without the row it
-- points at? A command is a fact about one (human, target device, controller device) triple, and any
-- one of the three going away makes the row unresolvable — there is no owner to audit for, no target
-- that could ever run it, and no controller whose authority it recorded. So it goes with them. This
-- is the SESSIONS side of the asymmetry 0006_settings_sync.sql section 2 states, not the devices
-- side: `devices.user_id` is ON DELETE SET NULL because for a device "no owner" is a COLUMN VALUE,
-- while here "no target" is the ABSENCE OF THE ROW the command is about. A cascade that took the
-- devices with it would be a second, undocumented deletion path, so the live-catalog proof in
-- 0010_control_commands_integration_test.go asserts the device rows SURVIVE one user deletion.
--
-- 2. THE COLUMNS ARE A MINIMUM SET AND TWO OF THEM ARE NEGATIVE SPACE.
--
-- `command_id` is `text PRIMARY KEY` and NOT `gen_random_uuid()`: the id is CLIENT-ISSUED (decision
-- 7 — a command is at-most-once and keyed), it is generated before the POST, and it must survive a
-- restart to dedupe across one, which is OpenClaw's property rather than lever's. `accepted_at` is
-- the database's `now()`, never a Go clock, for the reason claimPairingCode gives: the app clock and
-- the DB clock must not disagree about when a command was accepted.
--
-- `delivered_at` IS NULL UNTIL THE TARGET'S STREAM TOOK THE COMMAND, and conflating the two stamps
-- is the audit trail's whole failure mode: "lever accepted this" and "lever handed it over" are
-- different facts, and a row with `accepted_at` and no `delivered_at` is the recorded-but-unknown
-- state the design exists to leave visible rather than paper over.
--
-- `result_code` IS A NORMALIZED OUTCOME CODE FROM A FIXED VOCABULARY, never free text, and it is
-- NULL until something is known. The cost of the rule is stated rather than hidden in
-- store_control.go's header, because it belongs to the card rather than to a review comment: a trail
-- that cannot say what was approved cannot answer "did the attacker get to run `rm -rf`?". The
-- design accepts that trade because the alternative is a log as sensitive as the transcript, and
-- lever's whole E2EE posture (ADR 0007 Decision 1 — "the server holds ciphertext and cannot read any
-- of it") does not survive a plaintext command log.
--
-- 3. WHY THERE IS NO STATUS COLUMN, AND NO CHECK.
--
-- 0009's section 3 gives the first CHECK in the schema for a four-state machine with a lease, and
-- this table has neither: there is no worker to crash, so there is no state to recover, and an
-- unacknowledged command is not a state — it is the ABSENCE of one. Two nullable timestamps and one
-- code column say everything the ledger can honestly say: accepted (always), handed over
-- (`delivered_at`), outcome when known (`result_code`). A `status` column here would be a queue's
-- vocabulary in a table that made the decision to not be one.
--
-- 4. THE INDEX, AND WHY IT HAS NO SECOND ONE.
--
-- `control_commands_user_idx` covers (user_id, accepted_at DESC) because that is the one query the
-- ledger exists for — RecentCommandsForUser, the owner's audit list, newest first — and the shape is
-- 0002_users_and_owner.sql's standing rule: an index a query needs, added when the query exists
-- rather than before. No index over `delivered_at` or `result_code` yet: no statement in the tree
-- reads either, and 0009's section 5 refuses an index whose only candidate reader does not exist.
-- Add one with the reader in hand, not from this file's silence.
--
-- 5. WHAT MAY AND MAY NOT BE STORED HERE, AND WHERE THE ARGUMENT LIVES.
--
-- The full never-store rule is in store_control.go's file header, and the columns below are its
-- enforcement: `verb` is a fixed vocabulary member (`prompt`, `decision`, `start`, `stop`,
-- `status`), never a prompt's text; `result_code` is one of a small fixed set, never a raw error.
-- Following OpenClaw's audit ledger, which "stores identity, ordering, provenance, action, status,
-- and normalized outcome codes" and NEVER "prompts, message bodies, tool arguments, tool results,
-- attachments, filenames, URLs, command output, or raw error text". There is no column in this table
-- that can hold any of those, which is the point of the table being eight columns rather than one
-- free-text `payload`.
--
-- THERE IS NO DOWN MIGRATION. migrations.Down returns DownUnsupported (runner.go), so this table is
-- permanent and removing it — or a column from it — is a forward-fixing migration, the rule
-- ARCHITECTURE.md's "Rolling back" and 0008_users_email.sql section 4 record. The asymmetry with the
-- notification queue is worth naming because the two tables look alike at a glance: a queued row a
-- user is owed cannot vanish in a rollback, and neither can a command a human approved — but a
-- command's row is not a promise of delivery, so its permanence is only ever a record.

CREATE TABLE IF NOT EXISTS control_commands (
    command_id    text        PRIMARY KEY,
    user_id       text        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    target_id     text        NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
    controller_id text        NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
    verb          text        NOT NULL,
    accepted_at   timestamptz NOT NULL DEFAULT now(),
    -- delivered_at is NULL until the Target's stream took the command. It is
    -- the difference between "lever accepted this" and "lever handed it over",
    -- and conflating them is the audit trail's whole failure mode.
    delivered_at  timestamptz,
    -- result_code is a NORMALIZED outcome code from a fixed vocabulary, never
    -- free text. See store_control.go's header for what may and may not go here.
    result_code   text
);

CREATE INDEX IF NOT EXISTS control_commands_user_idx
    ON control_commands (user_id, accepted_at DESC);
