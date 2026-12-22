-- 0014_notification_queue_recovery_attempts.sql — separate the claim fence from the provider budget.
--
-- PR #13 increments `attempts` on every claim, including expired-lease reclamation,
-- and uses that single value as both the stale-worker fence and the provider retry
-- budget. A credential resolver or store error returns BEFORE any provider send, so
-- repeated claims can park an accepted notification as attempts_exhausted without a
-- provider having been tried. This migration separates the two concerns:
--
--   attempts        — remains the monotonically increasing claim/fence counter.
--                     Every outcome statement keeps its status='sending' AND
--                     attempts=$n fence. NOT modified by this file.
--   send_attempts   — the provider budget. Incremented only by the fenced
--                     MarkSendAttempted immediately before inner.Send.
--   infra_attempts  — pre-send infrastructure backoff/inspection counter.
--                     Incremented by RescheduleInfrastructure. There is NO
--                     infrastructure cap and NO infrastructure terminal state.
--
-- EXISTING ROWS START AT ZERO. Both columns are integer NOT NULL DEFAULT 0, so
-- existing nonterminal rows receive zero rather than treating historical claims
-- as proven sends. This can grant a fresh provider budget and can duplicate a
-- prior ambiguous send; that is consistent with the existing at-least-once
-- contract. Existing terminal rows are not rewritten.
--
-- There is NO down migration. migrations.Down returns DownUnsupported
-- (runner.go), so both columns are permanent. Removing them would be a
-- forward-fixing migration, the rule 0008_users_email.sql section 4 records.
--
-- The file ends on DDL, not a comment: a migration file must not end on a
-- comment, because a statement scanner reads a trailing comment as an
-- unfinished file.

-- The provider send budget. Claims do not prove sends: a credential resolver
-- or store error returns before any provider call, so a claim count is not a
-- send count. Existing rows start at zero.
ALTER TABLE notification_queue ADD COLUMN send_attempts integer NOT NULL DEFAULT 0;

-- Pre-send infrastructure backoff counter. There is no infrastructure cap and
-- no infrastructure terminal state: repeated resolver/store/lease failures
-- reschedule with full-jitter backoff forever rather than parking the row.
ALTER TABLE notification_queue ADD COLUMN infra_attempts integer NOT NULL DEFAULT 0;
