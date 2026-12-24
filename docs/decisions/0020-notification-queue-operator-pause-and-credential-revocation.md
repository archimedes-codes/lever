---
status: accepted
date: 2026-12-24
amended: 0010-settings-key-rotation-and-re-wrap.md
superseded-by:
---

# Operator queue pause/resume is a database-backed CLI barrier, and key rotation never revokes provider credentials

**Scope.** This ADR records two operational control and incident-response decisions raised during
the PR #13 review (cards #44 and #42):

1. How an operator pauses and resumes `notification_queue` without stopping the entire `lever`
   process or corrupting per-row retry schedules.
2. How an operator revokes, replaces, and verifies compromised provider credentials (Discord,
   Slack, Pushover) after a `LEVER_SETTINGS_MASTER_KEY` or host compromise.

## Decision 1 — Operator notification queue pause/resume (card #44)

### Interface and authorization model

Operator pause/resume ships as a CLI subcommand beside `lever rewrap` and `lever -migrate`:

- `lever queue pause [-reason <text>] [-wait] [-wait-timeout <duration>]`
- `lever queue resume`
- `lever queue status`

**Why CLI + database credential custody rather than an HTTP admin endpoint:** `lever` has no
operator/admin HTTP role — OIDC human sessions and device tokens are strictly single-user scoped.
Exposing a global queue kill switch over HTTP would require introducing and maintaining a new admin
authentication and authorization plane. Host access plus `LEVER_DATABASE_URL` custody (`/etc/lever/lever.env`,
mode `0640 root:lever`, or an operator database role) is the existing authorization boundary already
used by `lever rewrap` (ADR 0010) and `lever -migrate`.

**Dispatched before `config.Load()`:** Like `lever rewrap`, `lever queue` runs before
`config.Load()` and validates only `LEVER_DATABASE_URL` (`config.ValidateDatabaseURL`) and
`LEVER_DATABASE_TIMEOUT` (`config.ParseDatabaseTimeout`). An emergency pause can never be blocked
by a malformed or unset `LEVER_SETTINGS_MASTER_KEY` or unrelated serving env vars.

### Atomic database barrier (`0016_notification_queue_control.sql`)

Migration `0016_notification_queue_control.sql` creates a singleton control table
`notification_queue_control (id smallint PRIMARY KEY CHECK (id = 1), paused_at timestamptz,
paused_reason text, updated_at timestamptz NOT NULL DEFAULT now())`.

`claimNotificationsSQL` evaluates the pause barrier atomically inside its claim predicate:

```sql
WHERE NOT EXISTS (
          SELECT 1 FROM notification_queue_control
           WHERE id = 1 AND paused_at IS NOT NULL
      )
  AND (
          (status = 'pending' AND not_before <= now())
       OR (status = 'sending' AND not_before <= now() AND locked_until IS NOT NULL AND locked_until < now())
      )
```

This satisfies every safety requirement:

- **Atomic across all processes:** committing `PauseNotificationQueue` immediately stops claims on
  every `lever` worker sharing PostgreSQL.
- **Covers newly enqueued and expired-lease rows:** `POST /v1/notifications` continues accepting
  202s and inserting `pending` rows, which wait cleanly until resume; expired-lease rows are not
  reclaimed while paused.
- **Accounts for in-flight sends:** rows already in `sending` finish and record their outcomes
  (`CompleteNotification`, `RescheduleNotification`, `ParkNotification`, `ReleaseProviderPacing`)
  without error. `lever queue status` reports live `in_flight`, `pending`, and `dead` counts, and
  `lever queue pause -wait` polls until `in_flight == 0` (or fails non-zero on timeout).
- **Preserves retry schedules:** neither `PauseNotificationQueue` nor `ResumeNotificationQueue`
  ever mutates `notification_queue.not_before`. Ad-hoc `UPDATE notification_queue SET not_before`
  SQL is explicitly rejected because it misses newly enqueued/leased rows and destroys backoff
  schedules.

**Honest scope boundary:** pausing the notification queue stops *delivery workers* from claiming
rows and decrypting per-user credentials, **not** HTTP writers (`PUT /v1/settings`, website
notification credential saves). Offline `lever rewrap -notification-credentials` still requires
stopped HTTP writers before the final walk; `lever queue pause -wait` is the immediate containment
control for credential outages, provider rate-limit incidents, and provider credential replacement.

## Decision 2 — Provider credential revocation after key compromise (card #42)

### Core security rule

**`lever rewrap -notification-credentials` changes at-rest encryption only — it preserves the
underlying Discord webhook URL, Slack webhook URL, or Pushover token/user pair and NEVER revokes
provider-side authority.** If `LEVER_SETTINGS_MASTER_KEY` and database ciphertext/backups (or the
host itself) were exposed, an attacker holding those plaintext provider credentials retains
authority to post to affected Discord/Slack channels or Pushover accounts until each provider
credential is revoked or replaced at the provider.

### Why a documented incident procedure + queue pause control, not automated provider API revocation

`lever` holds incoming webhook URLs (Discord, Slack) and Pushover app token + user key pairs.
None of these credentials grants management API authority to rotate and re-provision a replacement
credential across Slack workspaces, Discord servers, or Pushover accounts (and blindly calling
Discord's webhook `DELETE` destroys the user's webhook without creating a replacement). Provider
revocation and replacement must therefore be performed by the credential owner (deployment operator
for env-configured deployment channels; affected humans for their per-user `notification_credentials`
rows).

### Incident workflow and verification gate (recorded in `docs/runbooks/settings-key-compromise.md` Part C)

1. **Pause queued deliveries first (`lever queue pause -reason "provider-credential-revocation" -wait`):**
   prevents workers from hitting revoked credentials mid-rotation (which would park rows on attempt
   1 with `http_4xx`) or skipping broken channels without automatic redelivery.
2. **Inventory affected scopes without reading secrets:** run a non-secret SQL query over
   `notification_credentials` projecting `(user_id, channel, enabled, instance_id, updated_at)`
   only (never `credential`), alongside the deployment env channels in `/etc/lever/lever.env`.
3. **Revoke and replace at each provider:** revoke the compromised webhook/token at Discord,
   Slack, or Pushover, issue a replacement, and update lever (deployment env or user preference
   save; disable/delete unreplaced per-user rows so paused rows do not deliver to compromised
   destinations on resume).
4. **Prove provider-side revocation before retiring old credentials:**
   - Discord: out-of-band probe confirms HTTP `404` / `401` (`50027`) or verified deletion in
     Discord Integrations audit log, plus replacement delivery test succeeds.
   - Slack: out-of-band probe confirms HTTP `403`/`404`/`410` (revoked webhook) or verified removal
     in Slack App settings, plus replacement delivery test succeeds.
   - Pushover: out-of-band probe confirms HTTP `400` (`status: 0`) for the old token/user pair or
     verified regeneration in Pushover dashboard, plus replacement delivery test succeeds.
   No old or new webhook URL or token is ever pasted into logs, tickets, or shell history.
5. **Resume delivery (`lever queue resume`):** queued rows resume on their preserved schedules and
   deliver using the replaced credentials.

## Consequences

- Operators have a safe, atomic, multi-process queue pause control without taking `/healthz` or
  unrelated routes offline.
- The settings-key compromise runbook (`docs/runbooks/settings-key-compromise.md`) explicitly
  separates master-key re-wrapping from provider credential revocation and requires provider-side
  revocation proof before old credentials are considered retired.
- Direct dependency count remains at four.
