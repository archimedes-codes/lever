# Runbook — the settings master key was compromised (or the host was)

**Subject of this document: `LEVER_SETTINGS_MASTER_KEY`** — the 32-byte master key from which
lever's per-user settings DEKs **and** per-user notification credential DEKs are derived
(AES-256-GCM, ADR 0006 for settings; ADR 0016 for the notification credentials, which share this
key in a separate cipher domain; rotation and the re-wrap: ADR 0010 and ADR 0016). If the compromise
is of the HOST rather than of one key, this document's Part A does not apply — hand off to Part B.

Where the key lives: the deployment's `EnvironmentFile`, **`/etc/lever/lever.env`** (mode `0640`
root:lever; see `lever.service`'s header). README's env table never names a path, and its
Configuration intro's "there is no config file" is literally true and easy to misread as "there is
no env file on disk" — the env file is on disk, at that path.

---

## Part A — the KEY was suspected leaked

Numbered, imperative, each step with its reason. Do them in order.

### 1. Notify before you rotate.

NIST SP 800-57 Pt.2 §3.2.2.14 puts notification first, and it is first here. **Ask the
personal-data question before you conclude it does not apply:** lever never parses
`user_settings` — it stores and returns an opaque sealed document — so whether its contents are
personal data is unasked in this tree. A deployment whose users store, say, home addresses or
health-adjacent preferences in their synced settings has a disclosure to assess under whatever law
bites. A runbook that does not ask this question will be wrong for at least one operator.

### 2. Do NOT change `LEVER_SETTINGS_MASTER_KEY` yet.

Changing the env value with no re-wrap makes **every row answer 500 forever**, and the 500 carries
no diagnostic naming the key — the log line is a fixed message plus the error's *type* (a generic
`*fmt.wrapError`, whatever the cause), which points at "a settings failure" and nowhere near the
env file. This is the harmful action that
looks like the right one, and it is the first thing this runbook says: the instinct to "just change
the key" is a data-loss event, not a rotation. A key change is a rotation **only** if `lever rewrap`
runs first (step 5).

**Since ADR 0016 the same key also seals every per-user notification credential**. On queued
delivery, an undecryptable or otherwise broken per-user credential skips **only that channel** and
logs an error record with the user id, channel and error type. Another channel may still accept the
message, in which case the queue row completes successfully despite the skipped destination. If no
usable destination remains, the row is parked with class `channel_off`; parked rows remain subject
to the existing 14-day dead-letter retention. These delivery outcomes do **not** automatically
reverse or redeliver the skipped channel after credentials are repaired. A key change without a
re-wrap therefore strands BOTH classes, and the re-wrap must cover both.

**Current queued-delivery addendum (2026-12-23).** ADR 0016 remains accepted history; its
per-channel wording is read together with this current operational contract. A broken per-user
credential skips only that channel and logs an error record with the user id, channel and error
type. If another channel accepts the message, the queue row completes. If no usable destination
remains, the empty fan-out produces `CauseChannelDisabled`, the queue parks the row with class
`channel_off`, and the parking path logs `notify: queue parked a row` with the kind, user id,
attempt count and class. Parked rows remain subject to the existing 14-day dead-letter retention.
Operators must therefore inspect both the per-channel skip records and the parking record when no
destination remains; a skipped channel is not itself a successful delivery.

### 3. The safe action available with zero new code is to UNSET the key and restart.

If you need to stop the exposure NOW, before a re-wrap can be arranged: remove
`LEVER_SETTINGS_MASTER_KEY` from `/etc/lever/lever.env` (or set it empty) and restart lever.
`GET`/`PUT /v1/settings` then answer **503** — the ciphertext stays in the database, unreadable to
everyone including legitimate users, and it is **reversible**: put the key back and service returns.
Queued delivery's per-user credential resolution is likewise unavailable when the master key is
unset; deployment channels can still send. **Keyless queued delivery is not automatically reversed
or redelivered**: restoring the key or repairing a credential does not resend a per-user channel
that was already skipped, and a row parked with no destination follows the existing retention
policy. This is the only safe immediate action on the menu below. It buys time; it does not resolve
anything.

### 4. Treat backups as exposed.

A raw KEK exposure means every backup taken under that key is suspect. Say precisely what this tree
does and does not record, because both halves matter:

- **What it DOES say:** the key should be backed up somewhere that is not this host, and the tree
  names a mechanism class — `lever.service`'s header ("it belongs in a backup that is not this
  host"), `.env.example` ("a password manager, the same secret store the database password lives
  in"), and `README.md`'s env table.
- **What it does NOT have:** any way to check that a backup exists, no record of one having been
  taken, and no restore path. Nothing in this tree can tell you whether you have a backup.

So the step is: **answer for yourself whether a backup exists and where; nothing in this tree can
tell you, and a backup taken under the leaked key is itself suspect.**

### 5. Stop old writers and generate the new key before running the re-wrap.

**Stop every old lever writer before the final re-wrap and keep them stopped through activation of
the new key.** An old writer can preserve old-key ciphertext while bumping a row version during the
walk, leaving an unresolved `conflicted` row; it can also write new rows under the old key after
the walk has passed them. There is no queue-only pause control: stop the application writers as a
whole for this offline rotation. Do not start a replacement writer until the re-wrap is clean and
the env file has been activated.

```sh
# Stop all old lever application writers before the final re-wrap.
systemctl stop lever

openssl rand -base64 32            # the new key — generate it, never reuse the leaked one
export LEVER_SETTINGS_REWRAP_NEW_KEY='<new key>'
export LEVER_SETTINGS_PREVIOUS_MASTER_KEY='<the leaked key>'
lever rewrap -dry-run -notification-credentials   # optional first pass: reports would-move, writes nothing
lever rewrap -notification-credentials
```

`lever rewrap` opens every `user_settings` row under the old key, seals the plaintext under the new
one, and writes it back at a version bump. **With `-notification-credentials` it then walks
`notification_credentials` the same way** — every per-user credential is opened under the old key in
the notification cipher domain, re-sealed under the new key, and CAS-written using the row's current
`(instance_id, version)` snapshot with its `enabled` flag preserved. Both walks share the old/new
key resolution and the counters; the settings walk runs first, and a settings hard error stops the
run before the notification walk starts. Flags: `-old-key` / `-new-key` (env fallbacks as above;
`-new-key` defaults to the configured `LEVER_SETTINGS_MASTER_KEY` when absent), `-limit` (default
500 rows per page), `-cursor` (settings resume point), `-notification-cursor` (notification resume
point, as `user_id/channel`), `-dry-run`. **`lever rewrap` runs before
`config.Load()`'s refusals would block it** — it is runnable in every state a fumbling operator
arrives in, including a malformed current key in the env file.

A note on the dry run: under `-dry-run` the summary reports **`would-move`** in place of `moved`.
`would-move` is a fifth counter that appears ONLY under `-dry-run`; it is not a real-run counter and
gates nothing. **A dry run exercises `Open` under both keys only** — it stops before `Seal` and
before the CAS — so `would-move` counts the rows the OLD key opens, a `Seal` failure is invisible in
a dry run, and a device pushing during the window shows up as `conflicted` only in a REAL run.
Step 6's `failed == 0` gate therefore certifies nothing about the write path until a real run has
reported it. When both walks run, **both summaries print** — a separate
`rewrap notification credentials complete:` line with its own composite cursor and counters — and
diagnostics stay on stderr.

**A `conflicted` row is UNRESOLVED, not current.** A CAS loss means the row changed between the
read and the write; the competing writer may have preserved the old-key ciphertext while bumping
the version, so the row is not known to be current under either key. A conflict never proves
new-key currency. And because both walks advance their cursors past failed **and** conflicted
rows, a resume from the printed cursor skips those rows — after any partial run, start a **fresh
full walk with empty cursors** (`-cursor` and `-notification-cursor` unset) rather than resuming.

### 6. Re-run until `failed == 0` **and** `conflicted == 0` in BOTH summaries.

The exit code is non-zero when `failed > 0` or `conflicted > 0` in EITHER walk (when both walks
run). **A non-zero exit with `moved > 0` is still safe to re-run**: the walks are idempotent,
because a row already under the new key is `skipped`. A row neither key opens is counted in
`failed` and left byte-untouched — the tool reports, it never overwrites what it cannot read
(ADR 0010, Decision 4, applied to both cipher domains by ADR 0016); investigate such rows before
declaring success. **A `conflicted` row is unresolved**: the competing writer may have kept the
old-key ciphertext while bumping the version, so a conflict does not prove the row is current
under the new key. With both walks run, check **both** summaries' `failed` **and** `conflicted`
counters: a settings row-level failure does not stop the notification walk, and a notification
hard list error prints its partial summary and returns an error after the settings summary has
already printed.

**After any partial run, do a fresh full walk with empty cursors** — unset `-cursor` and
`-notification-cursor`. Both walks advance their cursors past failed and conflicted rows (a
resume must not loop on a page it already read), so resuming from the printed cursor would skip
the very rows that need attention. The fresh walk starts from the beginning and re-visits them.
A run is clean only when both summaries report `failed == 0` AND `conflicted == 0`; the walks
converge on re-run only from a clean slate, and a conflict by itself never certifies convergence.

### 7. THEN swap the env file and activate the new key.

Only after `failed == 0` **AND** `conflicted == 0` in **both** summaries: put the new key in as
`LEVER_SETTINGS_MASTER_KEY` in `/etc/lever/lever.env`, unset `LEVER_SETTINGS_PREVIOUS_MASTER_KEY`
and `LEVER_SETTINGS_REWRAP_NEW_KEY` from wherever the re-wrap read them, and restart lever. **All
old writers must remain stopped from before the final re-wrap until this activation completes** —
this prevents old-key writes during and after the walk. **Both keys must remain valid until the
re-wrap is complete** — this is Azure's rule for key rotation stated as a hard requirement
("both old and new key versions must remain enabled until re-wrapping is complete"), and lever's
two slots (ACTIVE / PREVIOUS, ADR 0010 Decision 2) exist to honour it. A `conflicted` row is
unresolved — do not swap the key over a conflict, because the row may still be sealed under the
old key; a conflict never proves new-key currency.

Expect client-visible 412s after the swap: a device holding the pre-re-wrap version as its
`If-Match` gets one 412 per pending push, indistinguishable on the wire from an ordinary two-device
conflict, and the 412 arm logs nothing. The Archimedes client's re-read-and-re-apply behaviour is
unverified (client unbuilt, `tsk_bd76f5f9`); do not assume a device will silently recover.

### 8. Destroy the old key.

Once `failed == 0` and `conflicted == 0` in both summaries, the swap is done and verified,
destroy the leaked key — from your secret store, your shell history, the operator's memory of it.
**Destroying it is the point at which the leaked copy stops being useful.** Until then, anyone
holding it can still read every document and forge new ones (step 9). Do not destroy the old key
while any summary still reports a conflict: an unresolved conflict means a row may still depend
on the old key.

### 9. Say what rotation did NOT do.

In this tree's own words (ADR 0010): **rotate to stop ongoing exposure; accept that data already
read is gone; treat the incident as a disclosure.**

- Data already read under the leaked key is gone. Ciphertext read is plaintext held.
- A forged document for **any** `user_id` was possible for as long as the key was held: master key
  plus a dump is sufficient to produce a validly-sealed document for a chosen user (every AAD field
  is attacker-forgeable once the key is known). Reasoned from `Seal`'s signature and confirmed at
  the cipher level, not verified through a real HTTP round-trip.
- **Since ADR 0016 the same applies to per-user notification credentials**: master key plus a dump
  is sufficient to forge a validly-sealed credential for any `(user_id, channel)` — a webhook URL
  lever would call, or a Pushover token/user pair. The notification domain's separation from the
  settings domain does not help here: both derive from the same leaked key.
- **Re-wrapping does not reverse queued deliveries that already skipped a broken channel.** If
  another channel accepted the row, it completed; if no destination remained, it was parked as
  `channel_off` and remains subject to the 14-day retention. Restoring or re-wrapping credentials
  does not automatically resend those skipped destinations.
- What a key leak alone does NOT buy: device impersonation. Device tokens and session hashes are
  SHA-256 digests, not derivations from this key.

---

## Part B — the HOST was compromised

A different document's worth of content, and the differences from Part A are the point:

| | Key compromise (Part A) | Host/process compromise (Part B) |
| --- | --- | --- |
| Subject | one key | the host and everything on it |
| Blast radius | which ciphertext was decryptable under this key | which secrets this host could reach — `LEVER_DATABASE_URL` (a full Postgres credential), `LEVER_SMTP_PASSWORD`, `LEVER_SETTINGS_MASTER_KEY`, every OIDC client secret on the box, every session and device row |
| Primary remedy | re-wrap under a new key | **rebuild from clean media**; restore from a pre-compromise backup |
| Ordering | stop new use before replacing; do not delete until verified | **fix and rebuild BEFORE issuing any new key** — else you hand over the new one |
| Does rotation fix it? | for forward exposure, yes | **no** — backdoors and persistence survive rotation |
| Notify | users of the compromised key | whoever ran the host, plus every party whose secret was on it |

The steps, in order:

1. **Contain and take the host out of service**, but preserve forensic state first if you have it.
2. **Notify everyone the host reached:** whoever ran the host, every party whose secret was stored
   on it (the database, the SMTP provider, the OIDC IdP, every synced user's settings corpus).
3. **Rebuild from clean media. Restore from a pre-compromise backup — a backup taken AFTER
   compromise is as suspect as the host.**
4. **Only now issue the new key**, and only on the rebuilt host: Part A steps 5–8 apply to the new
   machine, with one addition — re-seed the database from the pre-compromise backup (or accept the
   exposure window) BEFORE the re-wrap, because the re-wrap writes to whatever database the tool
   points at.
5. Rotation does not fix this and never will: whatever backdoor or persistence mechanism got the
   attacker in survives any key change. "**Rotation is not eradication.**"

## The handoff

If the leak vector is host compromise — an attacker had `lever`-user or root access, read
`/proc/<pid>/environ` or `ps eww`, or simply read `/etc/lever/lever.env` — **hand off to Part B and
do not issue the new key until the host is rebuilt.** Issuing a new key on a compromised host hands
the attacker the new one at the next boot.

These are two runbooks, not one document with two moods, and the standard says so explicitly:
"**separate runbooks per key type** … different jobs with different blast radius", and "**Rotation
is not eradication** … rotating keys may not remove backdoors or persistence." The overlap is
written here as this explicit handoff because lever's key is *deliberately* on the host in a file
the process reads at boot — the KEK/DEK co-location ADR 0010's "honest limit" section refuses to
gloss over.

## The operator's full menu today

| Action | Available? | Cost |
| --- | --- | --- |
| **Unset the key + restart** | YES | Safe (Part A step 3). Service answers 503; ciphertext stays; reversible. |
| **Change the key** | YES | **Data loss that looks right** (Part A step 2). Every row 500s forever, no diagnostic. |
| **Delete the `user_settings` table** | AVAILABLE AND WRONG | `migrations.Down` returning `DownUnsupported` (`internal/store/migrations/runner.go`) is a guardrail against the TOOL, not against a human with `psql` — so the action is available to you. ADR 0006 rejects it on the merits anyway: it would destroy data the operator may still need while doing nothing about the leak. |
| **Reset one user's settings** | YES | Per-user, CSRF-protected, human-scoped — the website's reset (`internal/web/handlers_settings.go`). Does nothing for a leak; listed so the menu is complete. |
| **Revoke a device / sign out sessions** | YES | Does NOT touch the document: settings are keyed on `user_id`, not on any device or session. A revoked device's already-pulled data stays pulled. |
| **Restore from a backup** | NOTHING EXISTS | No backup tooling, no restore path, no record of where the key was put (Part A step 4). |
| **Re-wrap properly** | YES (since `ca1d516`; both credential classes since ADR 0016) | Stop all old application writers, then run `lever rewrap -notification-credentials` with both keys available; keep writers stopped through activation. Part A steps 5–7. The only non-destructive rotation, and it now covers `user_settings` AND `notification_credentials` in one pass. Queued rows already skipped or parked are not automatically redelivered. |

## What this runbook does not cover

Online re-wrap (impossible by construction — ADR 0010, Decision 1); a per-row key version (the
downgrade path the design refuses); a KMS (deferred, named; and it would not fix process compromise
anyway); a separate master key for notification credentials (ADR 0016 deliberately shares the
settings key in a separate cipher domain — there is no second key to rotate); and the Archimedes
client's post-rotation 412 behaviour (unbuilt, unverified). A
process-compromise runbook beyond Part B's table — host hardening, forensics, rebuild tooling — is
a deployment document and outside this tree.