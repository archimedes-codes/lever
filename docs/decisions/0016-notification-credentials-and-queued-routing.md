---
status: accepted
date: 2026-12-22
supersedes: 0009-notification-queue-and-deployment-scoped-channels.md (decision 5)
---

# Per-user notification credentials are sealed in the database under the shared settings master key, and queued delivery routes to them

**This record SUPERSEDES ADR 0009's decision 5** ("Channel credentials are DEPLOYMENT-SCOPED, and that is a DEFERRAL rather than a refusal"). ADR 0009's body is history and is NOT edited: decision 5's deferral was correct when it was written — the tree had no secret-at-rest class for credentials, no website form carrying a secret, and no key-custody answer. This record is where the deferral resolves, and it records the resolution rather than rewriting the history that made the deferral rational.

**The decision, in one line.** A signed-in user can store a full per-user credential for each of the three webhook channels — the Discord/Slack webhook URL, and the Pushover application token plus user key — sealed at rest in `notification_credentials` under the **same** `LEVER_SETTINGS_MASTER_KEY` that protects `user_settings`, in a **notification-specific cipher domain** (`internal/notifycred`) that the settings cipher cannot open and vice versa. Queued delivery resolves the owning user's current preferences at delivery time, combines them with the deployment channels into ONE fan-out with any-success semantics, and skips a broken channel without failing the others. `lever rewrap` rotates both credential classes in one pass.

## Decisions

**1. ADR 0009 decision 5 is superseded: the credential is per-user and stored, not deployment-scoped and environmental.**

The reason the deferral was filed — "a new secret-at-rest class, the tree's first website form carrying a secret in its body, a new leaf crypto package, and a key-custody decision" — is exactly what Tasks 3–6 built, and each piece is now decided here rather than left open:

- **The secret-at-rest class exists**: `notification_credentials` (migration 0012) holds one opaque `credential jsonb` per `(user_id, channel)`, with a composite primary key, a channel CHECK, an `enabled` flag and a CAS `version`. The store stores bytes and decides nothing about what they mean; it never imports the cipher.
- **The website form carrying a secret exists**: `POST /settings/notifications` behind session and CSRF, with password-type secret inputs and a metadata-only view — the page, the redirect and the logs never carry an address, a ciphertext, a plaintext, a token, a URL or a user key. The adapter may decrypt to determine `Usable`, then drops the plaintext.
- **The leaf crypto package exists**: `internal/notifycred` is stdlib-only and imports nothing of lever's. The direct dependency count stays at four; no `LEVER_` variable is added.
- **The key-custody decision is made**: reuse `LEVER_SETTINGS_MASTER_KEY` (decision 2 below), with the two-slot ACTIVE/PREVIOUS rotation model of ADR 0010 applying to both credential classes.

**2. The master key is SHARED, and domain separation is what keeps the two cipher domains apart.**

Both `internal/settings` and `internal/notifycred` derive their data-encryption keys from the one operator master key, `LEVER_SETTINGS_MASTER_KEY`. This is deliberate, and it is the reason rotation is a single operation rather than two: `lever rewrap` re-seals `user_settings` rows and `notification_credentials` rows under the new key in one run, over the same old/new key pair.

Sharing the key does not merge the domains. The two packages keep them apart by construction:

- **different HKDF salts and infos** — `internal/settings` uses its own `dekSalt`; `internal/notifycred` uses the fixed `lever-notifycred-v1` salt and a per-(user, channel) info prefix;
- **different AAD purposes** — the notification cipher binds a fixed `notification-credential` purpose into every AAD, alongside the key version, the format version, the user id and the channel. A settings-domain ciphertext cannot be opened by the notification cipher, and a notification credential cannot be opened by the settings cipher. `internal/notifycred`'s `TestWrongPurposeCannotOpen` pins the settings→notifycred direction and `TestSettingsCipherCannotOpenANotificationCredential` pins the notifycred→settings direction, so both directions are asserted.

The consequence the operator must understand: **a leak of `LEVER_SETTINGS_MASTER_KEY` exposes BOTH classes** — every settings document and every per-user notification credential. There is no separate key to rotate for the second class, and there must not be: a second master key would be a second rotation runbook, a second slot pair and a second failure mode, for no isolation the domain separation does not already give.

**3. Per-user routing applies to QUEUED delivery only, and the synchronous path is unchanged.**

The website's per-user preferences are consulted by the queue resolver at DELIVERY time — `notify.QueueChannelResolver.ChannelsForUser`, implemented by `notifyCredentialResolver` in `cmd/lever`. The synchronous fallback (`buildNotifier`, the operator probe) keeps its deployment-scoped behaviour exactly: no per-user lookup, no new failure mode on the request path. A device still cannot choose a destination; the only address a request may name is the operator probe's.

**4. The fan-out is combined, and any one acceptance completes the row.**

Queued delivery builds ONE `notify.Fanout` over the deployment channels followed by the user's resolved channels, in a fixed order. Any one channel accepting the message completes the queue row; failed channels are not independently retried. This preserves ADR 0009's fan-out shape and its any-success semantics rather than introducing per-channel routing — at three channel kinds a routing matrix is schema for a query lever cannot express with one two-valued label.

**5. Every channel requires a verified email, and a broken channel skips only itself.**

The verified-OIDC-email gate is unchanged: `Message.To` remains the verified `users.email` address, and the four-cause collapse (no enabled channel / no address / unverified address / no such user) remains an enumeration defence. A per-user credential that is undecryptable, malformed or incomplete skips ONLY that channel, with a type-only log carrying the user id and channel — it never fails the row, and it never becomes a delivery success. A store/read failure is a queue infrastructure error and leaves the row for lease recovery; it is not swallowed into a skip.

**6. Queued post-`DATA` SMTP retries stay the owner-selected at-least-once behaviour.**

ADR 0009's decision 1 stands: the queued path is at-least-once to the channel with a duplicate window on a worker crash, because none of the three webhook channels offers an idempotency key. The per-user credentials do not change that; they change only which channels receive the message.

**7. Dead letters stay operator-only.**

The 14-day retention, the park logs, the boot count and the documented operator SQL inspection are unchanged. There is no website inspection route and no per-user dead-letter view: a dead-letter row is durable PII, and exposing it per user would be a new disclosure surface, not a convenience.

**8. Re-wrap and key loss now cover both credential classes.**

`lever rewrap` runs the settings walk first and then, when `-notification-credentials` (or `-notification-cursor`) is given, the notification-credentials walk. Both walks share the old/new key resolution, the counters, the skip-if-already-current arm, the CAS at the version read and the type-only logging rule. The notification walk is keyset-paged on the composite `(user_id, channel)` cursor via `ListNotificationCredentialsAfter`, advances the cursor to the last row of every successfully read page — including pages containing failed or conflicted rows, so a resume cannot loop — and performs no writes under `-dry-run`. When both walks run, a `failed > 0` **or** `conflicted > 0` in either summary makes the run return a partial-run, non-zero error after both summaries print; the settings-only path keeps its legacy behaviour, including conflicted-only success. A `conflicted` row is **unresolved** — the competing writer may have preserved the old-key ciphertext while bumping the version, so a conflict never proves the row is current under the new key. Because the cursors advance past failed and conflicted rows, a partial run must be followed by a **fresh full walk with empty cursors**, not a resume from the printed cursor; the rotation gate is `failed == 0` AND `conflicted == 0` in both summaries before the key is swapped or the old key destroyed (`docs/runbooks/settings-key-compromise.md`).

The consequences of a key change WITHOUT a re-wrap are therefore doubled, and stated plainly: every `user_settings` row AND every `notification_credentials` row answers undecryptable. On the settings routes that is a 500 with a type-only log; on queued delivery it is a broken-channel skip (the channel is skipped, the row is not failed), so the symptom is silent loss of the per-user channel rather than an error — the operator must read the re-wrap counters, not the delivery logs, to find it. `docs/runbooks/settings-key-compromise.md` now rotates both classes in one pass and names this symptom.

A key loss is a disclosure, not an encryption problem rotation can undo: data already read under the leaked key is gone, and a forged credential for any `(user, channel)` was possible for as long as the key was held — every AAD field is attacker-forgeable once the key is known. Rotation stops ongoing exposure; it does not reclaim what was read.

## Consequences

- **Two reversible secret classes now share one key.** The key inventory (`docs/key-inventory.md`) gains the `notification_credentials.credential` column as a second reversible row under `LEVER_SETTINGS_MASTER_KEY`, and its "what breaks when it rotates" answer now names both classes.
- **The website's first secret-bearing form is behind session + CSRF with a metadata-only view**, and its tests pin that no secret appears in the page, the redirect or the logs. This is the boundary every future secret-bearing form must meet.
- **No new `LEVER_` variable and no fifth direct dependency.** The notification cipher is stdlib-only; the store imports neither cipher; the composition root performs the key decoding with `settings.DecodeMasterKey` and hands the bytes to `internal/notifycred`.
- **The synchronous fallback and the operator probe are unchanged**, so the per-user routing cannot regress the request path's latency or its failure modes.
- **A re-run of `lever rewrap` is safe**: a row already under the new key is `skipped`, so a non-zero exit with `moved > 0` converges on re-run. The one-walk failure ordering (a settings hard error stops before the notification walk starts; row-level failures in either walk do not stop the other) is pinned by `cmd/lever`'s orchestration tests. A `conflicted` row is unresolved, not current: the run exits non-zero when either walk reports one, and — since both cursors advance past conflicted rows — the remedy is a fresh full walk with empty cursors, not a resume. A conflict alone never certifies new-key currency or unconditional convergence.
