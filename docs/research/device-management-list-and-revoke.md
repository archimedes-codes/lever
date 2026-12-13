---
status: current
last-verified: 2026-12-12
verified-by: web research + local code read + local measurement — 3 parallel angles, ~45 sources, 2026-12-12
task: tsk_f426f3e8-f518-4f61-b856-153952129f32
---

> **Citation banner (added 2026-12-14):** `file.go:NNN` citations in this report are to the tree as at its research date. Since then `internal/auth/pairing.go` was split into `pairing.go` + `service.go` (the `PairingService` symbols now live in `service.go`); cite the symbol, not the line. Line citations into other files may also have drifted.

# Device management: what the option set actually looks like

Research for card `tsk_f426f3e8` — "Device management: list and revoke paired devices".
This report gathers evidence and lays out the option set. It does **not** decide anything:
three of the card's open questions are intent questions, and they belong to the design
session that follows this report.

**The question this answers:** given that lever verifies a device token against the database
on every request, has no second credential class, and has no mint path — what should an
operator-facing device list and revoke path look like, what does a last-seen signal cost, and
what happens to a client that gets revoked?

**Verified against `main@302b5e6`.** Two caveats that change how this report reads:

- **ADR 0002 is not on `main`.** *(Resolved 2026-12-12: `docs/device-token-lifecycle` has since
  been squash-merged, so both files below are on `main`. The caveat is left in place rather than
  deleted because it is a statement about the tree this report was verified against — `302b5e6` —
  and rewriting it would make the report claim more than it measured.)*
  `docs/decisions/0002-device-token-lifetime-revocation-and-scope.md`
  and `docs/research/device-token-verification.md` exist only on the unmerged branch
  `docs/device-token-lifecycle` (5 commits ahead of `main`). Where this report relies on
  ADR 0002 it says so. `main` carries ADR 0001 only.
- **Angle 3's measurements are local, not published.** A throwaway `postgres:16-alpine`
  (server 16.16) in Docker, lever's real `devices` shape, `MaxConns` 20 rather than lever's
  10. Reproducible, directionally sound, quantitatively approximate. Labelled **[T4]**
  throughout.

Credibility tiers: **T1** normative/official (RFC, NIST, PostgreSQL docs) · **T2** vendor
docs, official source code, issue trackers · **T3** third-party engineering posts and
measurements · **T4** measured in this session · **Local** code in this tree.

---

## Executive summary

1. **The card's premise is stale, and the correction is load-bearing.** `RevokeDevice` is
   implemented and tested on `main`, end to end: `store.revokeSQL` stamps `revoked_at`,
   `deviceSQLName` carries `revoked_at IS NULL`, `VerifyDeviceToken` therefore reports a
   revoked device as `ErrInvalidToken`, and a live-Postgres test pins that the row survives
   and the token stops working. What does **not** exist is any *read* of devices, any route or
   handler that can reach the revoke path, and any last-seen column. The card is a
   visibility-and-reach card, not a revocation card.

2. **ADR 0002 already rejected inactivity expiry** — "`devices.last_used_at` plus a write on a
   lookup that is read-only today, and a sweep" — on the grounds that it "buys a bounded
   staleness with the same lockout risk as a hard expiry", and that lever has no sweep
   mechanism at all (`tsk_53979621`). A last-seen column for *visibility* is not the same
   feature as inactivity *enforcement*, but the design session must say which one it is doing,
   or a later reader will read the ADR as a veto.

3. **No surveyed system lets a device-scoped credential manage sibling devices.** All seven
   introduce a second, higher-privilege class. lever has no users, no OIDC, and no writer for
   `users` (ADR 0001; card `tsk_0ea78178`), so there is nothing to elevate *to*. The only
   shape available without new infrastructure is *self-only* management — and lever already
   has the piece that shape needs: `auth.DeviceFrom` puts `{ID, Name}` in the request context.

4. **Self-revocation needs no special case in lever**, and RFC 7009 §2.1/§2.2 is the normative
   cover: answer first, respond 200 whether or not the token existed, and the client must not
   reuse it. Because verification is per-request, a revoke landing mid-request cannot affect
   the in-flight handler.

5. **The last-seen evidence is unusually concrete: the column is cheap, the unthrottled write
   is not, and the index is the expensive half — permanently.** Measured: an unthrottled
   per-request touch cost **5.9×** throughput under concurrency and produced **zero** HOT
   updates; a throttled one cost **2.4×**. GitLab's INC-12449 is the citable production
   failure. Every system surveyed buckets the write (5 s to 15 min) and compares it against a
   threshold in days.

6. **Re-pair is human-in-the-loop in every precedent found, with no exception.** No source
   describes an automatic re-pair window after revocation. Notification to the human on
   revocation *and* on new pairing is a NIST SHOULD/SHALL and ships as a product feature in
   three surveyed products — and lever already has a `Notifier` seam to send it through.

---

## Findings

### F1. The revoke write path exists; enumerate and reach are the gap

**Verified locally** (all `main@302b5e6`):

| Layer | What exists | Where |
| --- | --- | --- |
| SQL | `UPDATE devices SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL` | `internal/store/store_pairing.go:117` |
| Store | `(*PG).RevokeDevice`, wrapping zero rows as `errDeviceNotRevocable` | `internal/store/store_pairing.go:232-252` |
| Service seam | `auth.PairingStore.RevokeDevice` | `internal/auth/pairing.go:365` |
| Service | `PairingService.RevokeDevice` — nil-store guard, `%w` wrap, Debug log of the device id only | `internal/auth/pairing.go:519-530` |
| Adapter | `pairingStoreAdapter.RevokeDevice` forwards untouched | `cmd/lever/pairing.go:130-133` |
| Enforcement | `deviceSQLName` carries `AND revoked_at IS NULL`; `VerifyDeviceToken` maps a miss to `ErrInvalidToken` | `internal/store/store_pairing.go:123`; `internal/auth/pairing.go:547` |
| Test | revoke stamps, row survives, token stops authenticating | `internal/store/store_pairing_device_integration_test.go:26-54` |
| Test | `revokeSQL` must stay conditional on `revoked_at IS NULL` | `internal/store/store_pairing_test.go:318-324` |

**What does not exist anywhere in the tree:**

- A device read. `grep` for any `SELECT` over `devices` returns exactly one statement —
  `deviceSQLName`, the auth lookup. There is no list, no get-by-id, no count.
- A route. `internal/server/routes.go` registers `/healthz`, `/v1/version`, the two pairing
  routes and the one notification route. Nothing device-shaped.
- A handler. `handlers_seams.go` holds the two 501 seams (pairing mint, notification test);
  there is no device seam.
- A last-seen column. `devices` is `id, name, created_at, token_hash, revoked_at` plus the
  nullable `user_id` from `0002`.

The card's own Done-when is therefore two deliverables, not one: **enumerate** (a new read,
new surface) and **reach** (something that can call the revoke that already exists). The
second is smaller than the card implies and the first is bigger.

---

### F2. Who may manage devices — the constraint that shapes everything else

**Verified: no surveyed system lets a device-scoped credential enumerate or revoke peers.**
Every one introduces a second class with higher privilege.

| System | Surface | Credential that may call it | Tier |
| --- | --- | --- | --- |
| GitHub org PAT review | `GET /orgs/{org}/personal-access-tokens` | "Only GitHub Apps can use this endpoint" | T2 |
| GitHub OAuth grants | `DELETE /applications/{client_id}/grant` | Basic `client_id:client_secret` — the *app's* secret; the victim is named by token in the body | T2 |
| GitHub Apps installations | `GET /app/installations` | the App's JWT, not an installation token | T2/T3 |
| Vault token listing | `LIST /auth/token/accessors` | requires `sudo`; "tightly controlled as the accessors can be used to revoke very large numbers of tokens and their associated leases at once" | T2 |
| Grafana service accounts | `GET /api/serviceaccounts/search` | `serviceaccounts:read`; creation requires Admin | T2 |
| Tailscale devices | `GET /api/v2/tailnet/{t}/devices`, `DELETE /api/v2/device/{id}` | `devices:core:read` / `devices:core`, and a `devices:core` credential must carry mandatory tags | T2 |
| GitLab deploy keys (instance-wide) | `GET /deploy_keys` | "requires administrator access and is not available on GitLab.com" | T2 |
| GitLab own PATs | `GET /personal_access_tokens` | the user's own PAT — self only, unless admin | T2 |

Sources: [GitHub org PATs](https://docs.github.com/en/rest/orgs/personal-access-tokens),
[GitHub OAuth applications](https://docs.github.com/en/rest/apps/oauth-applications),
[Vault token auth](https://developer.hashicorp.com/vault/api-docs/auth/token),
[Vault token concepts](https://developer.hashicorp.com/vault/docs/concepts/tokens),
[Grafana service accounts API](https://grafana.com/docs/grafana/latest/developers/http_api/serviceaccount/),
[Tailscale api.md](https://github.com/tailscale/tailscale/blob/4e822c031fa134adfe66d5bbce7b3dcb2d427ee3/api.md),
[Tailscale trust credentials](https://tailscale.com/docs/reference/trust-credentials),
[GitLab PATs API](https://docs.gitlab.com/api/personal_access_tokens/),
[GitLab deploy keys API](https://docs.gitlab.com/api/deploy_keys/).

**Three shapes exist, and lever sits awkwardly between them.**

**(a) Self-only management.** The caller's own credential is sufficient because it can only
ever see itself. GitLab: `DELETE /personal_access_tokens/self` — "Any token can use this
endpoint", paired with a `self` keyword on `GET`. Keycloak's Account API
`GET /realms/{realm}/account/devices` is scoped in source to
`session.sessions().getUserSessionsStream(realm, user)` — the authenticated user's own
sessions — and `DeviceRepresentation` carries a `current` boolean, "whether this device hosts
the current session", which the account UI uses to hoist the caller's own row to the top
rather than hiding it. Tailscale writes the same rule into its scope table: `GET
…/keys/{keyId}` is permitted "for itself only".
**Needs in lever: nothing new.** `auth.DeviceFrom(ctx)` already yields `{ID, Name}` on every
authenticated request (`internal/auth/pairing.go:150`).

**(b) Ownership-filtered list.** The list query itself is scoped by the caller. Tailscale: "If
the API call is made with a user-owned API access token, this returns only the keys owned by
that user. If … with an access token derived from an OAuth client, this returns all keys owned
directly by the tailnet." GitLab: "For administrators, returns all … For non-administrators,
returns all of their personal access tokens", enforced with a **401** when a non-admin passes
`user_id`. Grafana: "The user who creates a service account can read, update and delete the
service account that they created."
**Needs in lever: a populated `devices.user_id`.** The column exists and is NULL for every row
(`0002_users_and_owner.sql`), because nothing populates `users` (ADR 0001).

**(c) Elevated credential.** A device token is never enough. This is what all of GitHub's
review endpoints, Vault's `sudo`, Grafana's RBAC and Tailscale's scopes are.
**Needs in lever: a second class that does not exist.** No signup, no OIDC, `users` has no
writer — card `tsk_0ea78178` records that nothing can mint a pairing code for exactly this
reason.

**An honest gap, recorded rather than papered over:** no surveyed source states an explicit
rule "a device/agent token must not manage devices". Every refusal found is *structural* — a
scope the credential lacks, an admin requirement, a 403 — never a written prohibition. The
nearest citable statements are GitLab's `403: Forbidden if the token is not allowed to rotate
itself` and Tailscale's `devices:core` scope requirement. lever's own code already records the
circularity that produces this: `internal/server/handlers_seams.go:22-29` — "the only
credential that exists is a device token — circular for the first device".

**Two further local facts that constrain the choice.** `auth.Device` is `{ID, Name}` only — it
carries no owner, so an ownership check would need a store read the context does not have. And
lever's one precedent for a per-route collaborator (`claim_budget.go`, mounted with
`r.With(...).Post(...)`, `ARCHITECTURE.md` "Adding a route-scoped middleware") is the shape a
scoped management surface would naturally take.

---

### F3. Self-revocation: answered by the standard, and already safe in lever

**RFC 7009 is the only normative text that speaks to the ordering directly**
([rfc7009](https://www.rfc-editor.org/rfc/rfc7009.txt)):

- §2.1: "The invalidation takes place **immediately**, and the token cannot be used again
  after the revocation. In practice, there could be a propagation delay… Implementations
  should minimize that window, and **clients must not try to use the token after receipt of an
  HTTP 200 response**."
- §2.2: "The authorization server responds with HTTP status code **200** if the token has been
  revoked successfully **or if the client submitted an invalid token**… invalid tokens do not
  cause an error response since the client cannot handle such an error in a reasonable way."
- §2.2.1: on 503, "the client **must** assume the token still exists and may retry."
- §3: distinguishes self-contained tokens from tokens that are "**handles** referring to
  authorization data stored at the authorization server", which "requires a resource server to
  issue a request… **every time a client presents an access token**". lever is the handle
  case, and it is the case where the server is authoritative and propagation delay is not a
  real problem. Closing line worth quoting to anyone proposing a cache: "**The cost of
  revocation in terms of required state and communication overhead is ultimately the result of
  the desired security properties.**"

**The verb shape, in production.** Three mutually exclusive designs were found:

1. **Self-revocation is a first-class verb.** Vault `POST /auth/token/revoke-self` — "Revokes
   the token used to call it and all child tokens" — has a dedicated `handleRevokeSelf` in
   `vault/token_store.go`, and a `tokenRevocationPending = -1` constant whose comment
   describes lever's exact situation: the token "is currently fulfilling its final use; after
   this request it will not be able to be looked up as being valid." GitLab's
   `DELETE /personal_access_tokens/self`. Tailscale's read-your-own-key scope rule.
2. **Self is allowed on some verbs and forbidden on others.** GitLab only: self-*revoke* is
   unconditional, self-*rotate* returns "403: Forbidden if the token is not allowed to rotate
   itself".
3. **Not self-service at all.** GitHub's app-grant endpoints authenticate with the app secret
   and name the victim in the body; Grafana's token delete has no `self` form.

**Response codes observed:** GitLab 204, GitHub 204, Tailscale 200 with an empty body, Grafana
`200 {"message":"API key deleted"}`, Vault's CLI prints "Success! Revoked token (if it
existed)". **No surveyed system special-cases "the caller's session dies mid-request" as an
error path.**

**For lever specifically:** verification is per-request (ADR 0002, on the unmerged branch, and
true of `main`'s code regardless), so the in-flight handler is unaffected by a concurrent
revoke. The card's open question #2 — "does it drop your own session?" — has no failure mode
to design around; it has an *etiquette* question left (does the response name the device you
just killed, and does the caller learn it from a 200 or from its next 401).

---

### F4. Soft revoke is decided, tested, and independently corroborated

`revokeSQL` stamps and keeps; `store_pairing_test.go:322` asserts the SQL stays conditional;
`store_pairing_device_integration_test.go:26-54` proves against a live Postgres that the token
stops working **and the row survives**. The rationale is written in three places:
`0001_init.sql:23-26` ("the row stays so audit history survives"),
`store_pairing.go:219-221`, `auth/pairing.go:518-519`.

The card's open question #3 is therefore closed by the tree, not by this report. The evidence
corroborates the existing choice:

- **NIST SP 800-63B §4.1** [SHALL]: "CSPs **SHALL** maintain a record of **all** authenticators
  that are bound to each subscriber account… The record **SHALL** contain the date and time of
  significant authenticator life cycle events… **SHOULD** include information about the source
  of the binding." The lifecycle record is required to survive the event.
  ([800-63B events](https://pages.nist.gov/800-63-4/sp800-63b/events))
- **§4.4** separates the two duties: the CSP SHOULD "provide for its erasure or destruction"
  of the *authenticator*, which is not the *record*. lever stores only a SHA-256 hash
  (`0001_init.sql:11-14`), so there is no credential to erase.
- **GitLab**: "Revoked tokens are **not deleted immediately**, but you can filter token lists
  to show only active tokens"; bot tokens are deleted 30 days after the last one dies, as a
  named, configurable Self-Managed setting. The credentials inventory shows "if the token was
  previously expired or revoked, the associated date is displayed".
- **Google's device page** keeps revoked entries visible "marked with a Signed out label" —
  soft-delete-visible-with-state, the same posture as lever's.
- **Apple Business**: released devices "remain in the device listing", showing the release date
  and who released it.

**What lever's retained row does not record:** *who* revoked it, from where, or why. NIST §4.1
requires source information for *binding* events; nothing found requires an actor on a
*revocation* event. Recorded as a gap (G7), not a defect.

---

### F5. What a client learns when it is revoked — and the re-pair lifecycle

#### No standard defines "revoked" as a distinct outcome

- **RFC 6750 §3.1**: `invalid_token` covers a token that is "expired, **revoked**, malformed,
  or invalid for other reasons", and the resource "**SHOULD** respond with the HTTP **401**" —
  SHOULD, not MUST. No RFC defines a `revoked` error value; the registered set is
  `invalid_request`, `invalid_token`, `insufficient_scope` (§6.2.1–6.2.3, the last being 403).
  §3 also prescribes a *bare* challenge with **no** error attribute when credentials are
  absent — two different obligations for what a client experiences as one 401.
  ([rfc6750](https://www.rfc-editor.org/rfc/rfc6750.txt))
- **RFC 8628 §3.5** (not §5.2, which is brute-forcing) defines exactly four error codes:
  `authorization_pending`, `slow_down`, `access_denied`, `expired_token`. **None means
  revoked.** Its closing rule is the one that matters here: "If the client receives an error
  response with **any other error code, it MUST stop polling**." So inventing a `revoked` code
  is terminal for the client by definition. §3.1 additionally says a client "SHOULD only
  commence a device authorization request **when prompted by the user and not
  automatically**". ([rfc8628](https://www.rfc-editor.org/rfc/rfc8628.txt))
- **RFC 9700 (BCP 240)** is silent on revocation response shapes; its direction of travel is
  sender-constraining (§2.2.1) and refresh-token rotation (§2.2.2, §4.14.2), and §4.14.2
  explicitly accepts locking out *both* parties on a detected replay — "at the cost of forcing
  the legitimate client to obtain a fresh authorization grant".
  ([rfc9700](https://www.rfc-editor.org/rfc/rfc9700.txt))
- **RFC 6749 §5.2** uses 400 + `invalid_grant` at the *token* endpoint for a grant that is
  "invalid, expired, revoked… or was issued to another client". So the same underlying fact is
  400/`invalid_grant` at one endpoint and 401/`invalid_token` at the other.

**lever today** collapses unknown ≡ revoked ≡ expired into one 401
(`internal/auth/pairing.go:63-66`, `:237`, `:287-306`) and its `WWW-Authenticate: Bearer`
carries no parameters. The body `{"error":"invalid token"}` is local invention — no RFC
specifies a body.

#### Real systems do distinguish, and the pattern is consistent

**The status code stays 401; the discriminator moves into a machine-readable token that only a
caller already holding the credential can usefully consume.**

| System | Distinguishes? | Evidence | Tier |
| --- | --- | --- | --- |
| GitLab | Yes | `401` + `error="invalid_token"` + `error_description="Token was revoked…"`; `meta.auth_fail_reason=token_revoked` in `api_json.log` | T2 |
| Slack | Yes | distinct `token_revoked` code alongside `not_authed`/`invalid_auth`/`token_expired` | T2 |
| Ory Hydra | Yes | `invalid_grant` (unknown/used) separated from the four RFC 8628 codes | T2 |
| GitHub | Partially | expires and revokes both answer 401 `Bad credentials`; the distinction lives in the audit/security log | T2 |
| RFC 7662 §4 | **No — the opposite** | an inactive-token introspection response "SHOULD NOT contain any additional claims beyond the required `active` claim" | T1 |
| lever | No | one 401 for all three states | Local |

GitLab's own issue tracker treats the *asymmetry* as the bug, not the disclosure:
[gitlab#634370](https://gitlab.com/gitlab-org/gitlab/-/issues/634370). GitLab's troubleshooting
doc confirms the operator value — `meta.auth_fail_reason` plus `meta.auth_fail_token_id` turns
"my laptop can't reach the API" into a one-line diagnosis
([token troubleshooting](https://docs.gitlab.com/security/tokens/token_troubleshooting)).

**lever already carries the distinction internally and only collapses it on the wire.**
`store_pairing.go:219-228` says a caller needing to tell "revoked just now" from "revoked long
ago" can read `revoked_at`, which is stamped and kept. And lever's *pairing-code* taxonomy
already separates `ErrCodeExpired` (410) from `ErrCodeConsumed` (409) from `ErrCodeUnknown`
(`internal/auth/pairing.go:86-125`) on the argument that "RFC 8628 §3.5 requires a client to be
able to tell 'act again' from 'start over'". That argument has not been applied to the device
token path.

#### Re-pair: human-in-the-loop everywhere, no exception found

- **RFC 8628 §3.5**: on `expired_token` the client "MAY commence a new device authorization
  request but **SHOULD** wait for user interaction before restarting". §3.1: never
  automatically. There is no resume, no renew, no re-pair window — only re-start.
- **Ory**: re-pairing is a brand-new device authorization request, and reusing the old code is
  terminal *and* destructive — "presenting a `device_code` again after it was exchanged
  **revokes the access and refresh tokens issued from it**".
- **GitHub**: "It is not possible to restore an expired or revoked token."
- **Apple Business Manager**: after release a device "needs to be erased and restored"; the
  confirm step reads "I understand that this cannot be undone"; re-enrolment runs through
  attended Setup Assistant.
- **Microsoft Intune**: after wipe/reset devices "can immediately re-enroll" — but only via
  attended setup; a device released from ABM can take "up to 45 days" to disappear from Intune.

**What prevents a revoked machine from re-pairing in every precedent: it has no secret it can
present.** Re-enrolment requires an attended erase, a reseller re-assignment, or a fresh
human-approved pairing. **No precedent grants a revoked credential any right to re-enrol
itself** — and in lever the same is true by construction, since `POST /v1/pairing/code` is a
501 seam and nothing can mint a code without a human (`tsk_0ea78178`).

#### Notifying the human is the strongest repeated finding, and lever has the seam

- **NIST 800-63B §4.1.2.1** [SHALL]: "When an authenticator is added, the CSP **SHALL** notify
  the subscriber via a mechanism **independent of the transaction** binding the new
  authenticator." **§4.4** [SHOULD]: "The CSP **SHOULD** notify the subscriber when an
  authenticator is invalidated." §4.6: notifications go to *all* stored addresses, CSPs SHALL
  support at least two, and the notification SHALL carry instructions for a recipient who
  repudiates the event.
- **Ping Identity** ships both directions as product features: template `new_device_paired`
  (variables include `report.fraud` — "inserts a link for reporting fraudulent pairing
  attempts") and template `credential_revoked` — "Users will receive this message when a
  credential they have is revoked".
- **Microsoft Intune**: enrollment notifications let the admin "add a custom message… with
  information about how to report an unrecognized device", and "end users will then be asked to
  verify the enrollment and, if suspicious, it can be reported from the notification".
- **GitLab**: "The access token is revoked and the user is notified by email."
- **Closest small-vendor analogue to lever's shape** — TRMNLY, macOS remote control: pairing
  codes with a 10-minute TTL, a confirm page that "names the device, its platform and app
  version before you confirm", and the failure line "**Remote client gets 401** — The device
  was revoked, its access expired, or remote access was killed. Re-pair, or extend its access
  on the dashboard." clanker.engineer states the rule the same way: "a revoked connection needs
  a new pairing **with the owner's approval**, never one started silently after a denial or
  revocation".

lever has `internal/notify` with a `Notifier` seam, a log channel and an email channel, and a
backlog card (`tsk_16a64330`) to wire `POST /v1/notifications`. Whether a revoke *notifies* is
an intent question; the evidence says every comparable product does it and one normative source
requires it.

---

### F6. A last-seen signal: which field, what it costs, and what it is worth

#### The signal that answers "is this stale" is credential use, not a heartbeat

Every system that ships a stale-device indicator computes it from *last time this credential
was used* and publishes a **threshold** rather than a live "online" bit:

| Signal | Who shipped it | Threshold | Tier |
| --- | --- | --- | --- |
| `last_used_at` (15-min span) | AWS IAM access keys — `access_key_1_last_used_date` | 90 days (Security Hub IAM controls) | T2 |
| `last_used_at` (filter) | GitHub fine-grained PATs — `last_used_after`/`last_used_before` | operator's choice | T2 |
| `last_used_at` (explicitly approximate) | Dosya — "a delayed activity clue, **not a request-by-request audit record and not proof that a client has been retired**" | 90 days | T2 |
| `lastSeen` | Tailscale devices | operator's choice; official docs ship a delete-by-`lastSeen` script | T2 |
| `lastAccess` | Keycloak `DeviceRepresentation` | — | T2/T3 |
| inactive-device report | Google Workspace | 30 days | T2 |

**The instructive counter-example.** Tailscale's `lastSeen` is bumped by a *control-plane
keep-alive loop*, not by user activity, which produced a documented bug where a device reported
removed kept updating `lastSeen` every 1–2 minutes
([tailscale#3297](https://github.com/tailscale/tailscale/issues/3297), maintainer: "the
keep-alive loop in control bumps LastSeen unconditionally right now"). **Inference, high
confidence: a `last_seen_at` whose writer is anything other than the authenticated request
itself will lie in exactly the way this card cares about.** That rules out a sweeper or a
heartbeat as the writer, and it is worth noting that lever has no sweeper to begin with
(`tsk_53979621`).

**A column and an events table answer different questions.** The column gives O(1) "is it
stale"; an append-only table gives "what did it do". GitLab is currently *removing* synchronous
event writes from request paths — [#628133](https://gitlab.com/gitlab-org/gitlab/-/issues/628133)
records "audit events are persisted synchronously during GET requests… ~15% of traffic" — which
is evidence that append-per-request is the expensive option, not the cheap one.

#### The column is cheap; the unthrottled write is not; the index is the expensive half

PostgreSQL's rule is unambiguous and it decides the index question on its own:

> "The update **does not modify any columns referenced by the table's indexes**… There is
> sufficient free space on the page containing the old row." — HOT requires both
> ([PG §66.7](https://www.postgresql.org/docs/current/storage-hot.html))

> "Changing the value of only one column covered by one index during an UPDATE *always*
> necessitates a new set of index tuples — one for *each and every* index on the table."
> ([btree §65.1](https://www.postgresql.org/docs/current/btree.html))

`devices` carries three indexes today (`pkey`, `token_hash UNIQUE`,
`devices_active_token_idx`). Indexing `last_used_at` makes it four and every touch writes four
index tuples. There is no core escape hatch: selective index updates are an **unmerged**
CommitFest patch ([6968](https://commitfest.postgresql.org/62/6968), "Tepid").

**Measured [T4]** — lever's real `devices` shape, 200 rows, 20 concurrent workers × 150 ops,
each op being lever's exact lookup plus an optional touch of one hot device (the shape two
simultaneous requests from one machine produce):

| Variant | Throughput | Per-op | `n_tup_upd` / `n_tup_hot_upd` |
| --- | --- | --- | --- |
| Lookup only (today's path) | **4 988 ops/s** | 4.0 ms | 0 / 0 |
| + touch, column **indexed** | **841 ops/s** (**5.9× slower**) | 23.8 ms | 2 548 / **0** |
| + touch, **not** indexed | 602 ops/s | 33.2 ms | 5 529 / 2 494 |
| + touch **throttled** (`WHERE last_used_at < now() - 60s`), indexed | **2 008 ops/s** (2.4× slower) | 10.0 ms | 12 200 / 5 958 |

Two things to read off this. **Under real concurrency, zero updates were HOT** — the
single-session case flatters HOT and the case the card describes does not. And **the throttle is
the difference between a 5.9× and a 2.4× loss**, because on 59 of 60 attempts the throttled
UPDATE writes nothing at all: no dead tuple, no WAL.

**The citable production failure.** GitLab INC-12449
([#608670](https://gitlab.com/gitlab-org/gitlab/-/issues/608670)): "a GET request… also writes
to the database on every call. In that incident **the write was a download timestamp update**.
Under high traffic those writes piled up and caused **503 errors across web, API, pgbouncer,
and patroni**. The immediate fix… **throttled those timestamp writes and removed about 80 % of
the write volume on GET requests**." The throttle in source is a 1-minute exclusive lease with
day-granularity bucketing (`app/services/users/activity_service.rb` @ `v19.6.0-ee`).

**The most directly transferable precedent** — same shape as lever, a hashed-key lookup on
every request — is OpenHands
([`eca5075`](https://github.com/OpenHands/OpenHands/commit/eca5075dc477294cd92af4a6342592f67f6fbcb1)):
"Validation runs on every HTTP request, so an unconditional UPDATE would create a hot-row /
write-contention point under load." The fix folds two guards into one statement so "the row is
touched at most once per debounce window **and concurrent validations don't take a row lock on
each other**": `last_used_at IS NULL` (first use), `last_used_at <= now - debounce_window`
(stale), and `last_used_at == <the value we just read>` as an optimistic CAS — "if another
writer already advanced it… the UPDATE affects 0 rows, and no row lock is taken".
`LAST_USED_DEBOUNCE_SECONDS = 5`. CAPEv2 does the same at 60 s: "Writing on every request
causes needless write load and lock contention."

**Why the guard must be in SQL, not in Go.** Datadog's postmortem
([debugging postgres performance](https://datadoghq.com/blog/engineering/debugging-postgres-performance),
T3): "We expected this new query to have minimal impact… But… **disk writes doubled and WAL
syncs quadrupled**. We discovered that even when an upsert doesn't change any values, **it still
locks the conflicting row, which is recorded in the WAL**." Measured [T4], an unconditional
single-row touch costs **74–84 bytes of WAL** whether or not the value changed.

**A separate `device_last_seen` table does not escape this** — one row per device is the same
hot row, plus a JOIN or a second round trip. Inference from the MVCC docs, high confidence; no
surveyed system ships that shape for last-used, and every one that needed it throttled the
write instead.

#### Migration cost — the cheap part, with the one footgun named

> "When a column is added with `ADD COLUMN` and a **non-volatile `DEFAULT`** is specified…
> **In neither case is a rewrite of the table required.**"
> ([ALTER TABLE, Notes](https://www.postgresql.org/docs/current/sql-altertable.html))

`now()` is non-volatile (it is `transaction_timestamp()`, STABLE, and constant within a
transaction — [§9.9.5](https://www.postgresql.org/docs/current/functions-datetime.html)).
Measured [T4] on a **200 000-row** table:

| Statement | Time | Heap effect |
| --- | --- | --- |
| `ADD COLUMN last_used_at timestamptz` (nullable) | **0.88 ms** | none |
| `… DEFAULT now()` | **1.23 ms** | none |
| `… NOT NULL DEFAULT '2020-01-12'` | 1.31 ms | none |
| `… DEFAULT clock_timestamp()` (volatile) | **565.9 ms** | 11 MB → 17 MB |

That is a 400–600× difference and it is entirely a function of volatility, not of size.
`ADD COLUMN` takes **ACCESS EXCLUSIVE** ([§13.3.1](https://www.postgresql.org/docs/current/explicit-locking.html)),
so at 1 ms the risk is not duration — it is queueing behind and ahead of whatever else holds
the table.

Two repo-specific notes for whoever writes the migration:

- **`0001_init.sql` must not be widened.** It is pinned by
  `TestReadBaseline` (`internal/store/migrations/migrations_test.go:74-93`), which asserts
  seven required substrings of *that file*; the ADR 0001 Consequences and
  `ARCHITECTURE.md` ("Do not widen a file for a new feature") are the only other enforcement.
  A new `0003_*.sql` is the shape.
- **There are no down migrations.** `migrations.Down` returns `DownUnsupported`
  (`internal/store/migrations/runner.go:36,47,260`), so a new column is permanent and the
  rollback decision belongs to the card that adds it — card `tsk_013d394a` owns that policy.
- **`0002_users_and_owner.sql` already records the index rule** this card would be testing:
  "an index on a column that is NULL for every row today would be pure write amplification.
  **Add one when a query needs it, not before.**" And, on the existing redundant partial index:
  "Do not… add a third."

#### Precision: nobody stores sub-minute

| System | Write granularity | Tier |
| --- | --- | --- |
| AWS IAM access keys | first use per **15-minute** span | T2 |
| GitLab `last_activity_on` | **one calendar day** + a 1-minute lease | T2 |
| CAPEv2 | **60 seconds** | T2 |
| Grafana (proposed, not shipped) | **5 minutes**, async, bounded worker | T3 |
| OpenHands | **5 seconds**, as a WHERE-clause debounce | T2 |
| Tailscale console filter | operator-facing unit is **m/h/d/w/y** | T2 |

Dosya says it in writing: "Read **Last used** as an **approximate** timestamp." Microsoft
Defender: "some apps show *Over 30 days ago*… **we don't currently have an exact last sign-in
date**." AWS documents `N/A` as a meaningful state — **NULL-for-"never" is the industry shape**,
and it matches lever's existing conventions for `revoked_at`, `consumed_at` and `user_id`.

**Use the database clock.** lever already does this for expiry ("`now()` rather than a Go
`time.Time`, so the app clock and the DB clock cannot disagree" — `store_pairing.go`,
`claimPairingCode`), and `now()` being STABLE-per-transaction is what makes it monotone across
instances. No source found discusses NTP skew handling beyond that.

#### Skip IP and user-agent

Three reasons, all citable:

1. **It is personal data.** CJEU, *Breyer v Bundesrepublik Deutschland*, **C-582/14** (19 Oct
   2016): a dynamic IP address constitutes personal data with respect to the operator where it
   has legal means to identify the visitor via the ISP
   ([press release CP 160112](https://curia.europa.eu/site/upload/docs/application/pdf/2016-10/cp160112en.pdf)).
2. **It was attacker-influenceable, and it is not any more.** The advisory GHSA-3fxj-6jh8-hvhx
   affected chi `>= 5.2.1, < 5.3.0`, which did cover the v5.2.3 lever pinned while this research
   was written; the pin has since moved to **v5.5.0**, `chimw.RealIP` is **not mounted** in the
   middleware chain, and a lever-owned resolver (`internal/server/clientip.go`) walks
   `X-Forwarded-For` right-to-left and believes it only when the peer is in
   `LEVER_TRUSTED_PROXIES`. The per-address key is therefore no longer renameable through
   `X-Forwarded-For` unless a declared proxy sent the request — which is the point `tsk_bdee67d5`
   was filed for, recorded as ADR 0004. CONTEXT.md already rules: "**A client address identifies
   a *route*, never a person**", and that rule is why the address stays out of the device list
   whatever the resolver says about it — a route is not a person, and a resolved route is still
   not an identity.
3. **No operator decision in this card depends on it.** Keycloak documents its own
   `ipAddress` as one that "may not be a valid address when behind a proxy", and deliberately
   does not distinguish online from offline sessions because "the user wouldn't know the
   difference".

---

### F7. What a device list actually shows

Fields observed across the seven surveyed systems:

| Field | GitHub org PATs | GitLab PATs | Vault | Grafana SA tokens | Tailscale devices | Keycloak devices |
| --- | --- | --- | --- | --- | --- | --- |
| id | `token_id` | `id` | `accessor` | `id` | `id` | `id` |
| name | `token_name` | `name` | `display_name` | `name` | `name`, `hostname` | `os`/`browser` |
| created | `created_at` | `created_at` | `creation_time` | `created` | `created` | — |
| **last used** | `token_last_used_at` | `last_used_at`, `last_used_ips` | `last_renewal_time` | **absent** | **`lastSeen`** | **`lastAccess`** |
| expires | `token_expires_at` | `expires_at`, `state` | `expire_time`, `ttl` | `expiration`, `hasExpired` | `expires` | — |
| revoked state | `token_expired` | `revoked`, `active` | (gone from store) | — | `authorized` | — |
| "is this me" | — | `self` keyword | `lookup-self` | — | — | **`current`** |
| secret material | never | never on list | accessor excludes the id | key once, on create | — | — |

**Three of seven make last-used the load-bearing column**; GitHub exposes it only as a *filter*;
Grafana's two credential generations omit it. **The two fields every precedent shows are
`name` and `created` — the two lever has.** The field every precedent leans on hardest for
"should I revoke this" does not exist in lever's schema.

**Deliberate omissions worth copying.** Vault's list is accessors only —
`{"data":{"keys":[…]}}` — because "the accessors can be used to revoke very large numbers of
tokens… at once", and its lookup-by-accessor returns `"id": ""`. GitLab caps `last_used_ips`
at "up to five unique IP addresses", dropping the oldest, and updates it "once per minute per
token" — a bounded, eventually-consistent field, not an audit log. Tailscale's `fields=default`
omits four fields and documents which are empty for which device class. Grafana's
service-account list inlines the *caller's* effective permissions (`accessControl`) — a "what
you can do here" field rather than a credential field, and the one mechanism found that
answers "may I act on this row?" without a second round trip.

---

## Unresolved contradictions

1. **RFC 7662 §4 vs GitLab / Slack / Ory.** The introspection spec says an inactive-token
   response SHOULD NOT carry any claim beyond `active:false`, precisely to avoid disclosing
   internal state. Every real API found does the opposite on its *resource* endpoint. The
   reconciling argument — an introspection caller is a third party asking about someone else's
   token, while a resource request comes from the credential's own holder — is **Angle 2's
   inference; no source makes it.** Unresolved.
2. **NIST 800-63B §4.5 vs OWASP.** NIST SHOULD "indicate to the subscriber that the
   authentication failure is due to expiration rather than some other cause"; OWASP's
   Authentication Cheat Sheet says respond generically "regardless of whether… the account is
   locked or disabled", citing CWE-204 and naming the timing channel. NIST's audience is the
   subscriber; OWASP's is the login form. Nothing resolves the case where both audiences are
   the same channel — which is exactly lever's 401.
3. **ADR 0002's rejected "inactivity expiry" vs this card's chosen scope.** The ADR rejected
   `devices.last_used_at` + a write on a read-only lookup + a sweep, because it "buys a bounded
   staleness with the same lockout risk as a hard expiry". This is not a true contradiction —
   *visibility* is a different feature from *enforcement*, and no sweep is required to display
   a timestamp — but the design must name which one it is building. Left implicit, a future
   reader will find the ADR and conclude the card is vetoed.
4. **PayPal's paper vs its own limits section.** §4.2 markets a 30× introspection cache speedup
   (9.9 ms hit / 296 ms p50 miss); §4.3.3 and §5 concede a 5-minute revoked-token window and
   that immediate revocation requires disabling the cache. A third party calls the production
   claim "thin" and "not reproducible from what they publish". Treat those figures accordingly.
5. **OMB M-21-31 (12 months active + 18 cold) vs OMB M-26-14 (6 searchable + 12 retrievable).**
   The federal retention floor itself moved; anything citing M-21-31 cites a superseded memo.
6. **RFC 7009 (2013) vs RFC 9700 (2025).** RFC 7009 §3 treats handle-style per-request
   verification as a legitimate design and prices revocation as "the result of the desired
   security properties"; the BCP pushes sender-constraining and short lifetimes instead and
   says nothing about per-request lookups. Compatible, but the industry has moved.

---

## Gaps

1. **No source quantifies lever's actual request rate**, so no absolute WAL/day figure is
   possible. The per-touch cost is measured (74–84 B); the multiplier is unknown.
2. **Angle 3's HOT-ratio counters were inconsistent between runs** (98.8 % single-session both
   with and without an index on the column; 0 % under 20-way concurrency), so **no HOT-ratio
   number is published from this session.** The rule is T1-certain; the ratio is not measured
   cleanly. Everything else measured — WAL/touch, throughput, relation sizes, ALTER timings,
   query plans — was stable across repeats.
3. **All measurements are a throwaway PG 16.16 in Docker** on a dev laptop: no replica, no
   archiving, no real storage latency, `MaxConns` 20 rather than lever's 10. Directionally
   right, quantitatively approximate.
4. **Several open-source citations lack commit SHAs** — Vault `@main`, Keycloak `@master`,
   Tailscale `api.md` pinned only in part — because the sandbox could not reach
   `api.github.com`. Tailscale's `api.md` is pinned at
   `4e822c031fa134adfe66d5bbce7b3dcb2d427ee3` and `cmd/tailscale/cli/status.go` at `v1.104.1`.
5. **No source states a propagation-time budget for a non-cached per-request check.** "Promptly"
   (NIST §4.3), "immediately… minimize that window" (RFC 7009 §2.1) are the whole of it. Every
   *number* found describes a cache.
6. **No measurement of lever's own per-request lookup cost exists in the literature.** The
   9.9/296 ms and ~55× figures are cross-service HTTP introspection, not an indexed local
   Postgres equality probe. Nothing prices the design lever has.
7. **No source describes an automatic re-pair window after revocation**, and none specifies the
   *body* of a 401 for a revoked credential — lever's `{"error":"invalid token"}` and its bare
   `WWW-Authenticate: Bearer` are unconstrained by any RFC.
8. **Actor attribution is unaddressed.** NIST §4.1 requires source information for *binding*
   events; nothing found requires a revocation record to say who revoked it. lever keeps
   `revoked_at` with no actor, which no source either endorses or condemns.
9. **`NOT NULL` without a fast default forcing a rewrite** is asserted by third-party sources
   and *not* confirmed on the official ALTER TABLE page. Moot for a nullable column.
10. **No evidence of a system that shipped a `last_used_at` and then removed it.** The removal
    precedents found are adjacent (GitLab moving audit writes off GETs; Grafana's
    `last_activity_at` marked deprecated in its own glossary), none is a clean deletion story.
11. **Grafana's "async throttled (5 min)" write and its `last_used_ip`/`last_used_ua` columns
    are a design proposal, not shipped behaviour** (grafana#137583) — labelled T3.
12. **ADR 0002 and `docs/research/device-token-verification.md` are on an unmerged branch.**
    Whichever way `docs/device-token-lifecycle` lands, this report's F5 and F6 citations to it
    need re-pointing at `main`.
    *(Resolved 2026-12-12: it landed. The F5/F6 citations name the ADR by path and were already
    branch-independent; the only re-pointing needed was the two caveats above and the migration's
    header, and the migration's has a substantive addition too — see the ADR's addendum.)*

---

## What this hands forward

**Next step: the design session, in a session started from this card.** It reads `spec_path`,
finds this report, and answers the three questions that are intent, not evidence:

1. **Which management shape** — self-only (needs nothing new; `auth.DeviceFrom` already carries
   the caller's identity), ownership-filtered (needs a populated `devices.user_id`), or
   elevated-credential (needs a second class that does not exist until `tsk_0ea78178` lands)?
   F2 is the evidence; no surveyed system makes a plain device token sufficient for siblings.
2. **Whether last-seen is visibility or enforcement**, stated explicitly so ADR 0002's rejected
   "inactivity expiry" is not read as a veto (contradiction 3). If visibility: F6 says a single
   nullable `last_used_at`, stamped by the database clock, written by a *conditional* UPDATE
   whose WHERE clause is the throttle, **unindexed** until a query needs to sort by it — and
   that the index and the cheap write are mutually exclusive.
3. **What a revoked client is told, and whether the human is notified.** F5: no RFC defines
   "revoked", every real system keeps the 401 and moves the discriminator into a
   machine-readable token, re-pair is human-in-the-loop everywhere, and NIST §4.4 + three
   shipped products say the human should hear about it — through the `Notifier` seam lever
   already has.

Two things the design should *not* re-decide: soft revoke (F4 — decided, tested, corroborated)
and self-revocation's failure mode (F3 — none exists, because verification is per-request).