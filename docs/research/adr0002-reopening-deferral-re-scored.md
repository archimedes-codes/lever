---
status: current
last-verified: 2026-12-12
verified-by: web research — 3 parallel angles (1 web/standards, 2 code), ~120 sources, 2026-12-12
task: tsk_699964b3-3fdb-4d3d-bb1a-715373beea8c
---

> **Citation banner (added 2026-12-13):** `file.go:NNN` citations in this report are to the tree as at its research date. Since then `internal/auth/pairing.go` was split into `pairing.go` + `service.go` (the `PairingService` symbols now live in `service.go`); cite the symbol, not the line. Line citations into other files may also have drifted.

> **Correction note (added 2026-12-15, card #43):** three things in Gaps 7 do not hold against the
> tree as it now stands, and they are corrected here rather than in place because
> `docs/research/` is a record. (1) **The `README.md:43-49` pointer does not resolve.** Gaps 7 cites
> it as recording that golangci-lint cannot type-check against the local `go1.27.5-X:nodwarf5`
> toolchain; `grep -niE 'nodwarf|cannot type-check' README.md` returns **zero matches**. (2) **"which
> is what CI uses" was false when written and is now observable.** There was no remote then, so
> `.github/workflows/ci.yml` could not run at all; it has now run — run **49371555933**, head
> `054e7cb`, conclusion `success`, 2026-12-15 — and both `golangci-lint` invocations printed
> `0 issues.` on the runner. Locally, `make lint` also **exits 0** against the `nodwarf5` toolchain
> (measured 2026-12-15), so the quirk Gaps 7 reports as a blocker is not one. (3) **"all nine
> packages" is stale: the module has 13.** `go list ./... | wc -l` → **13** (measured 2026-12-15 at
> `054e7cb`), and `go test -count=1 -v ./...` is green across all 13 with **970** top-level
> `--- PASS`, **0** FAIL and **0** SKIP. The report's other claims — the deferral survives, on other
> grounds — are untouched by any of this. Full measurements are in card #43's
> `corrections-2026-12-15` artifact and in ADR 0011
> (`docs/decisions/0011-ci-runs-on-a-public-github-remote-and-blocks-merges.md`).

# ADR 0002's deferral survives, but not on the grounds it gives

Research for card `tsk_699964b3` — "Open registration fires ADR 0002's reopening condition." ADR 0002
(`docs/decisions/0002-device-token-lifetime-revocation-and-scope.md`) deferred device-token **expiry**
and **scope**, named two reopening conditions, and invited the board to reopen it: *"Either reopens the
decision on its evidence, not on the shape of this record."* This is that evidence.

**The question this answers:** now that a principal is arriving and the population may be strangers, is
the deferral of expiry and scope still sound?

**Pinned to:** commit `0bbb9403a5424ca4859517c2a62994be3a79c1d5`, branch `feature/adr0002-scope-expiry`.
Every tree claim below was verified against that commit; `go build`, `go vet` (default and
`-tags integration`) and `go test -count=1 ./...` were run clean by the code angle (239 top-level
`--- PASS`, 0 fail, 0 skip).

**This report does not decide anything.** It re-weights ADR 0002's options and reports which of its
stated foundations still hold. The decision is the owner's, and the record it lands in is an ADR
addendum, not this file.

**Credibility tiers:** **T1** normative/official (RFC, NIST, IETF drafts, government) · **T2**
first-party vendor docs · **T3** second-hand summaries and unverified figures · **T4** unrelated blogs,
used as leads only. **VF** = verified fact with a source · **INF** = inference from cited sources ·
**GAP** = nothing found, with what was searched.

---

## Executive summary

1. **The deferral survives. Two of ADR 0002's three foundations do not, and the surviving one is a
   fact the ADR never wrote down.** Foundation 1 ("no renewal path exists") is falsified by the ADR's
   *own* reopening clause. Foundation 2 ("many parties") is not false — it is **unratified**.
   Foundation 3 ("the window closes at the first claim") is true, and the one leg that carries the
   decision now.
2. **The corpus moved under the prior report.** `docs/research/device-token-verification.md` was
   verified 2026-12-06. **RFC 10027 / BCP 247 published on 2026-08 with a mitigation-ranking table the
   prior report cannot contain**, and it is the only normative document that ranks expiry, scope and
   sender-constraining *against each other*. **It puts all three in the same column — Recover, not
   Prevent** (T1, §R1). No lever ranks above the others on that table, and none of the three is
   *the* answer.
3. **The renewal objection is answerable, and lever already owns the pieces.** ADR 0002 rejected
   *rotation-on-use* on RFC 6819's grounds (the server cannot tell a thief from the legitimate client,
   so both credentials die). What `tsk_f66fe848` enables is **rotation-on-demand**: a valid credential
   authorises minting a *separate* one-time code alongside a still-valid token. Nothing is invalidated,
   so the "both revoked" failure mode does not arise (§R5). **The ADR's stated reason for rejecting
   renewal no longer rejects renewal** — though its *stronger* leg, the missing root secret, does stand.
4. **The vendor correlation ADR 0002 assumed is wrong, and the correction helps lever.** Vendors do not
   cap lifetimes because they issue to many parties: Stripe, Supabase, Cloudflare, Clerk and Slack are
   public multi-tenant and do **not** cap. They cap when they have a **protocol alternative** to offer.
   **lever has none, so the 2026 evidence puts it in the non-expiring bucket** — which is the honest
   version of the single-operator argument (§R4).
5. **Scope is the lever with the strongest case, and the retrofit silently does not happen.** Clerk —
   the closest structural analogue to lever found anywhere — states in writing that scope changes apply
   only to newly created tokens. UK **NCSC** is unconditional on least privilege from day one. Neither
   changes the *timing* answer, because both are about the design conversation, not the migration
   window (§R4, §R6).
6. **Three of ADR 0002's factual claims about the tree are wrong or stale**, one of them in a way that
   changes its own touch list. Details in §R7 — all verified, none of them reversing a decision.
7. **The blast radius is measured and small, and that is the strongest timing fact in the tree.** The
   entire protected surface is one 501 seam plus a self-scoped read and a self-scoped revoke. A stolen
   token buys the owner their own device's name, pairing date, last-seen timestamp, and the ability to
   lock themselves out (§R8).
8. **A cost nobody priced:** `tsk_f66fe848` makes device tokens cheap to mint in bulk. Expiry becomes
   cheap to *do* and expensive to *undo*, and lever moves **toward** npm's premise rather than away
   from it. This is the strongest honest "decide now" argument, and it is not the one the card asked
   for (§R5).

---

## Findings

### R1. RFC 10027 / BCP 247 ranks all three levers, and ranks them equally

**VF** RFC 10027, *Best Current Practice for Security of Cross-Device Flows*, BCP 247, **August 2026**,
Kasselman (Defakto), Fett (Authlete), Skokan (Okta). Published, IESG-approved, "represents the
consensus of the IETF community."
<https://datatracker.ietf.org/doc/rfc10027/> · <https://rfc-editor.org/info/rfc10027>

**VF — §6.1.18's mitigation summary table**, verified in the primary text. Of sixteen mitigations,
exactly three carry **Recover** and nothing else:

| Mitigation | Prevent | Disrupt | Recover |
| --- | --- | --- | --- |
| Establish Proximity | X | X | |
| Rate Limits | X | X | |
| Trusted Devices | X | | |
| Trusted Networks | X | | |
| **Limited Scopes** | | | **X** |
| **Short-Lived Tokens** | | | **X** |
| **Sender-Constrained Tokens** | | | **X** |

**VF — each lever's own stated limitation, quoted from the primary text:**

- §6.1.9 *Limited Scopes*: "Including limited scopes lessens the impact in case of a successful
  attack." *Limitations:* "Limiting scopes reduces the impact of a compromise **but does not avoid it.**
  It SHOULD be used in conjunction with other mitigations described in this document."
- §6.1.10 *Short-Lived Tokens*: "Short-lived tokens do not prevent or disrupt the attack but serve as
  a remedial mechanism in case the attack succeeded." *Limitations:* "This is **most effective for
  access tokens.** However, once an attacker obtains a refresh token, they can continue to request new
  access tokens as well as refresh tokens. Forcing the expiry of refresh tokens may cause the user to
  re-authorize an action more frequently, which results in a negative user experience."
- §6.1.12 *Sender-Constrained Tokens*: "the main protection … is preventing the tokens from being moved
  from the device on which the attack was successfully executed."

**VF** §2 best practices: "Implementers **MUST** perform a risk assessment before implementing
cross-device flows" and "Implementers **MUST** select appropriate mitigations from Section 6.1 to
address risks identified in the risk assessment."

**INF — and this is the whole finding.** BCP 247 is the first normative document to rank the three
levers lever is choosing between, and it does not rank any of them above the others: all three are
*Recover*, none *Prevents*. Two consequences follow, and they cut in opposite directions:

- **Against acting:** §6.1.10's "most effective for access tokens" is a direct, citable argument
  against putting an expiry on lever's only long-lived credential. A device token is not an access
  token; there is nothing behind it to re-mint.
- **For doing all three or none:** §2.4 is a MUST to select mitigations, and §6.1's framing is defense
  in depth. "Scope later" and "expiry later" are not equivalent to "one of them now".

**INF** §6.1.9 and §6.1.10 also say that lever's *pairing flow* already satisfies several of the
mitigations BCP 247 wants — short-lived codes (§6.1.2), one-time use (§6.1.3), unique codes with replay
detection (§6.1.4), rate limits (§6.1.11). That is the defensible core of the status quo: lever is not
unguarded, it is guarded at the layer where guarding is cheap.

**VF (the limit on this document's reach)** §4.3.10: "This document only considers scenarios where
**a user does not collude with an attacker.**" lever's many-parties shape, if it ships, is precisely
the case BCP 247 excludes.

### R2. RFC 9700 is unchanged, and the multi-tenant question is answered on the merits

**VF** RFC 9700 (BCP 240, January 2025) is unchanged and still contains **no numeric lifetime, no
maximum, and no expiry requirement** for any token. The only lifetime-shaped normative sentence is
§4.14.2, on *refresh* tokens: "SHOULD expire if the client has been inactive for some time… **The
expiration time is at the discretion of the authorization server.**"
<https://www.rfc-editor.org/rfc/rfc9700>

**VF** Its answer to a static bearer credential is §2.2.1: servers "**SHOULD** use mechanisms for
sender-constraining access tokens, such as mutual TLS … or DPoP [RFC 9449] … to prevent misuse of
stolen and leaked access tokens." The escape clause is §4.10: "**Architecture and performance reasons
may prevent the use of these measures in some deployments.**"

**VF** The **only** occurrence of multi-tenancy in the document is descriptive prose in §1 ("serve as a
front end to a particular tenant in a multi-tenant environment"). Nothing in §2 distinguishes a
single-tenant from a multi-tenant issuer when prescribing a mitigation.

**INF** So the many-parties shape does **not** change what RFC 9700 says. It changes what "architecture
and performance reasons" plausibly covers: a self-hosted lever on a family LAN has a strong claim that
per-device key custody is architecturally impossible; a lever with strangers on the public internet has
a much weaker one, **because those strangers can run a keypair.** That is the only channel through which
the standard's weight moves, and it moves through the escape clause, not through a new requirement.

### R3. The ADR's NIST citation does not bear on lever's credential

**VF** NIST SP 800-63B-4 (July 2025) is current; no newer part exists.
<https://csrc.nist.gov/pubs/sp/800/63/4/final> · <https://pages.nist.gov/800-63-4/sp800-63b/authenticators/>

**VF** §3.1.2.2 reads: "A secret from a look-up secret authenticator **SHALL be used successfully only
once.** … All look-up secrets SHALL be stored in a hashed form." **NIST sets no lifetime.**

**VF — the load-bearing correction.** A *look-up secret* is defined in Table 2 of 800-63B-4 as "A secret
issued by a verifier and **used only once** to prove possession of the secret," with §3.1.2's
application being one-time recovery codes. §1 scopes the document to "the digital authentication of
**subjects**." **A search of the document for "API key" returns zero matches.** 800-63B does not
regulate API keys, service credentials or machine-to-machine secrets anywhere.

**INF** ADR 0002 leans on §3.1.2.2 as "the one place that regulates a stored bearer secret of exactly
lever's shape." That is not right. lever issues a **reusable** credential to a **device**; the
single-use half of §3.1.2.2 is by construction unsatisfiable and belongs to a different credential
category. The **hashing** half is good advice lever satisfies. **The citation should be demoted from
ground to analogy, or dropped.** The prior report's F1.4 makes the sharper point independently: lever's
token has no root secret behind it, so it is in the bare-opaque-random category, not the look-up-secret
one.

### R4. Vendor practice 2026: the split correlates with *having a protocol alternative*, not with party count

**VF — the counter-examples to "many parties means capped lifetimes."** Public multi-tenant SaaS that
does **not** cap:

| Vendor | Credential | Scope? | Expiry? | Recipient |
| --- | --- | --- | --- | --- |
| Stripe | `sk_live_` | **No** — "unrestricted permissions on all Stripe APIs" | **No** | Every merchant |
| Supabase | `sb_secret_` | **No** — "full access … bypassing Row Level Security" | **No** | Every customer |
| Cloudflare | API token | Yes (policies) | **Optional** — "By default, tokens do not expire" | Every customer |
| Clerk | M2M opaque token | Audience allow-list, not permissions | **No** by default | Every customer |
| Slack | `xoxb-` bot token | Yes | **No** by default | Every workspace, incl. strangers |

<https://docs.stripe.com/keys> · <https://supabase.com/docs/guides/api/api-keys> ·
<https://developers.cloudflare.com/fundamentals/api/how-to/restrict-tokens/> ·
<https://clerk.com/docs/guides/development/machine-auth/m2m-tokens> ·
<https://docs.slack.dev/authentication/tokens>

**VF — the ones that do cap, and why.** npm "permanently revoked all existing npm classic tokens … can
no longer authenticate, be recreated, or be recovered"; granular tokens default 7 days, max 90
(<https://github.blog/changelog/2025-12-09-npm-classic-tokens-revoked-session-based-auth-and-cli-token-management-now-available>).
GitLab caps **user** PATs (365-day default, 400-day ceiling) but exempts machine credentials
entirely: "Enforcement **does not apply** to tokens for service accounts, group access tokens, or
project access tokens. **These tokens continue to work after the enforcement date**," and a
service-account PAT may have "no expiry date. These personal access tokens **never expire**"
(<https://docs.gitlab.com/auth/tokens/fine_grained_access_tokens/>).

**INF — the correlation that actually holds.** npm had `npm login` sessions and OIDC trusted
publishing; GitHub had App installation tokens (`ghs_`, 1 hour, automatic); Auth0, Entra ID and Vault
*are* authorization servers. **Stripe, Supabase, Cloudflare, Clerk and Slack have no renewal protocol to
offer a CI job, so they ship a static key.** lever is in that last set. **That is the honest version of
the single-operator argument: lever is not choosing long-lived-ness, it is in the set of systems with no
renewal path.**

**VF — and the distinction that matters most.** No verified vendor issues a credential that is
**scope-less, expiry-less, *and* crosses tenant boundaries.** Supabase's and Stripe's are single-tenant
*in effect* — the credential reaches one project/account and the tenant boundary is the account.
**lever's device token authenticates one device against one deployment's API**, which puts it in the
same bucket as Supabase's secret key, not npm's.

**VF — Clerk is the closest structural analogue found anywhere**, and it chose lever's construction
deliberately: M2M tokens are **opaque by default**, "`secondsUntilExpiration` … **By default, the token
will not expire**", and "If you need revocation capability, use the default **opaque** token format…
JWT tokens are not stored by Clerk and therefore cannot be revoked."

### R5. The renewal objection: falsified for rotate-on-demand, intact for rotate-on-use

**VF — the objection as ADR 0002 records it:** "no renewal path exists … every expiry option ships a
lockout with no exit. An expired device must re-pair, and pairing needs a human." On rotation-on-use it
cites the standards' own hazard: the authorization server "cannot determine whether the attacker or the
legitimate client" is calling, so "the valid refresh token and the access authorization associated with
it are **both revoked**" (RFC 6819, quoted in
`docs/research/device-token-verification.md:172-177`).

**VF — what `tsk_f66fe848` actually adds**, from its own card text: a signed-in human browser session
that makes `POST /v1/pairing/code` non-circular, so "a human session is a second, non-circular
credential class." The mint/claim service methods are **already implemented**
(`internal/auth/pairing.go:438`, `:492`) and the claim route is **already live**
(`internal/server/routes.go:85`) — a device- or session-authenticated mint route is a route plus one
authenticated call site, not a feature.

**INF — the decomposition.** RFC 6819's hazard is a property of **single-use replacement of the same
secret**, and it bites only when (a) the *same* secret is invalidated on rotation, so a thief's replay
kills the legitimate copy, and (b) the server has no independent signal to distinguish the callers.
**Rotate-on-demand breaks both:** the replacement is a *new pairing code* — a different credential with
its own row, its own `code_hash`, its own 10-minute TTL and its own single-use `consumed_at` stamp
(`0001_init.sql:47-53`) — issued *alongside* a still-valid old token that keeps working until the new
one is claimed. Nothing is revoked, so "both revoked" cannot arise.

**VF — the ADR already rejected a different shape than this one.** Its rejection is of *rotation on
use*: invalidate this token, hand back its replacement, **no overlap** — GitLab's shape, which
`device-token-verification.md:178-181` documents as having reuse-detection that "may immediately revoke
the **entire token family**." Rotate-on-demand is not that. **The ADR's stated reason for rejecting
renewal therefore no longer rejects renewal.**

**INF (the counter-case, stated as strongly as the evidence allows)** RFC 8628 §3.1 says a client
"SHOULD only commence a device authorization request **when prompted by the user and not
automatically**," and `device-management-list-and-revoke.md:375-377` records TRMNLY's rule that a
revoked connection needs re-pairing "with the owner's approval, never one started silently." Those
rules are about a *revoked* credential; rotation-on-demand authenticated by a *valid* credential is a
different state. But a device that self-serves a new token with no human in the loop would make lever an
exception. **Record it as a real cost, not a non-issue.**

**INF — and the half the ADR never priced.** The same path that makes re-pair cheap also makes device
tokens cheap to mint in bulk: once a human session exists, **any account an attacker reaches can mint
unlimited codes, each yielding a device token.** A device token stops being a scarce, operator-issued
artifact. Expiry becomes cheap to *do* and expensive to *undo*, and lever moves **toward** npm's stated
premise rather than away from it. **This is the strongest honest "decide now" argument in this
research, and it is not the argument the card anticipated.**

**INF — the leg that does NOT dissolve.** ADR 0002's *stronger* argument is construction, not renewal:
"`auth.NewDeviceToken` is 32 random bytes … with no signing key behind it, so there is no root secret to
re-mint from." Verified: `internal/auth/pairing.go:43-46, 195-214`, and `store`'s own identical mint
(`internal/store/store_pairing.go:515-523`). Module-wide, the only `crypto/*` imports are `rand`,
`sha256`, `subtle` and `tls` (notify only); there is no HMAC, JWT, ECDSA or ed25519 code anywhere, and
none of the 14 `LEVER_*` config keys is signable. **A human session makes re-pair *possible*; it does
not make re-minting *automatic*.** That gap is what keeps "no expiry, revocation-only" defensible even
with a renewal path.

### R6. Scope: the strongest case, and the retrofit silently does not happen

**VF — the single most decisive citation in this research. Clerk, on its M2M machine scopes:** "When you
modify machine scopes, the changes only apply to **newly created** M2M tokens. Any existing M2M tokens
that were created before the scope modification **will retain their original scopes and will not be
affected by the changes.**" <https://clerk.com/docs/guides/development/machine-auth/m2m-tokens>
Verified directly on Clerk's docs and its `clerk-docs` source.

**INF** A vendor, describing a machine credential structurally like lever's, stating that the retrofit
does not happen. Combined with the prior report's per-vendor table (GitHub narrows only by an org policy
that blocks at once; GitLab breaks user PATs on the enforcement date but exempts machine tokens
entirely; Stripe's migration is log-audit-driven with nobody forced; Slack cannot narrow the umbrella
`bot` scope; npm permanently revoked), the conclusion is unchanged and better evidenced: **an issued
credential is either grandfathered broad forever or broken; nobody narrows it in place.**

**VF — the strongest authority for least privilege from day one is a government source, and it is
unconditional.** UK **NCSC**, *Securing HTTP-based APIs*: "Granting excessive permissions to tokens
increases the risk of data leakage or misuse of services. **This commonly results from using generic
keys or tokens with too broad scope, with full access to various endpoints.**" Its authorisation list
puts "Enforce least privileges" first and "**Deny by default**" second. It also warns against API keys
outright: "They also often offer **broad access without expiration or the ability to limit
permissions.**" <https://www.ncsc.gov.uk/collection/securing-http-based-apis/2-api-authentication-and-authorisation>

**VF — Microsoft's citation is real and located.** "It can be difficult to get into a least privileged
model **later** if all client apps start with full privileged access."
<https://learn.microsoft.com/en-us/security/zero-trust/develop/protect-api>

**INF — and the counter-source the prior report mis-filed is not counter-evidence to least privilege at
all.** Google's Compute Engine advice ("Access scopes are **the legacy method** … a best practice is to
set the `cloud-platform` access scope, **and then control the service account's access by granting it
IAM roles**"; and elsewhere "Access scopes are **not a security mechanism**") is an argument **against
in-token scoping**, i.e. against putting a permission model inside the credential string. Translated to
lever: if lever ever grows a permission model, Google's position says put it *beside* the token —
per-device grants in the database — not inside it.
<https://docs.cloud.google.com/compute/docs/access/service-accounts>

**INF — so both legs of ADR 0002's scope deferral lose their stated support at once.** It rested on the
retrofit asymmetry (still true, §R8) *plus* "the absence of a principal to grant a scope to — `users`
has no writer" (`tsk_f66fe848` removes that). That is a materially different position from "we decided
scopelessness is fine", and the addendum has to say which one it is.

**GAP that survives both directions:** no source endorses a scope-less credential; none mandates one;
and no source says a scope-less *issued* credential may be narrowed later. Searched: twelve vendor doc
sets plus full-text search for "retrofit scope", "add scopes later", "narrow the scope later".

### R7. Three factual errors in ADR 0002 against the tree, and one new fact it never recorded

**(a) WRONG — "enforcement is one group-level middleware … `Use`d on the notification `Group`."**
`Server.requireDeviceToken()` is `Use`d on **two** groups: `internal/server/routes.go:95-98`
(notifications) and `internal/server/routes.go:151-154` (devices). The two chains are byte-identical
(same three `ThrottleBacklog` constants, same order). This is not cosmetic: it changes ADR 0002's scope
touch list from "the notification group" to **both protected groups**, and the devices group is the one
whose handlers do something. `routes.go:106-115` already states this accurately ("the second group
behind `RequireDeviceToken`"); the ADR does not.

**(b) STALE TWICE — the `devices` column list.** The ADR body says five
(`id, name, created_at, token_hash, revoked_at`). Its 2026-12-12 addendum corrects it to six by adding
`last_used_at` — **and both omit `user_id`**, added by
`internal/store/migrations/0002_users_and_owner.sql:55-57` in commit `2eb0470`, six days *before* the
ADR was written. `devices` has **seven** columns. A reader counting from the ADR is wrong by one either
way.

**(c) MIS-CITED — `auth.NewDeviceToken` has no production caller.** The construction argument cites
`internal/auth/pairing.go:196`; grep shows callers only at `internal/auth/pairing_test.go:285` and
`internal/auth/pairing_fake_store_test.go:136`. The production mint is `store.mintDeviceToken`
(`internal/store/store_pairing.go:515-523`, `tokenRandomBytes = 32`). Same 32-random-byte shape, so
**the argument survives; the citation is off-path.** Worth one line so a reader who greps the function
name does not conclude the tree changed under the ADR.

**(d) UNWRITTEN — the blast radius.** The ADR never states what a stolen token can do. It is
derivable and small (§R8), and it is the strongest timing argument in the tree.

**VF (minor, for a reader who greps "sweep")** ADR 0002 cites `tsk_53979621` for "lever has no sweep
mechanism at all." True of the database, but the tree's *only* ticker is the claim-budget's in-memory
eviction (`internal/ratelimit/sweep.go:167`, driven by `cmd/lever/main.go:327-360`). It evicts
`map[string]*rate.Limiter` entries and touches no table.

### R8. The blast radius, measured — and it is small because almost nothing is built

Complete route table, read from `internal/server/routes.go` at `0bbb940`:

| Route | Registered | Protected | What it does |
| --- | --- | --- | --- |
| `GET /healthz` | `:42` | no | `{"status":"ok"}`, touches nothing (`handlers_health.go:29-31`) |
| `GET /v1/version` | `:43` | no | build identity (`handlers_health.go:39-44`) |
| `POST /v1/pairing/code` | `:78` | no | **501 seam** (`handlers_seams.go:30-32`) |
| `POST /v1/pairing/claim` | `:85` | no (the code *is* the credential) | consumes a code, returns one device token |
| `POST /v1/notifications/test` | `:101` | **device token** | **501 seam**, reads no body (`handlers_seams.go:42-44`) |
| `GET /v1/devices/current` | `:160` | **device token** | the caller's **own** row: `name`, `created_at`, `last_used_at` |
| `DELETE /v1/devices/current` | `:161` | **device token** | stamps the caller's **own** `revoked_at` → 204 |

**What a stolen token belonging to any account can do:** read its own device's human label, its pairing
date and its last-seen timestamp; and revoke itself. It **cannot** enumerate devices, read another
device's row, revoke another device, mint a pairing code, read settings or send a notification.

**INF — and the reason is structural, not lucky.** Both device routes take the id from
`auth.DeviceFrom(r.Context())` and never from a path (`handlers_devices.go:94-97`, `:166-169`);
`auth.DeviceReader` has exactly one method and its doc comment forbids the growth that would matter —
"A method that could name ANOTHER device is the one thing this interface must not grow"
(`internal/auth/device_reader.go:57-70`). There is no ownership check to write because there is nothing
to authorise. **The residual harm is self-lockout, not escalation.**

**INF — the expiry of that comfort is observable in the tree.** The radius is small because settings
sync (`tsk_e40c702d`) has no route, no table and no column; `devices.user_id` is written by the claim
and **never read by any production query**; and the `Notifier` is never called by any handler. The
moment settings sync or notifications ship, the radius grows — **which makes "the first non-self-scoped
protected route" a better reopening condition than "many parties", because it is greppable.**

**VF — the status quo's one genuine defence.** OWASP NHI7:2025 *Long-Lived Secrets* reports that "51%
of organizations have no formal process to offboard or revoke long-lived API keys." lever's per-request
Postgres lookup makes revocation **immediate and total** (`revokeSQL` carries `AND revoked_at IS NULL`,
pinned by `TestDeviceByTokenHashFindsAnActiveDeviceThenFailsAfterRevoke`). **That is the one thing most
long-lived-secret deployments lack, and it is the strongest defensible position in this research.**
<https://owasp.github.io/www-project-non-human-identities-top-10/2025/7-long-lived-secrets>

### R9. What each option costs on this tree (measured, not proposed)

**B1 — Per-device scope column.**

- **chi makes the route readable; nothing makes the *requirement* readable.** `chi.RouteContext(ctx).RoutePattern()`
  is exported and `internal/server/middleware.go:147` already calls it — but *after* `next.ServeHTTP`,
  because chi's doc advises it and `FindRoute` appends to `RoutePatterns` as routing proceeds. chi also
  exports a non-executing traversal (`Routes.Find` / `Match`, reachable as `rctx.Routes`), so a
  middleware *can* resolve the matched pattern without running the handler. But a path pattern is not a
  required scope: **the pattern→scope mapping *is* the design decision and cannot be derived from chi.**
- **The ARCHITECTURE.md steer does not actually forbid the middleware route.** "auth … returns
  middleware, not routes" is about *where the route table lives*, not about reading a pattern. A
  scope-aware `RequireDeviceToken` taking a resolver callback **supplied by `internal/server`** keeps
  auth router-free — verified legal, since `go list -deps ./internal/auth` returns **stdlib only**. What
  would violate the steer is auth importing chi.
- **Touch list:** `0004_*.sql` (additive, nullable); `auth.PairingStore.DeviceByTokenHash`'s
  two-string return (pinned by reflect at `internal/store/store_pairing_test.go:76-92`); `auth.Device`
  (log-safety pinned); `auth.TokenVerifier`; the middleware's status mapping; `MintPairingCode`;
  `deviceSQL`/`deviceSQLName`/`insertCodeSQL` — **the fork: per-device scope needs a scope on the *code*
  too, or a fixed default**; `handlers_seams.go`; both `routes.go` groups; `cmd/lever/pairing.go`.
- **Statuses:** 403 does not exist anywhere in the module. The reachable set today is exactly **401 and
  503** (`internal/auth/pairing.go:223-250`); `unauthorized` sets a bare `WWW-Authenticate: Bearer` with
  no attributes, only on the 401 path. RFC 6750 §3.1's `insufficient_scope` → 403 would be new
  vocabulary. The bare header is *correct* for "no token presented" and becomes wrong the moment scope
  exists.
- **Reversible?** No — `Down` refuses (`internal/store/migrations/runner.go:257-262`), so an undo is
  another forward migration.

**B2 — An expiry column + enforcement.**

- **The cheapest code option on this tree:** one additive nullable column, one predicate in
  `deviceSQLName` (`SELECT id, name FROM devices WHERE token_hash = $1 AND revoked_at IS NULL`), one
  `DeviceTokenTTL` constant beside `PairingCodeTTL`.
- What breaks: `deviceSQL`'s placeholder numbering (`store_pairing.go:100-106` documents the
  `$1..$3` trap and it is pinned by `TestClaimSQLShape`); `TestDeviceLookupStampsLastUsedAtOncePerWindow`
  and `TestTouchSQLShape`; every test pinning "stops authenticating immediately"
  (`store_pairing_device_integration_test.go:24-54`, `cmd/lever/devices_test.go:207-343`,
  `cmd/lever/verifier_test.go:41-85`); and `TestCurrentDeviceCarriesExactlyThreeKeys` if `expires_at`
  reaches the wire.
- **Zero consumers would need re-pairing handled gracefully.** The only client of a device token is the
  Archimedes desktop app, card `#14`, unbuilt; `docs/research/pairing-codes-design.md:55-56` records
  that the wire contract is "unconstrained by anything external." Today the only mint path is
  `internal/cmd/mintpair`, so an expired device costs one operator one command — **not a fleet outage.**
- **Migration cost already measured in-tree:** `0003_devices_last_used_at.sql:56-67` — 0.88 ms bare /
  1.23 ms with a non-volatile default on a 200 000-row table, `ACCESS EXCLUSIVE`; `:26-31` records that
  the *index* is the permanently expensive half.
- **Semantically irreversible**, unlike scope: an un-expired token cannot be safely resurrected.

**B3 — Sender-constraining (DPoP / mTLS). Not in ADR 0002's considered list.**

- **The mandate is the strongest of the three.** RFC 9700 §2.2.1 (SHOULD); OAuth 2.1 -18 §1.4.3
  (SHOULD); **OWASP ASVS v5.0 V10.4.14 (Level 3): "Verify that the authorization server issues
  *only* sender-constrained (Proof-of-Possession) access tokens."** OWASP's OAuth2 Cheat Sheet lists
  "**Long-lived tokens where extended validity periods warrant additional protection mechanisms**" as a
  PoP use case. `draft-kasselman-leak-stop-00` §10.6 is the only source found that ranks it *above*
  rotation for API keys specifically: rotation "limits the period in which a stolen key can be used
  **but does not prevent its use in that period.**"
- **But it is the most expensive option on this tree.** A key column on `devices`; a keypair in
  `internal/cmd/mintpair`; `TokenVerifier` gains an implementer and has **five today**
  (`unconfiguredVerifier`, `PairingService`, `cmd/lever.tokenVerifier`, two test fakes) plus two
  compile-time pins; **and a client that signs, which does not exist** (card `#14`). mTLS additionally
  needs a TLS topology that does not exist: `internal/server/server.go:189-201` builds a plain
  `http.Server` with no `TLSConfig`, `ListenAndServeTLS` appears nowhere, and that is open card `#12`.
- **INF — the honest framing:** sender-constraining is the lever with the strongest mandate and the
  weakest fit to lever's construction, and **BCP 247 puts it in the same column as the other two**, so
  it is *orthogonal* to them rather than an alternative. It is worth recording as a fourth option so the
  next reader does not rediscover it.

**B4 — Reaffirm, and record why on new grounds.** One doc commit, zero code, zero migration, trivially
reversible — and the only option whose cost falls on a reader rather than on a schema.

### R10. There is a decision-hook cheaper than an ADR, and lever already uses it

**VF — the precedent, in descending order of strength:**

1. **`internal/store/migrations/0003_devices_last_used_at.sql:3-16`** — fourteen lines of comment that
   quote the ADR, state that the card "deliberately declined the enforcement half and kept the
   visibility half", and address "**THE READER ADR 0002 ITSELF SENDS HERE**." A narrow, dated,
   falsifiable record inside the artefact a future migration author is *guaranteed* to read.
2. **`0002_users_and_owner.sql:40-46`** — the scope deferral is **already recorded in the schema**:
   "No email, no display name, no scope column… Per-device *scope* … is a **pure additive ALTER when it
   is decided.**" What is missing is the **re-open condition**.
3. **`ARCHITECTURE.md` "Seams left open on purpose"** — the project's standing place for "not
   implemented, deliberately, and here is why."

**INF** So the cheapest legitimate "wait" is not a new ADR but: (a) the re-open condition appended to
`0002`'s scope paragraph or a `0004` comment; (b) `ARCHITECTURE.md`'s seam list naming the trigger
rather than only the blocker; (c) **a test pinning the current shape** so drift is caught rather than
argued about.

### R11. Nothing in the tree makes scope accidentally harder to add later

- **No hardcoded full-access assumption to unwind.** `auth.Device` is `{ID, Name}` "deliberately…
  identity only — no token, no token hash — so it is safe to log" (`internal/auth/pairing.go:128-136`),
  and `internal/auth` carries **zero `json:"` tags**, so it cannot be serialised by accident. There is
  no `IsAdmin`, no capability flag anywhere.
- **No query needs an owner or scope predicate rewritten, because there is no cross-owner query.**
  `deviceSQLName` looks up by token hash; `deviceSQLCurrent` (`internal/store/store_devices.go:35-38`)
  by the caller's own id. Both stay correct under a scope column; they only gain a predicate when a
  scope-aware route exists. `0002:74-76` already records why neither `user_id` is indexed: "Add one when
  a query needs it, not before."
- **`DeviceReader`'s prohibition is on *peers*, not on *scopes*.** A scope is a property of the caller's
  own credential, not a way to name another device, so adding one does not touch
  `device_reader.go:66`.
- **The pins a scope card would break, all cheap now:** `server_test.go:169-207`
  (`TestRouterServesAllRegisteredGroups`), `handlers_devices_test.go:72` (exactly three keys),
  `handlers_devices_test.go:176-191` (id from context, never the URL), `migrations_test.go:70-101`
  (baseline pinned). None breaks unless a scope card adds a peer-management route — which is precisely
  what `device_reader.go:66` forbids.

**INF** So the genuinely irreversible things are **an issued-token population** and **`users` gaining
rows**. lever has neither today. The middleware-contract cost ADR 0002 priced is the same today as it
will be in a year — it is a design conversation, not a retrofit.

---

## The deferral's foundations, re-scored

| # | Foundation as ADR 0002 states it | Still true? | What changed | What it would take to reopen |
|---|---|---|---|---|
| 1 | **"No renewal path exists"** → every expiry ships a lockout with no exit (`0002:32-35`) | **NO — falsified by the ADR's own re-open clause** | `tsk_f66fe848` adds a signed-in human session; ADR 0002 `:78-79` names "a mint route that can authenticate" as the trigger. Mint/claim methods are implemented and the claim route is live. | Nothing — it is already reopened on the record's own terms. The remaining question is *whether* to add expiry. **But the ADR's stronger leg — no root secret to re-mint from — stands, and is the real reason to keep waiting.** |
| 2 | **"Many tokens, many parties, public blast radius"** — the premise GitLab and npm answered, "a shape lever is not in" (`0002:40-43`) | **NO — demoted from premise to hypothesis** | The owner has not decided between self-hosted/single-family and public open registration. ADR 0001 `:30-31` already *asserted* the answer ("a hosted webpage with an API, not a single-operator self-host"); that assertion is the unratified premise. | An owner decision. Cheap observable proxies: does `tsk_f66fe848` ship registration or only invite? Does `users` get a writer? **And the 2026 vendor data undercuts the premise's own logic — capping correlates with having a protocol alternative, not with party count (§R4).** |
| 3 | **"The window closes at the first successful claim"** (`0002:120-126`) | **YES — and it is now the load-bearing one** | Confirmed: exactly one `INSERT INTO devices` (`store_pairing.go:104`), no seed or fixture data in any of the 24 non-Go tracked files, and `migrations_test.go:96-101` *fails* on a seeded baseline. | Nothing yet. **But the real trigger is one step earlier than the ADR says — the first *mint*, not the first claim**: from that instant a code exists in the world a client may hold, and `user_id`-NULL devices are indistinguishable from owned ones on every query. |

**INF — the recommendation this evidence supports, offered as a recommendation and not a decision:**

1. **Reaffirm the deferral on new grounds.** Not because ADR 0002 was right — because the question is
   live and answering it costs a retrofit while answering nothing costs one doc commit. **Expiry:
   reaffirm**, on the construction argument plus §6.1.10's "most effective for access tokens" plus
   BCP 247 ranking it Recover-only. **Scope: reaffirm**, with Clerk's citation recorded as the thing
   that will bite, and with the note that the arriving principal changes the *design* conversation, not
   the *timing*.
2. **Correct the record's three factual errors** (§R7) and record the blast radius (§R8).
3. **Replace the reopening condition with something observable in the tree** — "the first non-self-scoped
   protected route" or "`devices` gains its first row" — rather than "many parties", which is an owner
   decision no reader can check. Record it where a migration author is guaranteed to read it
   (`0002`'s scope paragraph or a `0004` comment; `0003:3-16` is the precedent).
4. **Name the new exposure honestly in the same addendum:** `tsk_f66fe848` makes device tokens cheap to
   mint in bulk, which is npm's premise arriving through the back door (§R5). A reader who finds that
   later and finds it unrecorded will conclude the ADR was written in bad faith.

---

## Evidence

### Credibility assessment

| Source | Tier | Note |
|---|---|---|
| RFC 10027 / BCP 247 §2, §6.1.9, §6.1.10, §6.1.12, §6.1.18, §4.3.10 | **T1** | Retrieved in full from datatracker; the ranking table and both limitation paragraphs re-read in the primary text for this report |
| RFC 9700 §1, §2.2.1, §2.3, §4.10, §4.14.2 | **T1** | rfc-editor.org, re-read end to end |
| NIST SP 800-63B-4 §1, §3.1.1, §3.1.2, §3.1.2.2, Table 2 | **T1** | pages.nist.gov HTML rendering of the final publication |
| draft-ietf-oauth-v2-1-18 §1.3.2, §1.4, §1.4.1, §1.4.3, §2.1 | **T1 draft** | Dated 2026-12-11. **Not an RFC**; WG draft, expires 2027-06-14 |
| draft-kasselman-leak-stop-00 §1.1, §3.3, §3.4, §4.1, §4.2, §10.6 | **T3 individual draft** | -00, no WG adoption, dated the day before this research. **Not IETF consensus.** Cited as a lead on the renewal design only |
| OWASP ASVS v5.0.0 V10.3.5 / V10.4.14; NHI Top 10 2025 NHI3 / NHI7 | **T1** | Pinned `v5.0.0` tag / project site, not `master` |
| UK NCSC *Securing HTTP-based APIs* | **T1** | UK government; highest-authority source found |
| Stripe, Supabase, Cloudflare, Clerk, GitLab, GitHub, Slack, Auth0, Entra, Vault, Let's Encrypt docs | **T2** | Read directly; Clerk's retrofit sentence verified on both its docs and `clerk-docs` source. Slack read via search excerpts, not a full page fetch |
| Microsoft Zero Trust *protect-api*; Google Compute Engine service accounts | **T2** | First-party vendor docs |
| lever's own tree at `0bbb940` | **T1 for tree claims** | Every `file:line` above re-verified; build, vet (default + `-tags integration`) and `go test -count=1 ./...` run clean (239 top-level `--- PASS`) |

### Primary sources not in ADR 0002 or the prior report

- <https://datatracker.ietf.org/doc/rfc10027/> — RFC 10027 / BCP 247, August 2026
- <https://www.ietf.org/archive/id/draft-ietf-oauth-v2-1-18.txt> — OAuth 2.1 -18, 2026-12-11
- <https://clerk.com/docs/guides/development/machine-auth/m2m-tokens> — the retrofit citation (§R6)
- <https://www.ncsc.gov.uk/collection/securing-http-based-apis/2-api-authentication-and-authorisation> — NCSC
- <https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x19-V10-OAuth-and-OIDC.md> — ASVS V10
- <https://owasp.github.io/www-project-non-human-identities-top-10/2025/7-long-lived-secrets> — NHI7
- <https://supabase.com/docs/guides/api/api-keys> · <https://developers.cloudflare.com/fundamentals/api/how-to/restrict-tokens/>

---

## Unresolved contradictions

### C1. BCP 247 ranks all three levers equally; NCSC and Clerk each single out scope

RFC 10027 §6.1.18 puts Limited Scopes, Short-Lived Tokens and Sender-Constrained Tokens in the same
column with no ordering. NCSC puts least privilege first and denies by default, and Clerk documents that
the scope retrofit silently fails. **Both are T1/T2 and neither is wrong**, because they answer
different questions: BCP 247 answers *"does this stop the attack?"* (no), and NCSC/Clerk answer
*"which one has the cheapest permanent consequence if it turns out you needed it?"* (scope). lever has
to answer the second question, and BCP 247 does not answer it. **Resolved in this report by keeping
both**: the deferral is defensible on BCP 247's ranking, and the addendum must record Clerk's citation
so the next reader knows what the deferral is betting against.

### C2. Clerk says the retrofit fails; lever's schema says it is "a pure additive ALTER"

Both are true and they describe **different operations**. Adding a `scope` **column** to an empty table
is additive and cheap (§R9, B1/B2). Setting a **value** on issued rows is the operation nobody
performs: Clerk grandfathers old tokens broad, GitLab breaks or exempts them, npm revokes them. The
ADR's asymmetry argument is about the column; the risk is about the value. **An addendum that
conflates them would be wrong in the direction that matters.**

### C3. `draft-kasselman-leak-stop-00` answers the renewal objection but has no WG adoption

Its §4.1 renewal profile is "a `client_secret_jwt` keyed with the API key it already holds", returning a
new credential with `expires_in` OPTIONAL, rotating "without operator action and without service
interruption" — which is exactly lever's shape and exactly the answer to §R5's objection. **It is a -00
individual draft dated the day before this research.** Cited as evidence that the renewal design is
*known and named*, never as a reason to ship it. Sections 6–9 were truncated in the fetch and were not
read.

---

## Gaps

1. **Whether any deployment already holds a device. This is the one fact worth confirming before
   acting.** No `LEVER_DATABASE_URL`, no production fixture and no runbook is discoverable from this
   repo; integration tests were not run (they need Postgres). `lever.service` is a template and
   `README.md:34-36` describes an install, not a running instance — and `internal/cmd/mintpair` exists
   precisely so a human *can* mint by hand. **"No issued population" is a claim about this commit's
   code, not about the world.** If one device has ever paired, the additive-`ALTER` window is closed,
   F3.3 of the prior report applies in full, and "decide now" wins outright.
2. **Whether `tsk_f66fe848` ships rotation-on-demand or same-secret rotation.** §R5's decomposition
   depends entirely on the new path issuing a *separate* one-time code alongside a still-valid token. If
   the design rotates the same secret with no overlap — GitLab's shape — then RFC 6819's objection
   applies unchanged and ADR 0002's rejection stands intact. **The card's own text settles this in one
   read**: it commits to "a human session is a second, non-circular credential class" and to a mint
   route that issues a code for the signed-in user, but its open question — *what is a human session?*
   (signed cookie vs bearer token vs pure redirect) — was still open when this was written, and the
   answer decides whether rotation-on-demand is the shape that ships.
3. **The many-parties premise is an owner decision, not a researchable fact.** This report can say the
   premise is unratified and that the vendor correlation behind it does not hold; it cannot decide it.
   Everything in §R8 (small blast radius) and the single-operator counter-case is **inapplicable by
   construction** if open registration ships.
4. **Whether chi's `Routes.Find` / `Match` traversal is safe and cheap enough to call from middleware on
   every protected request.** Verified exported and non-executing; **not benchmarked**, and not
   exercised against this router.
5. **Whether `devices_active_token_idx`'s plan changes under an added expiry predicate.** A PostgreSQL
   planner question, not measured. Only that the index was built for `WHERE revoked_at IS NULL`
   (`0001_init.sql:39-41`) and that `0002:67-72` forbids a third.
6. **Not primary-verified, do not cite:** NIST IR 8587's sender-constraining recommendation
   (second-hand summary only); CISA's "rotate API keys every 90 days" (the page renders empty to a
   non-JS fetch); Google's API-key best-practice page (404 on every path tried — the *access scopes*
   citation is primary-verified, the API-key one is not); Slack's token-rotation details (read via
   search excerpts, consistent across three renderings, not a full fetch).
7. **`make lint` was not run.** The lint note at `README.md:43-49` records that golangci-lint cannot
   type-check against the local `go1.27.5-X:nodwarf5` toolchain, so `make lint` exits non-zero locally
   (card `tsk_557e94f3`); the tree is `0 issues` under a stock build, which is what CI uses. `go vet` is
   clean here, default and `-tags integration`, and `go test -count=1 ./...` is green across all nine
   packages.

---

## Next step

**The decision is the owner's; this report does not make it.** Two things follow from it, in order:

1. **Confirm gap 1 first** — has any device ever paired against a real deployment? If yes, stop reading
   this as a deferral question and treat it as a retrofit question, because the window is closed.
2. **Then write the ADR 0002 addendum** (`docs/decisions/`, `amended:` field, `superseded-by` empty —
   the 2026-12-12 addendum is the precedent). It must carry four things no current document has: the
   two falsified foundations with the new premise named (§R5, Executive summary 1), the three factual
   corrections (§R7), the measured blast radius (§R8), and a **reopening condition observable in the
   tree** rather than an owner decision — proposed: *"the first non-self-scoped protected route, or
   `devices` gains its first row, whichever comes first."* Record Clerk's retrofit citation (§R6) in the
   same addendum, because that is what the deferral is betting against.

No code, no migration and no schema comment is warranted by this report. A migration comment is only
justified *with* the addendum, and `0003_devices_last_used_at.sql:3-16` is the shape to copy.