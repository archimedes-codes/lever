---
status: accepted
date: 2026-12-15
superseded-by:
---

# A lever device token carries a scope, enforced per route, and still has no expiry

ADR 0002 deferred two things at once and named two events that would reopen it: device-token
**scope** and device-token **expiry**. Card `tsk_699964b3` reopened the record, and this is the
answer to the half that was reopened. The owner's two answers are **scope added** and **expiry
still not added**, in one record, because they were one question: ADR 0002 priced them together
and named the same two triggers for both. **This ADR supersedes ADR 0002 in full and owns the
scope half only** — the expiry half is reaffirmed here on new grounds rather than inherited, and
the LIFETIME half ADR 0002's 2026-12-14 addendum stands up is not restated. What ADR 0002 keeps
is its history: no expiry, no rotation-on-use and no positive-result cache of verification are
decided there and unchanged, and its body is not rewritten by this file.

**The evidence base is `docs/research/adr0002-reopening-deferral-re-scored.md`** — the re-score
that put ADR 0002's stated foundations against the corpus that arrived after it, including
RFC 10027 / BCP 247 (August 2026), which is the only normative document that ranks scope,
lifetime and sender-constraining against each other. That file is the evidence trail and is
marked `status: current`, not `superseded`, so it stays as written: this ADR is the decision and
the report is the argument. §R9 of it is the re-weighting behind every option below and carries
the measured touch lists, which are pointed at by section rather than restated here.

## Why this reopens ADR 0002

ADR 0002's Consequences named exactly two reopening events, in one sentence: *"What would reopen
it: a mint route that can authenticate — which is also what makes `POST /v1/pairing/code` more
than a seam — or lever issuing tokens to many parties, which is the premise GitLab and npm were
answering. Either reopens the decision on its evidence, not on the shape of this record."* Both
halves have now happened, and the record is reopened on its own terms rather than on anybody's
taste.

- **Trigger one, the authenticated mint route — landed, not promised.** Card `tsk_f66fe848`
  built it: `POST /mint` in `internal/web`, behind `RequireHumanSession`, mints a code FOR the
  signed-in human, and `POST /v1/pairing/code` is gone from `/v1` and answers the router's JSON
  404. `ARCHITECTURE.md`'s "Seams left open on purpose" section says the mint seam is closed and
  `internal/web` is its home, and this record agrees with that file rather than with the shape
  ADR 0002 was written against. The writer behind the route exists too:
  `auth.UserService.Provision` populates `users` over `store.UpsertUser`. So the clause's
  second half came true with it — a route that can authenticate makes the mint non-circular —
  and with it went the deferral's own stated foundation, "the absence of a principal to grant a
  scope to — `users` has no writer". That sentence is no longer true and this ADR is where a
  reader learns it.
- **Trigger two, many parties — the owner's decision, not a prediction.** Card `tsk_fb565d1b`
  records it, dated 2026-12-14: **open registration, no allowlist, every account mints its own
  devices.** That is the premise ADR 0002 attributed to GitLab and npm and then set aside as "a
  deployment shape lever is not in". It is no longer a shape lever is not in; it is the shape
  lever is shipping, which is why the option ADR 0002 rejected on that ground is decided here on
  different grounds rather than quietly dropped.
- **What did NOT change, named because overclaiming is the failure mode here.** The retrofit
  asymmetry ADR 0002 called load-bearing still holds, and it holds *because this card lands
  before the first claim*: `ClaimPairingCode` is still the only path that inserts a device, no
  deployment issues device tokens yet, and no row exists that a new scope would leave behind.
  Shipping the column now is the additive direction and never has to become a retrofit. And no
  source has ever blessed a scope-less machine credential — ADR 0002 recorded that as "a gap in
  the evidence, not an endorsement", and open registration does not fill that gap; it changes
  who is exposed by it. What changed is the population the credential will be minted for, which
  is the same change the re-scoring measured as moving lever *toward* npm's premise rather than
  away from it.

## Considered options

These are ADR 0002's own options, re-weighted against the evidence above rather than re-derived.
Each one gets a verdict, because an option set without verdicts is how the next reader ends up
re-opening a settled question.

- **Scope now — TAKEN.** The retrofit asymmetry is the argument *for* deciding now, not against
  deciding: adding a column is additive, narrowing an issued credential is not, and no vendor
  examined does it. The citation to record is Clerk's, verbatim, from its M2M machine-scope
  docs — scope changes "only apply to newly created" tokens, and existing ones "retain their
  original scopes and will not be affected by the changes" — which is a vendor describing a
  machine credential structurally like lever's and stating that the retrofit silently does not
  happen. Additive now is therefore free forever, and additive later against a live population is
  either a grandfathered credential or a broken one. UK NCSC is unconditional on least privilege
  from day one and puts "Deny by default" second on its authorisation list, so the mandate
  points the same way the timing does.
- **VS Code's `user` / `machine` / `machine-overridable` — REJECTED as the vocabulary.** Those
  are *setting* scopes deciding what syncs to a device; they are not credential permissions, and
  adopting them would put a settings-sync taxonomy inside a bearer credential. Record where they
  are named, so the divergence is visible rather than silent: ADR 0001's Consequences bullet
  naming VS Code's model, and `internal/store/migrations/0002_users_and_owner.sql`'s deferral
  paragraph, which quotes the same three values. Neither file is edited — an accepted ADR is
  history — and the correction is recorded in `## Supersedes` below.
- **A closed `resource:action` enum — TAKEN AS THE VOCABULARY, shipped as one value.** The
  survey behind it, all in the re-scoring report: GitHub PATs, Stripe's resource × {None, Read,
  Write}, GitLab's seven deploy-token values, Slack's `resource:action` and npm's per-package
  set. The names this card puts on the board for later — `devices:read`, `devices:revoke`,
  `notifications:write` — are the enum's future members, not shipped values. **What the tree
  ships is `{lever:device}` for BOTH protected routes**, and splitting them now would 403 every
  device that exists, because no device can hold a second scope until a mint route can mint one:
  the mint takes `(ctx, userID, deviceName)`, there is no scope parameter and no per-code column,
  so a second scope is unreachable by construction and a second route requirement would be a
  lockout with no issuance path behind it. The enum's arrival is a card, and it is an additive
  change the way the column is: `ScopeSet.Covers` is exact, case-sensitive equality over a
  space-delimited list, so widening the set costs nothing at the boundary.
- **Expiry — REAFFIRMED, on new grounds rather than the old ones.** Both foundations ADR 0002
  gave are recorded here as no longer sound. "No renewal path exists" is falsified by ADR 0002's
  own reopening clause: a human session makes rotation-on-demand possible, a *separate* one-time
  code minted alongside a still-valid token, so RFC 6819's "both revoked" hazard — a property of
  single-use replacement of the same secret — cannot arise. And "many parties" is now the
  premise, not a shape lever is not in. What carries the decision instead, in this order:
  there is still no root secret to re-mint from, because the mint is 32 random bytes with no
  signing key behind it (the production mint is `store.mintDeviceToken`, not the
  `auth.NewDeviceToken` ADR 0002 cites — same shape, different call site, corrected under
  `## Supersedes`); no renewal path has shipped, so expiry would still ship a lockout whose exit
  is a human; RFC 10027 / BCP 247 §6.1.18 ranks Short-Lived Tokens **Recover** and nothing else,
  and §6.1.10 calls them "most effective for access tokens" — lever's device token is not an
  access token and has nothing behind it to re-mint. The 2026 vendor data points the same way
  for a better reason than ADR 0002 gave: Stripe, Supabase, Cloudflare, Clerk and Slack are all
  public multi-tenant and none of them caps, so capping correlates with *having a protocol
  alternative to offer* rather than with party count — and lever has none to offer. The ones
  that do cap (npm, GitLab's user PATs) each have one.
- **A positive-result cache of verification — REJECTED, unchanged, on ADR 0002's own grounds.**
  lever's contract says revocation is immediate, and a cache makes it "within TTL"; RFC 7662
  treats caching as MAY only "at the cost of liveness". Nothing in this card touches the
  verification path's cost, so there is nothing new to weigh.
- **Sender-constraining, DPoP or mTLS — RECORDED AS A FOURTH OPTION, and rejected.** ADR 0002
  never listed it, and it is written down here so the next reader does not rediscover it and
  conclude it was missed. It carries the **strongest mandate of the four** — RFC 9700 §2.2.1
  SHOULD, OAuth 2.1 §1.4.3 SHOULD, and OWASP ASVS v5.0 V10.4.14 at Level 3, which asks the
  authorization server to issue *only* sender-constrained tokens — and the **weakest fit** to
  lever's construction: no signing key exists, no client that could sign exists (card
  `tsk_bd76f5f9`, unbuilt), and there is no TLS topology of lever's own to hang client
  certificates on, because `tsk_bdee67d5` landed and decided the opposite — ADR 0004 says a
  reverse proxy the operator runs terminates public TLS and lever never does, so mTLS would need
  a topology this record has now declined rather than one merely deferred. **BCP 247 puts it in
  the same Recover column as scope and lifetime, so it is orthogonal to both rather than an
  alternative to either**, and that is the honest way to hold it: a fourth lever, not a
  replacement for the two decided above.

## Consequences

- **`devices` has EIGHT columns: `id`, `name`, `created_at`, `token_hash`, `revoked_at`,
  `user_id`, `last_used_at`, `scope`.** The last is added by
  `internal/store/migrations/0005_devices_scope.sql`, `text NOT NULL DEFAULT 'lever:device'`,
  and the claim writes it in the same statement that inserts the row, so no device is ever born
  without one. **ADR 0002's column list is wrong twice and a reader counting from it is wrong by
  one either way:** its body names five columns and its 2026-12-12 addendum corrects that to
  six by adding `last_used_at`, and **both omit `user_id`**, which
  `0002_users_and_owner.sql` added six days before the ADR was written. Seven was the count when
  this card opened; eight is the count now. The artefact a migration author reads is the
  migration, and it is right.
- **`auth.Device` carries `Scope`, and it is identity-adjacent rather than a credential.** It
  says what a device may do and never whether it is allowed to be, so it is safe to log beside
  the id — which is why `VerifyDeviceTokenWithScope` puts it in the debug line.
  **`Device.String()` deliberately still renders only ID and Name**, and that is not an
  oversight to tidy: the method exists so a device is never logged as a raw struct a future field
  could turn into a leak, and adding a field to it would undo the one thing it is for. The scope
  is not a second permission dimension attached to nothing either — `users` has a writer now, so
  a device has an owner as well as a scope.
- **`RequireDeviceToken`'s status split is 401 / 403 / 503, and it is re-specified against RFC
  6750 §3.1 rather than extended ad hoc.** `invalid_token` → **401** with a bare
  `WWW-Authenticate: Bearer` and no attributes, which is unchanged and correct for "no token
  presented" — the no-credential case must carry no error code, and
  `TestUnauthorizedHeaderIsUnchangedByScope` in `internal/auth` pins that the 401 path stays
  byte-identical so the 403 work cannot leak into it. `insufficient_scope` →
  **403** with `error="insufficient_scope"` and a `scope` attribute carrying **the server's
  requirement, not the token's holdings** — the distinction everyone gets backwards, and getting
  it backwards tells a client to go and acquire the scope it already has. 503 is the
  fail-closed branch: a route that has declared no requirement, or a nil resolver, answers
  "route scope is not declared" rather than serving the request. That is how RFC 6749 §3.3's rule
  is satisfied — omitting scope is not implicit full access, so the server either applies a
  pre-defined default or fails the request, and lever fails it. The one place the two halves meet
  is worth naming, because it is where a reader will look for a contradiction: every device does
  hold `lever:device` and every protected route does require it, so today's 403 set is empty —
  the split is specified for the routes the enum will add, not for the routes that exist.
- **The group-middleware constraint is RESOLVED, not worked around.** ADR 0002 priced a real
  obstacle: enforcement is group-level middleware and a group cannot know a *per-endpoint*
  required scope, against `ARCHITECTURE.md`'s steer that `auth` "returns middleware, not routes".
  The resolution is that the requirement table lives in `internal/server`, which owns the route
  table, and `auth` receives a callback — `ScopeResolver func(*http.Request) (ScopeSet, bool)`,
  declared in `internal/auth/scope.go`, supplied by `internal/server`'s
  `internal/server/scope_resolver.go`. `auth` imports no chi and no lever package, so the steer
  is satisfied rather than bent: `auth` still returns middleware and still owns no route, and
  the only thing that changed is that the middleware asks someone else what the route needed.
- **The chi hazard, recorded because it is the kind of thing that gets re-broken.** At group
  level, `chi.RouteContext(ctx).RoutePattern()` returns the **mount prefix** before
  `next.ServeHTTP` — `"/v1/devices/*"`, not the leaf — and only becomes the leaf after it, so
  resolving early matches a prefix. Worse, chi's `Routes.Find` **appends** to `RoutePatterns`,
  which `RoutePattern()` joins, so resolving on the request's own context silently doubles the
  request logger's `route` field and makes subsequent protected requests 404. The fix is the one
  `Mux.Find`'s own doc names: resolve on a `chi.NewRouteContext()` with the mux copied across,
  which leaves `RoutePatterns` untouched and needed no change to the logger.
  `TestRequestLoggerRouteIsNotDoubled` in `internal/server` pins it. Re-verified against chi
  v5.5.0, the current pin.

- **`internal/auth/pairing.go` is over the line, and the split is recorded as partial.**
  AGENTS.md puts a file's breakpoint at 600 lines and says a file about to grow past it is split
  in the commit that grows it. Scope did grow it, and the commit split what it could:
  `unauthorized`, `writeAuthError`, `VerifyDeviceTokenWithScope` and the `insufficientScope`
  helper all moved out into `internal/auth/scope.go`. The file is still over 600 lines, so this
  record does not claim the rule was met — it claims the split started in the commit that needed
  it and that the rest is the next card's, not a tidying pass to slip into one.
- **The reopening condition is replaced with something greppable.** ADR 0002's "lever issuing
  tokens to many parties" is an owner decision no reader can check against a tree — it is a
  fact about a board, and by the time a reader meets it the board has moved. The new condition
  is: **the first non-self-scoped protected route, or `devices` gaining its first row, whichever
  comes first.** Each half is observable in the tree by someone who was not in the room: the
  first is `internal/server`'s route table and its requirement table, and the second is one
  `SELECT count(*) FROM devices`. Neither requires reading an epic or asking the owner.
- **The default scope is a constant in two packages on purpose, and the explanation lives in
  the migration.** `auth.ScopeDevice` on the verification side and `store.defaultDeviceScope` on
  the write side hold the same string, because `internal/store` may not import `internal/auth` —
  `ARCHITECTURE.md`'s dependency rule — and a third spelling is the SQL `DEFAULT` in
  `0005_devices_scope.sql`. Changing one without the others fails no build and makes every
  device's scope unmatchable against the constant the verifier compares it to, which is a
  lockout with no migration that could repair it. That file's header is where a reader looks to
  learn the duplication is deliberate.
- **Out of scope, named so it is not read as covered here:** **expiry** (reaffirmed above, and
  decided in ADR 0002, not here); **renewal and rotation** (unbuilt, and ADR 0002's
  rotation-on-use rejection stands); **per-code scope** (no `pairing_scope` column exists and
  nothing writes one; the mint takes no scope parameter, so a code cannot express one); and
  **the per-action enum's arrival** (`devices:read`, `devices:revoke`, `notifications:write` are
  named as future members of the vocabulary, and none is shipped).

## Supersedes

This ADR supersedes ADR 0002
(`docs/decisions/0002-device-token-lifetime-revocation-and-scope.md`) **in full**, and 0002's
`superseded-by:` now names this file. 0002's `status: accepted` and its `amended: 2026-12-12`
key are left intact, because it is history and not a draft: its body is not rewritten, its two
addenda stay, and the corrections below are made here rather than by editing an accepted record.
Three factual claims in it are wrong or stale against the tree, and a reader will still read
them, so each is named rather than inherited.

- **Its scope bullet says enforcement is `Use`d on the notification `Group`.** It is used on
  **two** groups — the notification group and the devices group, both mounted in
  `internal/server/routes.go`; grep `requireDeviceToken()` for the call sites rather than
  citing line numbers, which have moved. The devices group is the one whose handlers do
  something, which is why the error changes ADR 0002's touch list from one group to both.
- **Its `devices` column list is wrong twice** — five in the body, six in the 2026-12-12
  addendum, and both omit `user_id`. Eight is correct now, and the count is restated under
  Consequences above.
- **Its construction argument cites `auth.NewDeviceToken`, which has no production caller.** The
  production mint is `store.mintDeviceToken` in `internal/store`. Same 32-random-byte shape and
  the same conclusion — no root secret to re-mint from — so the argument survives intact and
  only the citation is off-path. A reader who greps the function name and finds only tests has
  not found the tree changing under the ADR.

ADR 0001 (`docs/decisions/0001-users-table-and-federated-identity.md`) is **not** superseded: it
still decides that lever has a `users` table, that identity is federated and password-free, and
that a pairing code is minted for a user and claiming it binds a device to that user. Its
`superseded-by:` stays empty and its body is untouched. One bullet in its Consequences is now
wrong on the vocabulary — the one naming VS Code's `user` / `machine` / `machine-overridable`
model for per-device scope — and the correction lives in **this** file's Considered-options
section, not in an edit to an accepted ADR. ADR 0003 (the human session) and ADR 0004 (TLS
terminated by a reverse proxy) are untouched by this record: different subjects, both accepted,
and 0004's mTLS section is the one this ADR's fourth option agrees with.
