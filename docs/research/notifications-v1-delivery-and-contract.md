---
status: current
last-verified: 2026-12-14
verified-by: web research + local tree — 5 dispatched angles, 2026-12-14, plus first-hand measurement of the claims this report leans on hardest
task: tsk_9c72cb5f-5d9c-4a16-9463-72aa7048844e
---

# Notifications v1: what can actually ship, and in what order

**The settled question** (one sentence, so a later "this answered the wrong thing" is cheap to
spot): *what does it take for a paired device to POST a `question` or `finished` notification and
for the owning human to receive an email, and is that one card or several?*

Two forks were settled by the owner before this research ran, and every finding below is inside
them:

1. **Two routes.** A real `POST /v1/notifications` for device events, and the existing
   `POST /v1/notifications/test` stays a separate operator probe.
2. **The recipient is the OIDC email of record** — a `users.email` column populated at login.

## Executive summary

**The card cannot be delivered as one card, and the blocker is not the code.** There is no
recipient address to send to. `users` holds no email and holds it *on purpose*
(`internal/store/store_users.go:80`, ADR 0001:60-63, `0002_users_and_owner.sql:43`), and the OIDC
flow requests `scope=openid` **only** (`internal/oidc/flow.go:57`), under which no major provider
sends an `email` claim at all. So the owner's decision — reuse the OIDC email — is not a column
addition. It is a **scope widening** (which changes the provider's consent screen, an
operator-visible per-deployment change), a **migration**, a **14-site writer-path change**, and an
**ADR that reverses an explicit "live, not deferred" bullet** in ADR 0003.

Three further facts shape the sequencing:

- **`Notifier.Send` has no production caller.** Verified: `grep -rn "\.Send(" --include="*.go"` over
  non-test files returns nothing. The whole delivery path is unexercised, so the card's own
  done-when ("the owning user receives an email reliably") is not demonstrable by any test that
  exists today.
- **The email transport has a defect that makes verified STARTTLS impossible against anything
  without a public CA**, and the comment beside it describes a safety property that does not exist
  (§Finding 5). This is found by the *test* work, not the feature work.
- **Six defects sit in `internal/notify` already**, independent of this card (§Finding 6). Four are
  near-zero-cost fixes that belong in the same commit as the hardening the card asks for.

**Recommendation: split into three cards**, in this order. The research is what establishes the
split — a single card would discover the scope widening halfway through and either stall or ship a
`users.email` with no writer.

| # | Card | Why it is separate |
|---|---|---|
| 1 | **`users.email` + ADR 0008 + the `email` OIDC scope** | The blocker. Reverses a recorded ADR decision, carries a migration and a writer-path change, and has an operator-visible consequence. Nothing else can be demonstrated without it. |
| 2 | **Email transport hardening + a real end-to-end SMTP test** | Independent of #1 (it needs a recipient *address*, not a `users` column — the `/test` probe can supply one), and it fixes defects that exist today. |
| 3 | **`POST /v1/notifications`** | The route. Its contract is fully specified below, and it is the smallest of the three once #1 lands. |

Card 2 can start immediately. Card 3 needs card 1. Cards 1 and 3 are the two that need decisions
recorded before code.

## Findings

### 1. The recipient: the decision is sound but it is much bigger than a column

The owner chose the OIDC email of record. The research does not re-litigate that; it prices it.

**lever never reads an email claim, and cannot today.** `internal/oidc` uses go-oidc *only* for
`NewProvider` (discovery, `internal/oidc/discovery_library.go:37`). Signature checking, `iss`,
`aud`, `exp`, `nbf` and `nonce` are lever's own, and the complete claim surface is a local struct at
`internal/oidc/verify.go:165-172` — six fields, none of them `email`. The identity it hands up is
`Identity{Label, Subject, Issuer}` (`internal/oidc/oidc.go:52-65`).

**`scope=openid` alone yields no email.** This is the finding the card does not anticipate:

- `internal/oidc/flow.go:54-57` — `const flowScope = "openid"`, sent at `:288`.
- Google: `email` is "provided only if you included the `email` scope in your request"
  ([Google OIDC reference](https://developers.google.com/identity/openid-connect/reference)).
- Keycloak: needs the built-in `email` *client scope*.
- Microsoft Entra ID: needs an optional claim for managed users.
- GitHub's OIDC token carries no email claim at all.

Widening `flowScope` to `"openid email"` is a **global** constant today — there is no per-provider
scope config (`internal/oidc/registry.go:32-45`, `oidc.go:127-152`) — so it changes the consent
screen for every deployment at once. That is an operator-visible change and belongs in an ADR, not
in a handler.

**`email_verified` is the highest-probability implementation error on this card.** It is spec'd as
a JSON **boolean** (OIDC Core §5.1) and providers ship it as the **string** `"true"`/`"false"`
anyway. go-oidc itself carries the workaround — `stringAsBool` at
`go-oidc@v3.22.0/oidc/oidc.go:628-640`, with comments citing AWS Cognito and Elastic. A naive
`EmailVerified bool` on lever's claim struct makes `json.Unmarshal` fail, and
`internal/oidc/verify.go:173-175` turns that into a verification error — **so every login for that
provider is refused.** Not a wrong answer: a total login outage that looks like a signature
problem.

**And `email_verified: true` does not mean mail arrives.** Two citations, both from the vendor's own
docs:

- Google, measured ID tokens: a Workspace admin can disable Gmail for a user, and *"Regardless of
  whether Gmail is enabled or disabled for a user, the ID Token reports `email_verified` as
  `true`"* while the address goes nowhere
  ([jpassing.com](https://jpassing.com/2021/01/27/what-does-the-email_verified-claim-indicate-in-google-idtokens)).
- **authentik — lever's only documented example provider (`.env.example:136`) — flipped
  `email_verified` to `False` by default in 2025.10**, precisely because *"an email address alone
  does not prove that the user controls [it]"*
  ([docs](https://docs.goauthentik.io/add-secure-apps/providers/oauth2/verify-email-address)).

That last one is a fork the planner must decide explicitly, because both answers are bad in a way
the owner should see: **gate delivery on `email_verified` and lever's own example deployment sends
nothing, silently**; **ignore it and lever sends session content to addresses it has no evidence
anyone controls.** Microsoft's framing is the compromise worth putting to the owner: the claim is
good for *"a suggestion or prefill in your UX"*, and *"Never use it for authorization or to save
data for a user"*
([id-token claims reference](https://learn.microsoft.com/entra/identity-platform/id-token-claims-reference)).

**The migration shape is the easy part.** `ADD COLUMN email text` — nullable, no default, no
unique index:

- **Nullable, no default.** `NULL` = "this provider sent no email, or this user has not logged in
  since the column existed". That is the house rule (`0003_devices_last_used_at.sql:17-23`: a
  default "would claim every existing device was just seen, which is a lie about data the column
  cannot know"). `NOT NULL` without a default is impossible on a populated table.
- **No unique index**, on four grounds: OIDC Core §5.1 (*"The RP MUST NOT rely upon this value
  being unique"*); Google (*"Don't use email address as an identifier"*); shared mailboxes and
  `+alias` patterns are legal and happen, so a UNIQUE turns a shared address into a login failure;
  and `0002_users_and_owner.sql:126-129`'s rule — no index without a reader.
- **Cost is not the risk.** A bare `ADD COLUMN` measured 0.88 ms on a 200 000-row table
  (`0003_devices_last_used_at.sql:56-63`); `0002`/`oidc-subject-scoping.md:317-322` both say the
  lock *mode* (`AccessExclusive`) is the transferable fact and the millisecond figure is not.
  Queueing behind another session holding the table is the real hazard.
- ⚠️ **A stale premise to correct while writing it.** `0004_users_provisioning_and_sessions.sql`
  says *"`users` is empty: the only INSERT INTO users anywhere in the tree is a test fixture, and
  nothing provisions a user yet."* That is **no longer true** — `internal/web/oidc_handlers.go:287`
  has called `Users.Provision` on every successful callback since the front-door card. Any argument
  of the form "cheap now because the table is empty" is stale.

**The writer path is 14 sites, and the good news is real.** The existing upsert
(`internal/store/store_users.go:131-135`) already has a `DO UPDATE` arm whose only job is to make
the statement return a row — it is a deliberate no-op assignment. Adding `email = EXCLUDED.email`
makes "update on every login" a **one-statement, one-line** change with no second round trip. The
14 sites: 3 in `internal/oidc` (claim struct, `claims`, `Identity`), 2 in `flow.go`, 4 in
`internal/auth/user.go`, 2 in `internal/web`, 2 adapters in `cmd/lever/web.go`, 3 in
`internal/store/store_users.go`.

Two traps inside that list, both compile- or runtime-loud:

- **Nullable means `*string`, not `string`.** `store_users.go:198-201` already says *"pgx refuses a
  NULL into a non-nullable target"*, so a plain `string` Scan target errors at runtime on every
  provider that sends no email. `DeviceRow.LastUsedAt *time.Time` is the in-repo precedent.
- **`TestUpsertPlaceholderNumbering`** (`store_users_test.go:188-203`) asserts `strings.Contains`
  for `$3` **fails the test**. It must be rewritten, not deleted — its doc comment carries the
  SQLSTATE 42P18 renumbering hazard.

Also: `Identity.String()` and `User.String()` exist so a struct can never be logged raw and leak a
future field. **Do not add email to either.** And `Identity`'s doc — *"Every field is identity
rather than credential, so an Identity is safe to log"* — becomes false and must be rewritten.

### 2. `POST /v1/notifications`: the contract, specified

The owner's two-route decision is implementable, and the routing question angle 4 flagged as
"needs a measurement, not an assumption" is now **measured** (§Unresolved contradictions).

```
POST /v1/notifications                     device token, group routeNotifications

Body    {"kind":"question"|"finished"}     nothing else. No subject, body, to, session_id.
Bound   maxNotificationBodyBytes = 512     constant beside the handler; MaxBytesReader(nil, …)
Decode  DisallowUnknownFields + reject trailing data
Owner   auth.DeviceFrom(ctx).UserID        never from the body; "" ⇒ 403
Scope   routeScopes["/v1/notifications"] = {auth.ScopeDevice}
```

**The device supplies nothing but `kind`.** This is the single most consequential contract
decision, and the tree supports it three ways:

1. `Message.Validate()` already requires a non-empty `Subject` **and** `Body`
   (`internal/notify/notifier.go:58-72`), so lever *must* compose them.
2. A device-supplied body under lever's own `From:` (`email.go:127`) is phishing relay by
   construction. `wireMessage`'s B-encoding and quoted-printable are *transport* safety — they stop
   a mangled mail, not a spoofed one.
3. Every comparable lever either composes the text itself or confines free text to a channel whose
   recipient is already the credential: Slack webhooks pin the destination at creation and drop
   `from.name` on envelope mismatch; ntfy's own docs say *"the topic is essentially a password"*;
   GitHub's notifications API carries metadata only; APNs hard-caps the payload at 4 KB.

`kind` is the one field that genuinely is the device's fact, and it already has a validated
vocabulary in-tree (`notifier.go:23-34`) and a wire use (`X-Lever-Kind:`, `email.go:133`).

**Sizing.** The repo's four existing bounds are all constants beside the handler, never `LEVER_`
variables, each with a stated reason (`handlers_settings.go:72-79`): `maxClaimBodyBytes` 512 B
(`handlers_pairing.go:49`), `maxSettingsBytes` 256 KiB, `maxSyncPushBytes` 4 MiB,
`maxSyncVaultBodyBytes` 64 KiB. **512 B is the right class** — the only accepted content is one
`kind` string, and the claim route is the closest shape. Pass `w` as `nil` to `MaxBytesReader`
because this route answers 413 *with a body* — `handlers_sync.go:477-486` states exactly why.

**Status codes.**

| Status | When |
|---|---|
| **204** | Success. Nothing is created and nothing is returned to chain from; 204 is the tree's answer for a no-payload write (`respond.go:69-76`). |
| 400 | Body absent/unparseable/trailing data/not an object/unknown key/`kind` missing or invalid |
| 401 | Middleware — invalid token |
| 403 | Middleware `insufficient_scope` (no traffic today) **and** handler: the device has no user |
| 413 | Over the bound, via `errors.As(&*http.MaxBytesError)` |
| 429 | Per-device send budget exhausted, + `Retry-After` |
| 502 | **SMTP configured and `Send` returned an error** — nothing was sent, retry is safe |
| 503 | No verifier / route scope not declared |

Two of those are corrections to the card's framing:

- **"503 for no notifier" does not exist.** `server.New` *defaults* the notifier to `notify.NewLog`
  when `Deps.Notifier` is nil (`server.go:239-245`), and `Server.Notifier()` is documented as
  returning "never nil". There is no nil-notifier branch to write. Answering 503 when
  `!cfg.SMTP.Configured()` would make a default deployment fail every notification, which
  contradicts README:44's boot property.
- **Not 202.** RFC 9110 §15.3.3 defines 202 for work that *has not completed*; lever has no queue
  and no outbox, so an acceptance it cannot honour is exactly what `ErrNotConfigured`'s doc calls
  out — *"a silently dropped notification is worse than a failed one"* (`notifier.go:83-87`).
  Ahasend's test endpoint answers **502** for the same shape (one synchronous send, nothing
  persisted). 202 becomes correct the day a queue lands. `grep -rn StatusAccepted internal/` finds
  no use today, so 204 adds no new status to the doc's vocabulary.

**Scope.** `{auth.ScopeDevice}`, and nothing narrower is issuable. ADR 0005:88-92 and :214-218 both
name `notifications:write` a *future* member that cannot be issued — `MintPairingCode` takes no
scope parameter, `store_pairing.go` hard-codes `defaultDeviceScope`, and 0005 pins the column
`DEFAULT`. Declaring it would **403 every device in existence**, invisibly to the middleware's own
tests. Card #39 is the scope-parameter work.

**Authz needs no new store method.** `auth.Device` already carries `UserID`, read from
`devices.user_id` *of the authenticating device's own row, in SQL* (`internal/auth/pairing.go:136-152`,
delivered as the fourth string of one statement at `store_device_lookup.go:84`). So
`auth.DeviceFrom(ctx).UserID` is the whole owner resolution — self-scoped by construction. The
handler shape is `handlers_sync.go:277-291` statement-for-statement. **What does *not* come free is
the owner's email address** — that is card 1.

**Abuse control.** A device token can now spend a human's attention, and the existing bounds do not
cover it:

- `ThrottleBacklog(256, 128, 5s)` is already mounted on the group (`routes.go:137-142`) but it is a
  **concurrency bound only** — it says nothing about how many emails one device sends over an hour.
- `claim_budget.go` is the **wrong route** for two stated reasons: it keys on the *client address*
  (one office egress = one budget for every device behind it — `CONTEXT.md`'s "Client address"
  entry), and `routes.go:194-230` forbids mounting it on a device-authenticated route as
  "self-inflicted denial of service".
- **What to add:** a per-device budget reusing `internal/ratelimit`, which is key-agnostic by
  design — *"`key` is the client address, resolved by the caller: this package consumes the string
  it is handed and never produces it"* (`ratelimit/limiter.go:76-90`) — keyed `"device:" + device.ID`.
  Plus a per-`(device, kind)` cooldown, which *is* the "one question, one finished" rule:
  `Kind.Valid()` admits exactly two kinds described as *"the two moments in an Archimedes session
  that warrant interrupting a human"*, so a second `question` for one session is a bug by
  definition. Deriving that key needs no new wire field; accepting a `session_id` would reopen
  `DisallowUnknownFields`.
- **No `Idempotency-Key` header.** `docs/api-v1.md` has already settled this: an "already
  succeeded" question resolves by a client `GET` rather than a Stripe-style key *"resting on an
  Internet-Draft"* — and it still is one
  ([draft-ietf-httpapi-idempotency-key-header rev 09](https://datatracker.ietf.org/doc/html/draft-ietf-httpapi-idempotency-key-header)).
- **No per-user quota.** The tree's first quota, with no sweeper and no operator surface, on the one
  route. Name it as a gap instead (card #38 owns storage).
- **`last_used_at` is already stamped — add nothing.** `DeviceScopeByTokenHash` calls
  `touchLastUsed` throttled to one write per minute
  (`store_device_lookup.go:113-128`, `:234`), best-effort so a stamp failure cannot cause an
  outage. Exactly one of the two lookups stamps.

Five tests will fail and must be updated: `scope_resolver_test.go:43-72` (the route table),
`:414-424` (the anti-drift `want` list), **`:481` (`len(protected) != 10` → 11)**, `:505-518` (the
web-entries allowlist), and `server_test.go:200-234`.

### 3. Email transport hardening: what "bounded retries" has to mean

`net/smtp` has **zero retry** and is **frozen** (`smtp.go:14`: *"not accepting new features"*). Its
four `for` loops are EHLO parsing, the AUTH challenge/response, and the recipient loop. Nothing
upstream will supply retry, classification or context support.

**Classification is code-first — and the no-code case is the common one.**

- The status code *is* reachable, as `*textproto.Error{Code, Msg}` (`net/textproto/textproto.go:38-41`),
  via `errors.As`. There is **no `Temporary()`/`Permanent()`** on it in Go 1.27 — one method,
  `Error()`. So the policy is `Code/100 == 4`.
- RFC 5321 §4.2.1 is the rule: 4yz → *"the SMTP client SHOULD try again"*; 5yz → *"SHOULD NOT
  repeat"*. §4.2: interpret **the first digit only**.
- Three retryable-looking classes carry **no code at all**: `net.Error` timeouts, `io.EOF` on a
  server that stalls, and `textproto.ProtocolError`. RFC 5321 §3.8 says treat a connection failure
  *"as if a 451 response had been received"* — transient.
- **Those two facts collide, through an open Go bug.** `hello()` falls back to HELO on *any* EHLO
  error, not just `502`, so a policy rejection at EHLO surfaces to lever as bare `EOF`
  ([golang/go#56125](https://github.com/golang/go/issues/56125), open). Per RFC §3.8 lever would
  retry it — **retrying a permanent policy block.** The retry card must decide this explicitly
  rather than let `EOF → retry` happen by accident.

**Retry after `DATA` is the one place a duplicate is possible.** RFC 5321 §4.2.5 puts the verdict in
the reply to the final `.`, which is `dataCloser.Close()`'s error. A 4yz there is explicitly safe to
requeue; a dead socket there is "treat as 451" *and* the message may already be queued. The stdlib
cannot tell them apart — and worse, `dataCloser.Close()` **discards** the `WriteCloser.Close()`
error (`smtp.go:281-285`), which is a `bufio.Flush()` error. Measured by angle 1: a 600 KB write
*past an expired deadline* returned `nil`, and `w.Close()` then returned `nil` too. **A failed body
write can be reported as success.** For lever's small quoted-printable payloads this is the live
case, because the write lands in the buffer below the kernel. Defensible policy: **retry only
failures before `DATA` was accepted; treat `w.Close()` as terminal** — trading a little reliability
for zero duplicates.

**The context hole is live today, not theoretical.** `email.go:69-73` guards on
`ctx.Deadline()`:

```go
if deadline, ok := ctx.Deadline(); ok { _ = conn.SetDeadline(deadline) }
```

HTTP handler contexts carry **no deadline by default**, and `Send` has no production caller — so on
the real path that guard is *always false* and **nothing is bounded at all**. Measured: a `w.Close()`
still blocked 3 s after `cancel()`. `net.Dialer.Timeout` covers **only the TCP connect**
(`net/dial.go`), which `email.go:18-19` correctly says. The fix is two-part and stdlib-only: set a
deadline **unconditionally** (`min(ctx deadline, now + budget)`), and add a `ctx.Done()` →
`conn.Close()` goroutine, because the stdlib will never observe the ctx.

**Greylisting is real, and a short retry policy loses to it by design.** RFC 6647 §3 puts the
accepted window at **one minute to 24 hours**. RFC 5321 §4.5.4.1's own numbers (≥30 min intervals,
4-5 day give-up) are MTA-scale — and §2.1 names lever's shape as *"not considered fully-capable"*.
**There is no RFC guidance for a synchronous notifier's budget.** A 3-attempt/10-second policy does
not beat a greylisting receiver; that is acceptable for a "your session finished" ping but must be
stated as a known limit, not discovered in production.

**Wrapping is the right layer**, and the repo already says so — `notifier.go:78`: *"A later card that
adds retries or a queue will wrap this interface rather than change it."* Four independent reasons:
retry is not channel-shaped (Discord and SMTP differ, the shape does not); `ARCHITECTURE.md:113`
puts "when to notify" outside the package; `AGENTS.md:105-107` requires typed/sentinel errors for
caller branching; and a decorator over `Notifier` is trivially fappable with no timing and no state
to make concurrency-unsafe. **A backoff library would be lever's fifth direct dependency** — and
`AGENTS.md` is emphatic that *"a fifth direct dependency is a board decision, not an implementation
one."* The stdlib-free decorator plus typed classification is ~20 lines.

### 4. Proving an end-to-end SMTP send: no dependency, no env var, no build tag

**A hand-rolled test-local SMTP fake behind the existing `dialer` seam.** Measured by angle 2: a
~300-line fake exercising the real `net/smtp` client end to end, with the server observing
`[EHLO, MAIL FROM:<…> BODY=8BITMIME, RCPT TO:<…>, DATA, QUIT]` — the greeting read, the lazy EHLO,
the extension check, `BODY=8BITMIME` because the server advertised it, and dot-stuffing happening
*inside* `net/smtp` (`.from a file` arrived as `..from a file`).

That is what "prove a real end-to-end SMTP send" should mean here, and the alternatives are worse
on every axis:

| Option | Proves | Cost |
|---|---|---|
| **Test-local fake (recommended)** | The whole real client conversation | ~150-250 lines of `_test.go`, **zero** dependencies, **no** env var, **no** build tag |
| `emersion/go-smtp` | The server side only — which lever does not ship | A **fifth direct dependency**; proves *less* about lever's path |
| MailHog / Mailpit / relay simulators | A real MTA accepts and stores it | Docker or a process; `AGENTS.md` bans testcontainers; **cannot pass TLS verification** |
| An `smtp.Client`-shaped interface | That `email.go` calls the right methods in order | Tests a wrapper, not the shipped path; 7 methods on a frozen third-party type; still needs the trust seam |

Two properties of the fake that are *only* reachable this way, both measured: dot-stuffing is
`net/smtp`'s work, and `PlainAuth` **refuses to send credentials over cleartext to a non-localhost
host** (`auth.go:61-75`) — a real security property of `email.go:94-99` that a mock cannot pin.

**It needs no `integration` tag and no skip env var**, and that is deliberate. The tag exists
because Postgres is an *external* precondition. A loopback listener is not — `internal/server/
server_lifecycle_test.go:20-29`'s `listenEphemeral` is the untagged in-repo precedent, and gating
this test would mean `go test ./...` silently skips the one test that proves the send path, which is
precisely the failure `AGENTS.md` warns about.

**The seam is `dialer`, kept as-is, plus one new field.** `rootCAs *x509.CertPool` on `Email`, passed
into the `tls.Config` at `:88`. Nil is a no-op in production (`crypto/tls`: *"If RootCAs is nil, TLS
uses the host's root CA set"*), so it is behaviour-preserving — and it is the *only* way to reach the
STARTTLS branch, because `net/smtp`'s `testHookStartTLS` is unexported (`smtp.go:299`) and fires only
inside `SendMail`, which lever does not call. Self-signed cert generation is sub-millisecond and
already precedented in-tree (`internal/oidc/fixtures_test.go:82,105`).

The fake must answer **EHLO twice** — the client re-sends it after STARTTLS (`smtp.go:165`) — with
*different* extension sets. That two-phase EHLO is the most common way a hand-rolled fake silently
breaks.

### 5. A defect the test work exposes: verified STARTTLS is impossible without a public CA

`internal/notify/email.go:85-88` reads:

```go
// InsecureSkipVerify is deliberate here: the TLS server name is checked
// explicitly below, which is what Verify would otherwise do for us.
tlsCfg := &tls.Config{ServerName: e.cfg.Host} //nolint:gosec // G402: ServerName set, see above
```

Verified first-hand, all three clauses are wrong:

- **`InsecureSkipVerify` appears once in the file and it is in that comment**, not in the config
  literal. Verification is *on*.
- **Nothing "checks the TLS server name explicitly"** anywhere in the file.
- **`RootCAs` is never set** (0 occurrences), so `crypto/tls` verifies against the host's root CA
  set — meaning production STARTTLS **requires a publicly trusted certificate**. `localhost`,
  `127.0.0.1` and any port-forwarded MailHog cannot pass. Measured:
  `starttls: tls: failed to verify certificate: x509: certificate signed by unknown authority`.

So the comment describes a bypass that does not exist. It is either a production defect or a
documentation defect, and **which one it is depends on whether lever's target relay ever has a
public CA** — a board question, not an implementation one. Note the `//nolint:gosec` is inert
regardless: **gosec is not in `.golangci.yml`** (verified — `linters.enable` lists 13 linters, no
gosec).

The `rootCAs` field from Finding 4 is the minimum that makes the branch testable either way.

### 6. Four more defects already in `internal/notify`, at near-zero cost

Found en route; each is a small fix that belongs with the hardening the card already asks for.

1. **`wireMessage` writes no `Date:` header** — required by RFC 5322 §3.6. Verified: 0 occurrences.
   Zero registration cost to fix.
2. **No `Message-ID:`** — a SHOULD. It is also **the only correlation key a future bounce path can
   use**: every major vendor keys delivery events on it, and Mailgun echoes back *only*
   `to/from/subject/message-id`. Verified: 0 occurrences.
3. **`client.Hello` is never called**, so lever sends `EHLO localhost`. Non-conforming per RFC 5321
   §2.3.5 / §4.1.1.1, though RFC-protected from rejection by §4.1.4 — and many relays greylist at
   the HELO stage. `Hello` must be called before any other method (`smtp.go:101-103`).
4. **`client.Auth` is called without checking the `AUTH` extension** (`email.go:94-99`), which
   `smtp.SendMail` does check (`smtp.go:347-350`). Combined with `PlainAuth`'s localhost exemption,
   a server that does not advertise STARTTLS gets credentials in cleartext if the host resolves to
   localhost. Related: `README.md:159`'s "never logged" is about logging and says nothing about
   cleartext transmission.

Also worth recording: **`net/smtp` validates nothing** — [golang/go#66146](https://github.com/golang/go/issues/66146)
is open, labelled `Security` + `NeedsDecision`, milestone Backlog, and its own proposed remedy is to
*document that there are no security properties*. A non-ASCII `msg.To` reaches the wire and gets a
`500` (correctly permanent, but a lever-side failure). `Message.Validate()` checks emptiness only;
there is **no address validation anywhere in the tree** (`grep mail.ParseAddress` → nothing), and
three `email.go` error paths (`:76`, `:110`, `:114`) put the recipient address in the journal. Once
`users.email` exists, that is third-party PII in the log on every failed send.

### 7. What delivery guarantee lever can honestly claim after this card

**One synchronous submission attempt, reported honestly.** Not at-least-once, not delivered, no
bounce visibility. That is the correct framing per RFC 5321 §6.1 — the relay accepting responsibility
for the `DATA` *is* the handoff — but it is not what "reliably" suggests, and the card's done-when
should be reworded to match.

Every transactional vendor puts delivery knowledge behind an **async webhook into an endpoint lever
does not run**, so a bounce path is a separate card with a public ingress, not a retry policy. If a
`Message-ID` is written (Finding 6.2), that door stays open; if not, it does not.

**Config answer: add no new `LEVER_` variable.** Measured registration cost against
`LEVER_SMTP_PORT` and `LEVER_DATABASE_TIMEOUT`: ~7 mandatory edits across 5 files plus 2-4 test
edits. Refuse a TLS-trust knob (`SSL_CERT_FILE`/`SSL_CERT_DIR` already exist and are documented), a
TLS-mode enum, a retry budget (no retry exists to budget), a HELO name, a 465-mode knob, and bounce
ingestion. **The one candidate worth revisiting is a send timeout** — angle 4 notes the tree's
precedent for a per-route deadline (`claimTimeout`, `ARCHITECTURE.md:235-237`), and without one a
hung SMTP host holds one of the group's 256 slots for up to 10 s.

## Evidence

**Method.** Five parallel researcher angles (transport/retry, test strategy, recipient/schema,
wire contract, deliverability/config), then first-hand verification of every load-bearing claim in
this report.

**Independently verified by me, not taken on report:**

- `Notifier.Send` has **no production caller** — `grep -rn "\.Send(" --include="*.go"` over non-test
  files returns nothing.
- **`chi.Walk` reports `/v1/notifications` cleanly for a flat leaf beside the existing nested
  group.** Measured against the repo's own pin (chi v5.5.0) with a throwaway test in
  `internal/server`, run and removed: variant A (flat beside nested) and variant B (both flat) are
  **indistinguishable** — both report `POST "/v1/notifications"` and `POST "/v1/notifications/test"`,
  both route 204/501/404 identically. The baseline (nested only) reports `/v1/notifications/test`
  alone. **No `Mount` panic.** The worktree was left clean.
- `gosec` is **not** in `.golangci.yml`, so the `//nolint:gosec` at `email.go:88` is inert.
- `InsecureSkipVerify` appears once in `email.go` and it is inside a comment; `RootCAs` appears
  **zero** times.
- `wireMessage` writes **no `Date:`, no `Message-ID:`, no `Reply-To:`** (0 occurrences each).
- `client.Hello` is never called (0 occurrences).
- `flowScope = "openid"` (`internal/oidc/flow.go:57`), sent at `:288`.
- `routeScopes` holds exactly `{lever:device}` for every entry; `"/v1/notifications/test"` is the
  only notifications key.
- The pinned counts angle 4 named are real: `scope_resolver_test.go:481` asserts
  `len(protected) != 10`; `migrations_test.go:201` asserts `len(names) != 7`.

**Credibility.** Go 1.27.5 stdlib source read directly for every `net/smtp`/`net/textproto`/
`crypto/tls` claim (angles 1-2 also ran empirical probes). RFCs cited by section. Vendor docs
(Google, Microsoft, authentik, GitHub) over blogs. `go-oidc` cited against the local module cache at
`v3.22.0`. This repo's own ADRs, migrations and research files are the primary source for its
conventions and they outrank any external precedent.

**Angle 5 returned a summary only**, not its full report. Its three headline findings (no
`users.email`, no caller of `Send`, missing `Date:`/`Message-ID:`) are all independently verified
above, so nothing in this report rests on it unverified — but the *detail* behind its deliverability
and registration-cost numbers is thinner than the other four angles. Recorded as a gap.

## Unresolved contradictions

1. **ADR 0003 says no, explicitly and in the strongest available terms.**
   `docs/decisions/0003-…:127-132`: *"**`users` stays minimal.** No email, no display name. …
   notifications go to channels the human configures, not to their OIDC email of record — and adding
   a column because the website now *could* populate one is the exact trap ADR 0001's research F8
   asymmetry was written against. This decision is **live, not deferred**."* The owner's decision
   reverses it.

   **An ADR is warranted** — all three legs hold: the migration is irreversible (`migrations.Down`
   returns `DownUnsupported`), a future reader finding a `users.email` column beside that sentence
   would conclude the ADR was ignored, and Finding 1's options are a real trade-off.

   **Shape: a new ADR 0008, with 0003's `superseded-by` left EMPTY.** Only *one bullet* under
   `## Also settled here` is reversed — 0003's session model, subject scoping, library choice, label
   policy, state-cookie binding and callback-budget decision all stand. That is **ADR 0007's shape**
   (it reverses two of 0006's decisions and keeps `superseded-by:` empty), **not ADR 0005's** (which
   superseded 0002 *in full* and set the key). Add an `amended:` frontmatter key and an `## Addendum`
   to 0003 instead — 0002's `amended: 2026-12-12` and 0001's `## Addendum` are the in-repo
   precedents, and 0003's own preamble names that mechanism as the house answer. Setting
   `superseded-by` would falsely mark 0003's other five decisions dead.

   The honest framing for 0008 is **not** "F8 was wrong again" — `0002_users_and_owner.sql`'s own
   `CORRECTION` block already dismantles F8's generalisation twice, on measurement. It is that
   **the two live premises of the no-email bullet no longer hold**: "the driver list is still empty"
   (notifications now exist as a seam) and "the answer is still no" (the owner decided). Quote the
   reversed bullet verbatim rather than paraphrasing it — ADR 0007's rule: *"a reversal that reads as
   a quiet contradiction is exactly the thing `docs/decisions/` exists to prevent."*

2. **`email_verified` cannot be both respected and useful.** Respecting it means lever's only
   documented example provider (authentik ≥ 2025.10, default `False`) sends nothing, silently.
   Ignoring it means sending session content to addresses lever cannot vouch for. **Unresolved and
   not mine to resolve** — the four options are tabulated in Finding 1, and option (d) (store the
   claim, let the human choose the channel in the UI) is the only one under which ADR 0003's
   "channels the human configures" half survives.

3. **Angle 4 predicted a chi hazard that measurement disproved.** It reported that a flat
   `r.Post("/v1/notifications", …)` *beside* the existing nested group might be a routing
   impossibility and flagged it as needing measurement. Measured: it works, and it is
   indistinguishable from moving both leaves flat. **Recorded as resolved**, but the reason it was
   worth measuring is the reason `routeSettings`' doc carries a measured table — this is the same
   class of question, and the answer belongs in `routes.go`'s comment when card 3 lands.

## Gaps

- **Angle 5 returned a summary, not a full report.** Its deliverability and env-registration detail
  is unverified. Re-dispatch if the config surface becomes load-bearing.
- **No RFC guidance exists for a synchronous notifier's retry budget.** RFC 5321 §4.5.4.1's numbers
  are MTA-scale and §2.1 names lever's shape as "not fully-capable". The retry policy is a
  latency/reliability judgement the RFCs do not settle.
- **Which relay lever will actually use is unknown**, so whether the STARTTLS finding (5) is a
  production defect or a documentation defect is not decidable from the tree.
- **Nobody has decided what happens when the email changes.** A re-login with a new address
  overwrites silently under the one-line `DO UPDATE`. Every other `users` column is immutable, so
  there is no in-repo precedent for an audit history.
- **`UserByID`'s projection is undecided** — whether a user read carries an email. Both answers have
  a named cost, and `TestUserByIDSQLShape` pins the current one either way.
- **`cmd/lever/web.go` is 585 lines against a 600-line tripwire** and card 1 adds ~5 to it. Per
  `AGENTS.md` it must be split in the commit that grows it, not in a follow-up.
- **Not measured:** whether `make ci` passes on this branch (no build was run), and `go test -race`
  cleanliness of a fake SMTP server — the fake's channels and per-connection goroutines will need
  `-race`-safe bookkeeping.

## Next step

**Split card #32 into three, and start the one that has no blocker.** The research's central finding
is that the card's done-when is unreachable in one card: there is no recipient address, and
supplying one is a scope widening plus an ADR reversal, not a column addition.

1. **Start now — email transport hardening.** Independent of everything else; the `/test` probe can
   supply a recipient address. Fixes four live defects (§6), the deadline hole (§3), and lands the
   end-to-end SMTP test (§4) plus the `rootCAs` seam that makes the STARTTLS branch testable at all.
2. **Then decide, before any code — `users.email` + ADR 0008 + the `email` scope.** Two forks need
   the owner: whether delivery is gated on `email_verified` (Finding 1.2, genuinely unresolved), and
   whether `flowScope` widens globally or becomes per-provider config (operator-visible consent
   change). Write ADR 0008 in 0007's shape, not 0005's.
3. **Last — `POST /v1/notifications`.** The contract in §2 is complete and needs no further
   research; it is the smallest card once 2 lands.

Planning any of the three is a fresh session started from the card — this report is the handoff, and
`specify` is its writer.