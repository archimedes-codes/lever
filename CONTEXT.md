# lever

lever is the Go control plane for the Archimedes family of tools: it pairs a device,
synchronises its settings, and notifies a human when a session has a question or
finishes. There are no passwords anywhere — a device proves itself with a token lever
minted. Total sync amends that guarantee rather than quietly dropping it: the one password in
lever is the **encryption password**, held by the user and never by the server, and ADR 0007 is
the record of that change. Remote control adds a second kind of caller without amending anything
above: a signed-in party driving a Session on another machine is a **Controller**, the install being
driven is a **Target**, the connection between them is a **Control session**, and the five entries
at the foot of this file are where those words became lever's language rather than a design
document's. `docs/api-v1.md`'s Control section is the contract they land in.

## Language

**Pairing code**:
A one-time, high-entropy string that lever mints and a client presents exactly once to
obtain a device token. It collapses RFC 8628's `user_code` and `device_code` into a
single value: a correct pairing code yields a device token bound to the user the
code was minted for. ADR 0001 gives lever a `users` table for that owner.
_Avoid_: user code, device code, activation code, OTP — and note that because lever's
code is both the human-copied string and the credential, RFC 8628 §5.1's reasoning about
short human-typed codes does **not** transfer to it.

**Claim**:
The act of presenting a pairing code to obtain a device token. One code can be claimed
once; a second claim fails.
_Avoid_: redeem, exchange, authorise. The ban on **sign in** is narrowed rather than
lifted: a human really does sign in, and that act is a **human session**, not a claim —
but a code is never obtained by signing in, so the word must not be used for the claim
itself. ADR 0003 names the two apart.

**Client address**:
The network address lever believes a request came from, and therefore the key an abuse
control is partitioned on. It is the address a *trusted* proxy resolved, not merely an
address a client asserted: when no trusted hop is configured it is the TCP peer. The rule is
enforced by the `LEVER_TRUSTED_PROXIES` allowlist and the resolver in
`internal/server/clientip.go`, which puts the answer on the request context rather than in
`r.RemoteAddr`, decided in ADR 0004.
_Avoid_: IP, remote IP, source IP, X-Forwarded-For — the first three imply the value is
the peer's, and the last names a header that is client-writable by construction. Note
that a client address is an unverified claim about a network path, so it identifies a
*route*, never a person: keying an abuse control on it is a rate bound, not an identity.

**Attempt budget**:
The ceiling on how many claims one client address may make in a window, after which
lever answers 429 without touching the database. It bounds the *attacker's request rate*
and nothing else: it never consumes, shortens or invalidates a pairing code, and a
failed claim leaves the code exactly as claimable as it was.
_Avoid_: lockout, cooldown, fail2ban — each implies state attached to the credential or
to a person, which this is not.

**Device**:
An Archimedes installation that has paired with this lever. It authenticates with a
bearer device token and can be revoked.
_Avoid_: client, node, agent, host, machine.

**Device token**:
The long-lived opaque bearer credential a device presents on later API calls. Only its
SHA-256 hash is stored, so it is shown once at claim time and can never be re-displayed.
_Avoid_: access token, API key, session. The **session** ban stays even though lever now
has something called a human session, and the reason is that deleting it would let the two
blur: different lifetimes, different revocation stories, different audiences. The
disambiguation lives in the **human session** entry below, not here.

**Revoke**:
The act of stamping a device's `revoked_at`, which stops its token working while the
row survives — the token stops authenticating immediately, and the row is kept so
audit history outlives the machine.
_Avoid_: delete, remove, expire, deactivate — the first three imply the row goes
away, and the last implies a policy or a timer, which this is not.

**Last used** (`last_used_at`):
The most recent authenticated request a device was allowed to stamp, throttled to
one write per window. It is a **visibility** signal, not an enforcement one: nothing
in lever expires or retires a device for an old value, and a client must not read it
as a deadline.
_Avoid_: last seen (as an expiry input), inactivity, idle timeout.

**Human session**:
The server-side record a signed-in browser holds, carried by an opaque cookie. The state
lives in Postgres, so revocation is deleting a row and expiry is enforced server-side
rather than trusted to the browser's clock. Only the SHA-256 hash of the session id is
stored, because the plaintext only ever needs to exist in the cookie and the browser
presents it again on every request.
It is **not** a device token and must never be named as one: different lifetimes,
different revocation stories, different audiences. ADR 0003 decides the shape.
_Avoid_: device token, API key, access token — a device token is long-lived, revocation-
only and shown once; an access token implies a scope model lever does not have; an API key
implies a credential a human holds. None of the three is a browser session.

**Issuer label**:
The operator-chosen namespace a provider's subjects are scoped under, and the key half of
users.(oidc_issuer_label, oidc_subject). It is chosen once in configuration and never
derived from a token, so it is stable across proxy re-hosting, trailing-slash drift and
Google's scheme variance. Policy: **one label per trust root** — two providers configured
under one label collide, and the collision is silent. ADR 0003 decides the shape.
_Avoid_: issuer URL, iss, discovery URL — all three are properties of a deployment rather
than of a trust root, and they diverge across proxy re-hosting and Google's scheme
variance, which is exactly why the key is not built from one. The raw `iss` claim is still
stored, in an audit column that is never keyed.

**Machine-local settings**:
Settings a device keeps for itself and never pushes, because their meaning depends on where the
device is — a path, a socket, a display. The boundary is enforced by the **client**, not by lever:
lever stores one opaque document per user and cannot tell a machine-local value from any other, so
a client that pushes one has pushed it.
_Avoid_: **scope** — `devices.scope` is ADR 0005's credential permission and that ADR explicitly
rejected putting a settings taxonomy inside it; setting tier, setting class, sync class — each
implies a ranking, and there is none, only travels / does-not-travel. Note also that
`user` / `machine` / `machine-overridable`, cited in `docs/research/pairing-codes-device-login.md`
as VS Code's model, is not VS Code's scope set: `ConfigurationScope` has seven members and no
`user` (`user` is a `ConfigurationTarget`, a write destination).

**Scope** (`devices.scope`):
The permission dimension a device token carries, checked against what the route it names
requires. It is a closed `resource:action` string, not a list a client picks from, and a device
lever mints with an omitted scope holds the one default: `lever:device`, which `NOT NULL DEFAULT`
in 0005_devices_scope.sql pins. A route with no declared requirement answers 503 rather than
granting anything. The vocabulary has a SECOND issuable value, `lever:sync` (`auth.ScopeSync`),
which a minted pairing code can carry when its minter asks for one —
`docs/decisions/0014-pairing-code-scope-and-the-sync-routes-widened.md` (**ADR 0014**) records it —
and it changes what a route may REQUIRE rather than what a device holds: a device still carries
exactly one string, so the only routes that admit it are the three `/v1/sync*` keys, widened to
`{lever:device, lever:sync}` rather than narrowed to it.
_Avoid_: permission, role, capability, entitlement — and note that ADR 0001's Consequences
names VS Code's `user` / `machine` / `machine-overridable` model, which is a *setting* scope
deciding what syncs, not a credential permission; ADR 0005 is the vocabulary that shipped.

**Sync record**:
The unit total sync stores and exchanges: one opaque, sealed, server-unreadable payload with a
client-chosen id, a kind, and a server-assigned version. It is the generalisation of what
`user_settings` already is — one row, one blob, one validator — from *one document per user* to
*N documents per user*. The version is the server's to assign and never to interpret, and one
monotonic sequence per user stamps every write, so a version a client has seen is followed by no
predictable version: it is opaque, not a counter. ADR 0007 records the shape.
_Avoid_: **record** alone (ambiguous against `messages`, which are rows in a transcript); **row**
(it implies something lever queries into); **object** (it implies mutability).

**Vault key**:
The user-held key that seals every sync record, derived from the encryption password by
PBKDF2-HMAC-SHA256 in the client, and never sent anywhere. It is **not** a credential: it
authenticates nothing, unlocks nothing except ciphertext, and lever cannot check it.
_Avoid_: **password** (that is the *user's input*; the key is derived from it and is a different
thing with a different lifetime); **master key** (`LEVER_SETTINGS_MASTER_KEY` is an operator
secret on the server, and today's model has exactly one of them — the two must never blur);
**DEK** (that name is taken by ADR 0006's per-user *server-side* key, which this design replaces
rather than extends).

**Encryption password**:
The secret a human types, on a device or in a browser, to derive the vault key. It is the first
user-held secret in lever, and its existence is the direct consequence of the E2EE decision:
`CONTEXT.md`'s "There are no passwords anywhere" is hereby **amended, deliberately and with a
record**, rather than quietly contradicted. ADR 0007 is that record. Enrollment costs a password
entry on every new machine and buys no second device credential: the user types the password on
each device rather than a device holding a key of its own, because a second credential with its
own lifetime and revocation story is the exact conflation the **Device token** and **Human
session** entries above exist to prevent — which is why those two entries are unchanged by any of
this.
_Avoid_: **account password** (lever has none — OIDC is the account); **passphrase** (it implies
words; this is arbitrary); **recovery key** (a different thing — see **Recovery key** below).

**Snapshot**:
A named, immutable point-in-time capture of one machine's syncable state, identified by a
client-chosen id. It is the unit a restore names and the unit the website lists.
_Avoid_: **backup** (it implies a schedule and a rotation policy, neither of which v1 has);
**archive**; **export** (that is the act, not the thing).

**Recovery key**:
The wrapped vault key held server-side in `sync_vault_keys`, shown once at password-set time, so
a forgotten encryption password does not destroy the corpus. It buys a recovery path and nothing
more: the wrapped key is ciphertext the server cannot open but *can* deliver to a device that
authenticates, so it is **not** a zero-knowledge claim lever gets to make in full. It is also not
openable from its bytes alone — the per-user salt and the KDF's round count travel in the same row
(`kdf_salt`, and `kdf_version` beside `kdf_params`), and the **salt is not a secret**: it is stored
in the clear and returned to any of the user's own clients, because a value that is public by
design cannot be rotated without orphaning every key derived with it.
_Avoid_: **master key** (that is `LEVER_SETTINGS_MASTER_KEY`, an operator secret); **backup code**
(it implies a printed artifact and a rotation story lever has neither).

**Notification**:
One message lever sends to a human when a session has a question or has finished — `{"kind":…}`
and nothing else on the wire. The word names the THING, and four properties of it are part of the
definition rather than implementation detail, because each one is a decision a future card could
otherwise reverse by accident:

- **The recipient is resolved, never supplied.** It is the owning human's OIDC email of record on
  `users.email`, gated on `users.email_verified` — so a device cannot choose who is notified. The
  one route that takes an address in its request is the operator **probe**
  (`POST /v1/notifications/test`), and it is a different route on purpose rather than an
  inconsistency: probing SMTP is entitled to name an address, and merging the two would make the
  probe untestable without a provisioned human.

  **The anti-phishing half of this property is AMENDED and restated PER CHANNEL, deliberately and
  with a record rather than quietly contradicted** (the mechanism `CONTEXT.md`'s "There are no
  passwords anywhere" entry already established for the encryption password). It used to read "a
  body under lever's own `From:` cannot carry a device's words", and that clause is written against
  EMAIL: a **Slack or Discord webhook has no `From:`** at all, and a Pushover message has no sender
  lever controls. What survives is the invariant and it is stronger than the clause was — **the
  prose is fixed by `kind` and nothing a device sends reaches it**, on every channel — while the
  *mechanism* differs per channel and is no longer inherited from mail. Resolution stays
  server-side and keyed on the caller on all four channels, which is the half that makes the
  property true rather than the half that made it sound true.
- **A miss is a `204`, and it now means "nothing was queued".** No email value, an unverified one
  and no such user are ONE answer, and the two are indistinguishable on the wire by design —
  distinguishing them would tell a caller which humans have unverified addresses. This is the shape
  ADR 0008's provider cost lands in: authentik ≥ 2025.10 sends `email_verified=False` by default, so
  a deployment using only documented example settings sends nothing, silently, and that is a stated
  no-op rather than a broken deployment.

  **AMENDED WITH THE QUEUE, and the amendment is about the STATUS's meaning rather than its
  conditions.** A `204` used to mean "nothing was sent"; with `notification_queue` in place it means
  **"nothing was queued"** — the row was never written, so there is no delivery to wait for. A
  verified recipient now answers **`202`** (ADR 0009), and the two statuses are the delivery gate's
  only wire-level evidence. **THE FOUR-CAUSE COLLAPSE IS AN ENUMERATION DEFENCE AND IT SURVIVES
  INTACT**: "no enabled channel", "no address", "an unverified address" and "no such user" must
  never become four distinguishable answers, because a dead-letter row that could tell them apart
  would leak which humans have no address. The queue does not soften that — a parked row's class is
  a fixed vocabulary and never a per-human cause.
- **The prose is lever's.** The subject and body are chosen from two fixed pairs by `kind`, so a
  device's input reaches neither. There is no template and no interpolation anywhere on the path.

  **RESTATED, NOT WEAKENED, and the queue did not touch it.** The two pairs MOVED — out of
  `internal/server/handlers_notifications.go` and into `internal/notify` — `prose.go` today,
  after a split out of `channelconfig.go` that took the pairs with it — because the queued
  delivery path cannot reach an unexported function in another package, and duplicating two
  literals would be the drift the move exists to prevent. They
  are the same two fixed literals in the same switch, there is exactly ONE copy, and CONTEXT.md's
  claim about them is unchanged by the address. **A per-CHANNEL template would be the first
  `text/template` import in the tree** and it is not on the table: "different channels render
  differently" is already true and already handled by `Message.Kind`, and "different channels get
  different prose" would be a different property with a different threat model.
- **One honest submission, and the queue made it a DURABLE one.** What lever claims for the
  synchronous path is RFC 5321 §6.1's handoff — the relay accepted responsibility for the `DATA` —
  and not "delivered", not bounce visibility. What it claims for the queued path is narrower than
  "at-least-once" and is stated that way in ADR 0009: **at-least-once to the channel, with a
  duplicate window on a worker crash**, because none of the three webhook channels offers an
  idempotency key and the mitigation is the claim's lease rather than a rule.

  **AMENDED WITH QUEUE RECOVERY (ADR 0018), deliberately and with a record.** The queue now carries
  THREE counters with three separate jobs, because one counter could not serve all three: `attempts`
  is the monotonically increasing **claim/fence** counter that every outcome statement is fenced on
  (`status='sending' AND attempts=$n`); `send_attempts` is the **provider-send budget** — the only
  value used for provider budget checks and provider retry backoff; and `infra_attempts` is the
  durable **pre-send infrastructure** count that drives nonterminal infrastructure backoff. A
  confirmed pre-send address/resolver/lease/send-authorization failure is rescheduled with
  full-jitter infrastructure backoff and **never parks a row** — there is no infrastructure cap and
  no infrastructure dead-letter class. The pre-delivery cap check is `send_attempts >= max`, so the
  "attempt cap" means **provider sends, not claims**: a row claimed many times with `send_attempts`
  still zero has spent no provider budget and is delivered. A process crash between a successful
  send authorization (`MarkSendAttempted`) and the provider send conservatively consumes one send
  attempt — the unavoidable at-least-once window, recorded in ADR 0018. Existing rows start both
  new counters at zero (migration 0014), which can grant a fresh provider budget and can duplicate
  a prior ambiguous send, consistent with the at-least-once contract.

  **The last sentence of this property asserted, as a fact about the tree, that lever had no
  durable outbox and therefore no `202` to offer. IT IS HEREBY AMENDED, deliberately and with a
  record** — the same mechanism this entry used for "There are no passwords anywhere". The sentence
  was TRUE and the tree moved: `0009_notification_queue.sql` is the outbox, and RFC 9110 §15.3.3's
  own reservation is what now AUTHORISES the `202` rather than arguing against it, because the send
  is no longer inside the request. **WHAT IS STILL TRUE:** "not delivered, not bounce visibility" —
  a queue gives lever's own send outcomes, not the far side's, and a `202` is not evidence that
  anything was delivered.
_Avoid_: **alert** (it implies a threshold and an acknowledgement lever has neither); **push** (a
different transport, and the word carries an APNs/FCM connotation); **webhook** (this used to carry
the reason "lever does not call out to a URL a client registered", and **that reason is now
literally false and is REWRITTEN rather than deleted**: lever calls out to three webhook URLs —
Discord, Slack and Pushover — and the distinction that keeps it safe is the one the old sentence was
straining to state. Each of the three is now EITHER a **deployment-scoped credential in lever's own
environment** (ADR 0009) OR a **per-user credential sealed in `notification_credentials`** under the
same `LEVER_SETTINGS_MASTER_KEY` in the notification cipher domain (ADR 0016, which supersedes
ADR 0009's decision 5) — pinned to a host inside `internal/notify` so a URL cannot be re-pointed,
and **none of them is a URL a client registered** — a device still cannot choose a destination,
which is the property the word was standing in for); **email** as a synonym for the thing — email
is today's CHANNEL, and `Notifier` exists so the channel can change.

  **AMENDED WITH THE PER-USER CHANNELS, deliberately and with a record** (ADR 0016): a signed-in user
  can store a full credential for each of the three webhook channels — the Discord/Slack webhook URL,
  and the Pushover application token plus user key — sealed at rest in `notification_credentials`
  under the shared settings master key, in a notification-specific cipher domain that the settings
  cipher cannot open and vice versa. Queued delivery resolves the owning user's current preferences
  at delivery time, combines them with the deployment channels into ONE fan-out with any-success
  semantics, and skips a broken channel without failing the others. Every channel still requires the
  verified OIDC email; the synchronous fallback and the operator probe keep their deployment-scoped
  behaviour; dead letters stay operator-only; and `lever rewrap` rotates both credential classes in
  one pass. The website manages the credentials through a metadata-only view: no address, ciphertext,
  plaintext, token, URL or user key ever appears in a page, a redirect or a log line.

**Controller**:
A signed-in party driving a Session on another machine. Two kinds, and the distinction is
load-bearing rather than descriptive: a **human Controller** (a browser holding a **human
session**) and a **device Controller** (an Archimedes install holding a **device token**). Only
the first may answer a **Permission prompt** — R3, and the route that accepts an answer is `POST
/control/decisions` on the website, while this API's `POST /v1/control/decisions` exists to
refuse. The wire cannot tell the two kinds apart beyond which middleware authenticated the
request: `auth.Device` is `{ID, Name, Scope, UserID}` and carries nothing about who holds the
token (`internal/server/control_wire.go`, `internal/server/handlers_control_decisions_denied.go`).
_Avoid_: **peer**, **remote**, **operator** (OpenClaw's word for a human Controller, and it collides
with lever's *beyond-boundary* vocabulary), **client** (taken by Archimedes' `CONTEXT.md` for the
desktop app itself, and `client, node, agent, host, machine` are already banned for a **Device** in
the entry above — so the ban reaches this word from both sides, and a **Controller** is never one of
them). ADR 0012 (R3) is the record of why only a human Controller may answer.

**Target**:
The Archimedes install whose Session a Controller is driving. It is a **Device** in lever's sense
once paired, and the word *Target* names only its **role in a control session**, never its
credential: nothing about a device token, a pairing code or a revocation is implied by it, and a
Device that has never been driven is still a Device. The two entries above are unchanged by this
one, in the direction the **Device token** entry argues for — different lifetimes, different
revocation stories, different audiences — and a **Target** is the Device-role reading of that, not
a third kind of credential. Its liveness is the **Presence lease** below and nothing else.
_Avoid_: **host**, **machine**, **node**, **agent** (all four are banned for a device by the
**Device** entry above, which is the reason this word exists at all), **server** (ambiguous — lever
is also a server).

**Control session**:
The live connection between a **Controller** and a **Target**, carrying commands one way and
events the other. Its defining property is that it is **bounded in time by construction**: there
is no queued-command table behind it, because the capability ladder is available *only while
connected*. Authority **expires with the connection rather than being revoked from a store** — a
beat refreshes the **Presence lease**, a 30 s re-check carries the **authority**, and conflating
the two is how a revoked device would end up proving its own liveness forever (ADR 0012). It is
**neither a credential class nor a device**, and that is the collision this entry exists to
settle: `session` is banned for a **Device token** by the entry above and must not become a
synonym for one here, while **Device** and **Target** name the two ends and neither names the
connection between them. `docs/api-v1.md`'s Control section documents the seven `/v1/control`
routes it is made of.
_Avoid_: **tunnel**, **relay session**, **channel** (the last is what carries it — a server-sent
event stream — not what it is), **remote session** (reads as a session running remotely, which is
the opposite of the truth: the Session runs on the Target).

**Presence lease**:
lever's record that a **Target** is reachable, refreshed by heartbeat. **Reachable means "there is
recent evidence", never "proof of absence"** — a Target whose process died is indistinguishable
from one whose battery ran out until the lease expires, and that is not a defect to engineer away
but the honest shape of the fact. What makes it usable is that the window is BOUNDED AND STATED
rather than hoped for: 45 s by default (`LEVER_PRESENCE_TTL`, MQTT's 1.5× the 30 s beat), so one
missed beat survives and the second still evicts inside the window. It is an **in-memory** record
with no table behind it, and it carries a **Last Will** — three fixed words, `offline`, `busy`,
`shutdown` — so a Target declares, while it is still reachable, what its disappearance means. The
**WRITER RULE** is the reason the record cannot lie about anything else: a lease is written only
by the authenticated request that carries the beat, and `POST /v1/control/beat` declares no
device-id field at all, so the lease is keyed on the device holding the token rather than on an id
a caller supplies. A lease is a claim about the **future** — "this evidence stops being evidence
at this instant" — and never a record of the past.
_Avoid_: **online status**, **connected flag**, **last seen** (that is the *other* field, and
Tailscale splits the two for exactly this reason: `internal/presence` has no `connected` field and
writes no `last_seen_at`, and the **Last used** entry above already bans the phrase as an expiry
input), **heartbeat** (that is the mechanism that refreshes it, not the record).

**Decision**:
A **Controller**'s answer to a Permission prompt that was **raised on the Target**. The word is
deliberately narrow: a Controller sends *decisions*, and never anything that changes what the
Target would have asked about. On the wire it is a **closed enum of two members**, `allow` and
`reject`, with no third member, no free-text reason and **no `option_id`** — a key that would turn
the answer into a policy write with a decision's clothes on (`internal/server/control_wire.go`).
That is R1, and R1's structural half: the control vocabulary contains **no** operation that writes
a rule, edits Beyond-boundary policy, changes a Trusted Space flag or alters an allowlist. Not
"restricted" — **absent**, and the absence is checked rather than promised
(`TestControlVocabularyHasNoPolicyWriteField`). A **reject** and a **dropped connection are the
same answer** under R2, and neither is an approval: a Controller whose connection blinks after
answering has answered nothing and must answer again.
_Avoid_: **approval** (ambiguous between the prompt and the answer), **grant**, **permission** (the
Target's **Beyond-boundary policy** owns that word and a Controller must never reach it) — all three
names taken by `docs/research/remote-control-design.md`'s settled terminology, and ADR 0012 (R1, R2)
is the record of why the enum stops at two.
