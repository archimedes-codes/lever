# lever

lever is the Go control plane for the Archimedes family of tools: it pairs a device,
synchronises its settings, and notifies a human when a session has a question or
finishes. There are no passwords anywhere — a device proves itself with a token lever
minted.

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
requires. It is a closed `resource:action` string, not a list a client picks from, and every
device lever mints today holds the one default: `lever:device`, which `NOT NULL DEFAULT` in
0005_devices_scope.sql pins. A route with no declared requirement answers 503 rather than
granting anything.
_Avoid_: permission, role, capability, entitlement — and note that ADR 0001's Consequences
names VS Code's `user` / `machine` / `machine-overridable` model, which is a *setting* scope
deciding what syncs, not a credential permission; ADR 0005 is the vocabulary that shipped.
