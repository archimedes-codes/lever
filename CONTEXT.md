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
_Avoid_: redeem, exchange, authorise, sign in.

**Client address**:
The network address lever believes a request came from, and therefore the key an abuse
control is partitioned on. It is the address a *trusted* proxy resolved, not merely an
address a client asserted: when no trusted hop is configured it is the TCP peer.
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
_Avoid_: access token, API key, session.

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