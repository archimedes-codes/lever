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

**Device**:
An Archimedes installation that has paired with this lever. It authenticates with a
bearer device token and can be revoked.
_Avoid_: client, node, agent, host, machine.

**Device token**:
The long-lived opaque bearer credential a device presents on later API calls. Only its
SHA-256 hash is stored, so it is shown once at claim time and can never be re-displayed.
_Avoid_: access token, API key, session.