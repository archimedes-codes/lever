---
status: accepted
date: 2026-12-06
superseded-by:
---

# lever has a users table; identity is federated, not password-based

Lever's pairing card needs to know *whose* settings a paired device will sync, so it adds a
`users` table and makes `devices.user_id` a foreign key from day one. Users do not sign up
to lever and do not have passwords: identity is federated (OIDC) and provisioned by the
website, which is a separate product from this backend. A pairing code is minted **for** a
user, and claiming it binds a device to that user.

Lever stays a no-password service. This decision is about *ownership*, not authentication:
the device token remains the only credential lever itself verifies, and the `users` row
exists so settings sync has a subject to attach to.

## Considered options

- **Single-operator, recorded as an explicit decision, no schema change.** The research found
  no precedent supporting "a users table is required now" for a no-password control plane:
  Grafana's tenant dimension was later *proposed for removal* as too expensive
  ([grafana#24588](https://github.com/grafana/grafana/issues/24588)), n8n's identity-column
  migration was still breaking upgrades years later
  ([n8n#20697](https://github.com/n8n-io/n8n/issues/20697)), and Actual Budget — lever's
  closest analogue — externalised identity to OIDC rather than building a table. Rejected
  because lever's product shape is a hosted webpage with an API, not a single-operator
  self-host, so the "one human" premise the research was arguing about does not hold.
- **An `owner`/`tenant` column with no `users` table.** Rejected: a column whose only legal
  value is one constant, on a table that will hold many rows, is a backfill decision deferred
  rather than avoided.
- **Passwords, or a signup form in lever.** Rejected: contradicts the settled decision from
  the scaffold card ("device pairing token, not email+password — no password storage").

## Consequences

- Adding the column later is the expensive direction. Research found the failure mode is not
  the `ALTER` — that is cheap and two-phase-able — but re-auditing every query for a tenant
  predicate, with silent cross-tenant reads as the observed failure.
- `0001_init.sql` is pinned by `internal/store/migrations/migrations_test.go` and must not be
  widened, so `users` and the `devices.user_id` FK land in `0002`, and `pairing_codes` needs
  its own `user_id` column so the claim can copy the owner onto the device.
- The website, OIDC and signup are **out of scope** for the pairing card. Until they exist,
  nothing populates `users`, so `POST /v1/pairing/code` stays a 501 seam rather than gaining
  an unauthenticated mint path.
- Settings sync (card `tsk_e40c702d`) can now hang off `devices.user_id`. Per VS Code's model,
  per-device *scope* (`user` / `machine` / `machine-overridable`) is a separate dimension that
  still needs deciding — and unlike an owner column, it is a pure additive `ALTER`.