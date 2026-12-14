---
status: accepted
date: 2026-12-15
amended: 0006-settings-sync.md
superseded-by:
---

# Settings-key rotation is an offline re-wrap over two master-key slots, and a leak is a disclosure

Rotating `LEVER_SETTINGS_MASTER_KEY` is an OFFLINE RE-WRAP — `cmd/lever rewrap` reads every
`user_settings` row with the OLD key, re-seals the plaintext under the NEW one, and writes it back at
a version bump — over TWO key slots, ACTIVE and PREVIOUS, with no per-row key version, no migration,
no lock and no online-on-read path; and a suspected leak of the key is a DISCLOSURE, not an
encryption problem rotation can undo: the response is notify, re-wrap, destroy, and the runbook at
`docs/runbooks/settings-key-compromise.md`. This record amends ADR 0006, which named the re-wrap and
the runbook as obligations owed and did not build them; both now exist, and this record is where the
corrected position on every superseded sentence lives.

**The card's done-when, answered here so a reader never has to open a Go file.** *How is a row
written under an old key still readable after rotation?* Because the key version never moves.
`keyVersion` is a process-level constant (`internal/settings/settings.go:169-171` — `New()`
hard-codes it), so both the old key's Service and the new key's Service sit at `keyVersion=1
formatVersion=1`, and a row sealed under the old key opens exactly as it did before: the version byte
in the blob and the AAD binding are identical under both keys, and what differs is only the
data-encryption key HKDF derives from the master key. The re-wrap exists precisely so rows do NOT
have to be opened under the old key after the swap — but the cipher layer makes them readable either
way, which is why no migration and no new column is involved. ADR 0006's "Correction two"
(`0006:290-304`) is the full statement of that argument.

## The two axes, and only one of them moves

There are two axes in this design and they are easy to conflate: the MASTER KEY (a 32-byte secret
the operator supplies, from which per-user DEKs are derived) and the KEY VERSION (a one-byte
constant bound into the AAD and written as the blob's first byte, marking which cipher-generation a
sealed document belongs to). ADR 0006's "Correction two" (`0006:290-304`) is entirely about the
VERSION axis: it establishes that the version is a process-level constant, not a per-row column,
because `Open` takes no key-version argument and a per-row version "would be exactly the downgrade
path the design refuses". **This record does not touch that argument.** It is about the MASTER KEY
axis, and its conclusion is the same shape: `New()` hard-codes `keyVersion`
(`settings.go:169-171`), so a new master key moves neither the version byte nor the format byte —
both keys measure at `keyVersion=1 formatVersion=1` — which is what makes an old-key row readable
under a new-key Service and what keeps this from being a migration. **No per-row key-version column,
no migration, no ADR reversal.** ADR 0006 stands, amended only by the Addendum it now carries.

## Decision 1 — offline re-wrap, not online-on-read

The re-wrap is a batch walk over the table, run by an operator, outside the request path. Three
structural reasons, any one of which would sink the alternative:

1. **There is no key signal in a row.** The vendor read paths this pattern depends on — Vault's
   `vault:vN:`, AWS's automatic version choice, Google's inferred key version — all dispatch on an
   id carried in the ciphertext. A lever row carries no key id and cannot grow one without the
   per-row version column the design refuses. So there is no way to tell which rows are stale
   except by walking them.
2. **The inference would be unsound anyway.** A failed `Open` collapses four causes into one
   `ErrUndecryptable`: wrong key, wrong key *version*, corrupted bytes, and a row sealed under a
   different format. A read path that "tries the current key first" cannot distinguish "stale row"
   from "damaged row", so on a damaged row it would silently re-seal garbage or hard-fail, and
   either way the operator gets no signal.
3. **A `GET` would become a version-bumping write.** An on-read re-wrap turns every read of a
   stale row into a write — a version bump, which invalidates every other device's `If-Match`, on
   the read path. The route contract would stop being a contract.

The industry record agrees by both building and refusing. Ductor — the closest published structural
analogue — publishes a key-management doc that describes its sweep as a manual operations runbook and
refuses to build it into the product. cryptbox (`reencryption-sweep.md`), autumn-harvest
(`codec_rotation.rs`) and Overslash all ship cursor-paged, skip-if-already-current sweeps run
offline, with a verification pass before the old key is retired. The cautionary case is
`pg_vault_tde` ≤ 1.7.1: its `pg_vault_tde_rotate_online()` "could leave rows encrypted under a key
that existed only in shared memory: some became unreadable at once, the rest at the next restart. A
single `SELECT` during the rotation was enough to lose the whole table at the restart". The version
that works takes `ShareRowExclusiveLock` on the heap — and **lever cannot take that lock**:
`store_settings.go`'s package-header comment refuses `FOR UPDATE` because "a lock taken across the
client's typing" would be held across a device's network latency, and that reason transfers
verbatim to a table-wide walk. Offline, unlocked, idempotent (a row already under the new key is `skipped`), and
re-runnable is the shape the evidence leaves.

## Decision 2 — two slots, not three states

The card asked for "current / previous / retired". The tree ships TWO named slots and refuses the
third:

- **ACTIVE** — the key new writes are sealed under. It is the configured
  `LEVER_SETTINGS_MASTER_KEY`, read once at boot.
- **PREVIOUS** — the key old rows are still sealed under, held for the duration of a re-wrap. For
  the tool it arrives as `-old-key` or `LEVER_SETTINGS_PREVIOUS_MASTER_KEY`; conceptually it is the
  key that *was* ACTIVE until the operator swaps it.

There is no "retired" slot, and the reason is that a retired key is not a state a model manages: a
key that is dropped and lost is the failure mode the key inventory documents
(`docs/key-inventory.md`), not a lifecycle state. Destroying the old key is a deliberate operator
act after `failed == 0` and the env swap, and the runbook says so.

The standard vocabulary supports exactly this decomposition. NIST SP 800-57 Pt.1 Rev.5 §7's
*Deactivated* state is "not used to apply cryptographic protection (e.g., encrypt) but, in some
cases, … used to process cryptographically protected information (e.g., decrypt)" — which is
precisely the PREVIOUS slot's job during a re-wrap. And Azure makes the overlap window a hard
requirement rather than an option: "**Both old and new key versions must remain enabled until
re-wrapping is complete**" (Microsoft Learn, key-rotation configuration). Both keys valid until the
re-wrap finishes is a rule this tree follows, stated in the runbook's step 7.

## Decision 3 — the re-wrap re-seals the plaintext and bumps the version exactly once

The tool opens each row with the old key, seals the PLAINTEXT under the new key, and writes it back
at a version bump — the same `WriteUserSettings` CAS a device push uses. The alternatives were
rejected on mechanism, not taste: re-sealing the STORED BYTES is impossible (they are AES-GCM
ciphertext, indistinguishable from noise), and re-canonicalising the plaintext inside the tool would
create a second canonicalisation point beside `SettingsService.Put`, which is the one place the
canonical-bytes rule lives. So the tool does what a device push does — open, seal, CAS — and
inherits its concurrency semantics wholesale rather than inventing any.

**The client cost, stated honestly.** A device holding the pre-re-wrap version as its `If-Match`
gets a **412** on its next push. Three properties of that 412 make it worse than the ordinary
conflict it is indistinguishable from: the error body has ONE field and no code, so a 412 caused by
a re-wrap is on the wire identical to a 412 caused by two devices editing; **the 412 arm logs
nothing at all**, so the server carries no record that a re-wrap invalidated it; and there is **no
server-side merge**, so the client's next move is a re-read and a re-push at the new version.

**The single highest-value unknown on this card** is named so nobody forgets it: the Archimedes
client is unbuilt (`tsk_bd76f5f9`). Whether a real device, on a 412, re-reads and re-applies its
pending edit, discards it, or — worst — treats the conflict as an "empty document" and overwrites
the server's copy is unknown until that client exists. The last behaviour would make a re-wrap
**silent data loss**, and no amount of server-side correctness protects against it. The client card
must be written against the re-wrap's 412 semantics explicitly.

## Decision 4 — a row neither key opens is reported, not overwritten

A row that the old key cannot open is counted in `failed` and left byte-untouched; the tool never
re-seals a document it could not read, and never overwrites a row it cannot fully verify. The
summary line reports it (`rewrap complete: cursor=<last cursor> rows=<n> moved=<n> skipped=<n>
conflicted=<n> failed=<n>`), exit is non-zero when `failed > 0`, and the operator re-runs — the
walk is idempotent because a row already under the new key is `skipped`. A row neither key opens is
corruption or foreign data, and the correct response to corruption is a report, not a destructive
"fix" that erases the evidence.

## The compromise, and what rotation does not fix

The full statement, in the order an incident needs it: **rotate to stop ongoing exposure; accept
that data already read is gone; treat the incident as a disclosure.**

ADR 0006's "rotate rather than delete" (`0006:344-347`) is a choice between two REMEDIES — deleting
the table would destroy data the operator may still need while doing nothing about the leak — and it
never said the leak is reversible. It is not. Ciphertext read under a stolen key is plaintext in the
thief's hands, and no rotation recalls it. ADR 0007 `:487-488` already carries the correct rule for
the E2EE case ("changing a password does **not** protect data created after it"); the same rule
applies here, and lever must never be described as offering protection it cannot deliver.

**The forgery primitive, recorded with its evidence class.** A master key plus a `pg_dump` is
sufficient to produce a validly-sealed document for **any** `user_id`: every AAD field (user id,
key version, format version) is attacker-forgeable once the key is known, so the attacker can seal
a chosen document for a chosen user and push it as that user's settings. This is **reasoned from
`Seal`'s signature and confirmed at the cipher level, not verified through a real HTTP round-trip**
— no test in the tree performs the forgery end to end, and the runbook does not claim one does.

**What a key leak alone does NOT buy.** Device impersonation is not among them: the device token
and session hashes stored in `devices` and `sessions` are SHA-256 digests, not derivations from the
settings master key, so a leaked settings key yields no device credential and no session.

## The honest limit this record does not remove

An env key on the lever host is OWASP's Cryptographic Storage Cheat Sheet case verbatim: "where the
KEK and DEK cannot be stored separately, there is limited value to this approach, as an attacker is
likely to be able to obtain both of the keys at the same time." Rotation, the re-wrap and the
runbook do not move that limit.

It follows that a KMS **moves the KEK off the host — it does NOT move the DEK (the per-user keys are
still derived and used on the lever host), and it does NOT fix process compromise**. That corrects
ADR 0006 `:256`'s verdict on "A real KMS or Vault", which called it "the only option that moves the
process-compromise boundary": the process-compromise boundary is moved only by taking the KEK away
from the process, and a KMS-backed derivation still hands the process the material it needs at boot
(or worse). The KMS row's verdict stays `DEFERRED, named` and the direct-dependency count stays at
four; this record corrects the reason, not the verdict.

## Corrections to what this record found false

The tree was carrying three load-bearing claims that are not true. The audit rule governs how they
are handled: "The ones that did not [hold] are recorded here rather than fixed silently, because a
card that quietly repairs a stale claim hides that the claim was ever stale"
(`0007-total-sync-e2ee.md:753-755`). Each claim below is quoted, measured, and landed in every
carrier the research enumerated — **seven non-research files for claim 0, eight files for claim a
(two of them inside `docs/research/`, not edited), three for claim b.**

### Claim 0 — "there is no re-wrap tool and no recovery path"

False from commit `ca1d516` onward: `cmd/lever rewrap` exists, with `-old-key`
(`LEVER_SETTINGS_PREVIOUS_MASTER_KEY`), `-new-key`
(`LEVER_SETTINGS_REWRAP_NEW_KEY`, defaulting to the configured master key when absent), `-limit`
(500), `-cursor`, `-dry-run`, a `rewrap complete: …` summary on stdout, and a non-zero exit when
`failed > 0`. Corrected in seven files, counted by enumeration:
`README.md` (the `LEVER_SETTINGS_MASTER_KEY` env-table row — the tool's own two
variables get NO env-table row and no `.env.example` entry, deliberately, per
`docs/key-inventory.md`'s "NOT boot variables" section), `.env.example`,
`internal/config/config.go` (the `SettingsMasterKey` field doc), `ARCHITECTURE.md` (the CLOSED seam
marker), `internal/settings/settings.go` (the package doc's "KEY VERSION AND ROTATION"
paragraph),
`docs/decisions/0006-settings-sync.md:424` (via the Addendum — its body is never edited in place),
and `lever.service` (the header comment). Seven FILES, but the carriers are more
than seven places: `settings.go` alone carries two hunks in that correction —
the CANNOT clause's `systemctl show` fix (claim (a)'s carrier, counted under
claim (a) below) and the "KEY VERSION AND ROTATION" paragraph quoted here — so
this count names FILES, not carriers, which is the distinction
`docs/key-inventory.md`'s registration-points paragraph warns about.

**The corrected sentence keeps the half that is still true.** There is still **no recovery path** and
the loss is still permanent — losing the key loses every document — and what exists now is a
**rotation path**, which works only if it is run. Changing the key without `lever rewrap` first is
a data-loss event, not a rotation.

**And this section carries the five carve-outs by name**, which is the discharge of the claim-0
correction rather than an apology for it. Five sentences in the tree still say the re-wrap does not
exist, and none of them is edited — each with its reason, and each with the instruction that a
reader who finds it must read **this ADR for the corrected position**:

1. `internal/store/migrations/0006_settings_sync.sql:163-167` — "…because there is no down
   migration and **no re-wrap path**". **A SHIPPED MIGRATION, which no card edits**: `Down` returns
   `DownUnsupported` (`internal/store/migrations/runner.go:36-55`), so a migration is immutable by
   construction. The sentence is about *that migration's own* down path — a scope lockout is
   repairable by the next migration and an unreadable corpus is not — and it stays true in the
   sense it was written. (The marker-stripping sweep in the corrections checklist cannot see it
   either: it strips `//` and `#`, not SQL's `--`, which is a second reason to carve it out rather
   than "fix" it.)
2. `docs/decisions/0006-settings-sync.md:332-333` — "**The inventory itself is a FUTURE CARD, not
   an artefact that exists today**: there is no inventory file in this tree, no key-state ledger and
   no runbook".
3. `docs/decisions/0006-settings-sync.md:340` — "**A re-wrap path — named, and not built.**"
4. `docs/decisions/0006-settings-sync.md:343` — "The tool is a later card."
5. `docs/decisions/0006-settings-sync.md:424` — "**key rotation and the re-wrap tool** (possible
   here, unbuilt)".

2 to 5 share one reason, and it is not the migration's: they are the body of an **ACCEPTED ADR**,
and an accepted ADR's body is corrected through its Addendum, never rewritten in place. So `0006`
gains its `amended:` front-matter key and an `## Addendum — 2026-12-15` section and nothing else;
this section is where the corrected position for all four is recorded, as is the correction of the
other claims that live in `0006`'s body (`:101`'s `24x`, the `systemctl show` clause at `:190-192`
and `:351-353`, and the `24x`/`~32×` glyph note — all quoted and superseded in the Addendum).

**One line, because it is the whole point: a reader of
`internal/store/migrations/0006_settings_sync.sql:165`, or of `0006:332/340/343/424`, must read
ADR 0010 for the corrected position.** The tree therefore ends with two readings of those five
sentences — the shipped one and the corrected one — and this ADR is where the second is recorded,
which is exactly what `0007:753-755` asks for.

### Claim (a) — `systemctl show` does NOT print `EnvironmentFile` contents

The tree asserted, in nine occurrences across eight files (six of them outside `docs/research/`;
the card's own research said "six places across four files", which is wrong in both numbers), that
`systemctl show lever` prints the EnvironmentFile's contents. **Measured on systemd 262 (Fedora 45,
PID 1 = systemd)** with a throwaway user unit carrying a real secret in its `EnvironmentFile`:
`systemctl show` printed `EnvironmentFiles=/tmp/envtest/env.txt (ignore_errors=no)` and **the file's
value was absent**. The contrast that makes it decisive: a value set INLINE **is** printed —
`Environment=INLINE_SECRET=inline-visible-7q1z`. The distinction is `Environment=` (inline, printed,
and per systemd.exec(5) "environment variables set for a unit are exposed to unprivileged clients
via D-Bus IPC") versus `EnvironmentFile=` (a path, not printed). The tree had generalised a true
statement about `Environment=` to `EnvironmentFile=`, and the generalisation is false.

Corrected in the six non-research carriers — `lever.service`, `README.md`, `docs/api-v1.md`,
`internal/settings/settings.go`, `.env.example`, and `0006`'s two body locations via its Addendum.
**Recorded and NOT edited:** `docs/research/settings-sync-design.md:200-202` and
`docs/research/settings-sync-schema-contract-and-secrets.md:474-476`. The reason is a rule this card
ADOPTS as a decision: research files are a record of what was measured, and later cards do not edit
them. (`0006:9-12` is cited accurately here: it is a disclaimer about ADR 0006's OWN method — that
this ADR did not edit the two research files it was planned from — which is not a tree-wide rule;
the tree-wide rule is being adopted HERE.)

Three things the correction does NOT say, each because the obvious correction would break a correct
sentence:

- **The 0640 advice stays.** A `0644` env file is world-readable by every local user — a real
  exposure that the `systemctl show` claim was wrongly justifying. What is wrong is the stated
  *mechanism*, and the wrong mechanism points at the wrong fix.
- **`lever.service`'s `/proc/<pid>/environ` parenthetical is correct and stays standing.** "This is
  not about /proc/<pid>/environ — that is mode 0400 owned by the process's uid, so the env file's
  mode does not change what is readable through that path" — every clause is right, and its
  conclusion (the file's mode does not protect against `/proc`) is the opposite of a dismissal. The
  exposure that actually matters on a systemd host is **anyone who can become the `lever` user or
  root** — through `/proc/<pid>/environ` (mode `0400`, owner-only) or `ps eww` — and the env file's
  mode is irrelevant to that. The two corrections COMPOSE: keep 0640 for the file, correct the
  `systemctl show` mechanism, and leave the parenthetical as the sentence that already told the
  truth.
- **No universality is claimed.** The measurement was on systemd 262. The claim may have been true
  on an older systemd, for a different property name, or simply never tested — there is no in-tree
  measurement, no version pin and no test. Re-measure on the actual lever host before a runbook
  repeats it.

The modern answer the tree does not take is systemd credentials — `LoadCredential=` /
`LoadCredentialEncrypted=` — which deliver the secret as a file descriptor under a path rather than
through the unit's environment. Marked **NOT TAKEN HERE**: it is a deployment change, and this card
owns no deployment.

### Claim (b) — "256 KiB is 24x the ~2 kB TOAST crossover"

False by roughly a factor of five, and the corrected figure depends on the denominator, so BOTH
are named rather than one being nominated as *the* answer: `262144 / 2032 ≈ 129`, where 2032 is the
exact `heaptoast.h` figure the tree itself records at `docs/research/total-sync-design.md:75`, and
`262144 / 2048 = 128`, the rounded denominator the `~2 kB` invites. **No pair of numbers in the tree
yields 24 on either spelling.** What is being corrected is the multiplier, not the measurement: the
`~2 kB` crossover is defensible and independently measured; the `24x` is a ratio behind which there
is no computation. Corrected in all three carriers — `internal/server/handlers_settings.go`,
`docs/decisions/0006-settings-sync.md:101` (via the Addendum, quoting the original), and
`docs/api-v1.md`.

A glyph note carried along: `internal/server/handlers_sync.go` and `docs/api-v1.md` write the sync
bound's ratio as `~32×` (multiplication sign) while the three `24x` occurrences use a letter `x`.
The corrected text keeps the multiplication sign for ratios it computes and no longer mixes the two
spellings within one sentence.

The same pass drops the two false cross-references claim (b)'s neighbourhood exposed:
`internal/server/handlers_sync.go` said its bound's derivation was "the way maxSettingsBytes derives
its own", and `docs/api-v1.md` said "the derivation is the one `maxSettingsBytes` gives for its
own" — both false, because `maxSettingsBytes` gives a bare ratio with no derivation. The cheaper
repair, and the one taken here, is to drop the two claims that point at the derivation rather than
to manufacture one for `maxSettingsBytes`; the sync bound's own arithmetic (129,491 bytes measured
→ ~172 kB sealed → ~230 kB base64 → 4 MiB is ~32× the largest measured sealed wire form) stands on
its own and is written out fully where it lives.

## Consequences

- `cmd/lever rewrap` is the rotation path; it exists, is documented, and its counters (`moved`,
  `skipped`, `conflicted`, `failed`, and `would-move` under `-dry-run` only) are the operator's
  signal. Exit is non-zero when `failed > 0`; a non-zero exit with `moved > 0` is safe to re-run.
- A key change without the re-wrap is a data-loss event. `.env.example`, `lever.service`,
  `internal/config/config.go` and the runbook all now say so in the same terms.
- The at-rest guarantee's CAN sentence is untouched; its CANNOT sentence's false mechanism clause
  is corrected in `internal/settings/settings.go` and superseded through `0006`'s Addendum, so the
  two mirrored copies of the guarantee agree on what the tree says.
- The Archimedes client card (`tsk_bd76f5f9`, unbuilt) inherits a hard requirement: a 412 after a
  re-wrap must not be treated as an empty document.
- **Out of scope, named so it is not read as covered here:** online re-wrap (Decision 1's three
  structural reasons stand against it); a per-row key version (ADR 0006's Correction two, untouched
  by this record); a KMS or Vault (verdict stays `DEFERRED, named`, dependency count stays four,
  and the `:256` reason above is corrected but the verdict is not); and the Archimedes client's 412
  behaviour, which is unknown until that client is built.