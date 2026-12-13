---
status: current
last-verified: 2026-12-13
task: card #20 (pin the token hash's parity) and card #23 item 10 (split auth/pairing.go)
---

# The token hash's parity: what is pinned, what is not, and why the pin takes this shape

Two subjects landed in one commit because they land in the same two files:

- **Part A** splits `internal/auth/pairing.go`, which card #23 item 10 required and which
  card #27 deliberately deferred ("a second split is a design decision, not something to
  improvise mid-feature"). This is that card.
- **Part B** pins the duplicated token hash across the `internal/store` / `internal/auth`
  boundary, which card #20 required and which card #20 left open as "pick one on the board".

Part B is recorded here so the next reader does not re-derive it. Part A's outcome is
recorded at the end, so card #23 item 10 can be closed with a citation rather than a
promise.

---

## 1. The invariant

> The plaintext token the store returns from a claim must hash, under `auth.HashToken`,
> to exactly the value the store wrote into `devices.token_hash`.

If that breaks, the failure mode is severe and unrepairable by migration: the store writes
`sha256(sha256(token))` while handing the client `token`, so every device ever issued fails
`DeviceScopeByTokenHash` forever. There is no "re-hash the old rows" migration, because the
plaintext is gone — that is the point of storing only a hash.

`internal/store/store_pairing.go`'s file header states this as "THE ONE INVARIANT THIS FILE
MUST NOT BREAK, because nothing else in the tree can catch its violation".

## 2. Why the duplication is forced, not lazy

`internal/store/store_pairing.go`'s `hashToken` and `internal/auth`'s exported `HashToken`
are byte-identical bodies:

```go
sum := sha256.Sum256([]byte(s))
return hex.EncodeToString(sum[:])
```

…under different names, in packages that may not import each other. The file header says
why, and the reason is structural rather than accidental:

> The duplication of `auth.HashToken` is FORCED, not lazy: `internal/store` must not import
> `internal/auth`, and the claim's SQL puts `token_hash` inside the transaction, so the hash
> has to be computed here.

Two independent forces, either of which is sufficient:

1. **The dependency rule.** `store` may not import `auth`. Quoted from the same file header:
   "*PG satisfies auth.PairingStore STRUCTURALLY. There is no import of `internal/auth` here
   and must never be one: auth's surface is net/http, crypto and encoding, and dragging it
   into the persistence layer would invert the dependency rule in ARCHITECTURE.md.*"
   `go list -deps ./internal/store` contains no `internal/auth`, and `go list -deps
   ./internal/auth` contains no `internal/store`. Neither direction is allowed.
2. **The transaction shape.** The claim's SQL computes `token_hash` *inside* the transaction
   that mints the token and inserts the device row. The hash is needed at that point by the
   package that owns the SQL. Deferring it to the caller would mean either returning the
   plaintext and hashing outside the transaction, or widening the store's signature to accept
   a hash of a token it has not yet minted.

So there are two implementations of one algorithm, and there will stay two.

## 3. Why option 1 was rejected

Card #20 offered two ways out.

- **Option 1 — invert the dependency so one package owns the hash.** E.g. have `store` import
  `auth.HashToken`, or move the hash into a third package both import. The first inverts a
  boundary the pairing card settled deliberately: `auth`'s whole surface is `net/http`,
  `crypto` and `encoding`, and the structural-satisfaction property depends on `auth` never
  becoming a dependency of the persistence layer. The pairing card also pins `PairingStore`'s
  two-string return shapes precisely so that neither side names a type from the other. Option 1
  would reopen that for a two-line function body. **Rejected.**
- **Option 2 — pin the pass-through with a shared published vector.** Chosen. It costs no
  dependency edge and no signature change.

**This plan picks option 2.**

## 4. What the three pre-existing pins already covered

They existed before this change; none of them is duplicated or replaced here.

| Pin | Package | What it covers | What it cannot see |
|---|---|---|---|
| `TestClaimPairingCodeReturnsTheTokenAndConsumesTheCode` | `internal/auth` (`pairing_service_test.go`) | The **service's** pass-through: the token the service returns is byte-identical to the fake store's minted one, and the fake's `devices` key is `HashToken(token)`. | The real store's `hashToken`. The fake is in `auth`, so it uses `auth`'s hash. |
| `TestHashShapeIsSHA256Hex` | `internal/store` (`store_pairing_test.go`) | The store's local `hashToken` against published SHA-256 vectors for fixed inputs. | `auth.HashToken` — `store` may not import it. |
| `TestStoredTokenHashIsSHA256HexOfTheReturnedToken` | `internal/store`, `//go:build integration` | The stored `devices.token_hash` against a **real database**: 64-char lowercase hex, consistent with the lookup path. | Whether that value equals what `auth.HashToken` would produce for the same input. |

**What was missing is the link between them.** Each half is pinned; nothing asserted that the
two halves agree.

## 5. Why the pin is a shared literal and not a direct comparison

The honest shape is forced by the dependency rule, and it is worth stating why no better test
exists:

- A test in `package auth` may not import `internal/store`, so it cannot reach the store's
  **private** `hashToken`.
- A test in `package store` may not import `internal/auth`, so it cannot reach `auth.HashToken`.

Neither package can import the other, by the tree's own dependency rule. So a test that
literally computes `hashToken(x)` and compares it to `auth.HashToken(x)` cannot be written
anywhere in the tree without breaking the rule it would be testing compliance with.

What *can* be done is a **shared published vector**: one input, one digest literal, computed
by a tool outside both packages, asserted by both test files. The expectation is a constant
neither implementation computes, so:

- if either implementation changes algorithm, the test on that side goes red;
- the two tests cannot drift apart, because the expectation is not derived from either side;
- the pin is not circular — it would go red if `store_pairing.go`'s local hash diverged from
  `auth.HashToken`'s, because both are held to the same external constant.

### The vector

```
$ printf '%s' 'lever_dev_ParityVector00000000000000000000000000000000000000' | sha256sum
b3bf065e16ad58d2d16f93d90c30a97810adfb2ba578489e62a7bf69d7ec9780  -
```

The `printf` matters: a trailing newline changes the digest, and a test that hashed a
newline-terminated string would fail for the wrong reason.

The input is token-shaped on purpose — the claim hashes a `lever_dev_`-prefixed string, so
pinning the algorithm on a string that looks like one is the point. It is asserted by
`TestHashToken` in `internal/auth/pairing_test.go` and by `TestHashShapeIsSHA256Hex` in
`internal/store/store_pairing_test.go`, and both files' doc comments name the file on the
other side so a reader editing one finds the other.

### The mutation check

A pin nobody has seen fail is a guess, so both sides were mutated and observed red.

`auth.HashToken`'s body was temporarily changed to hash twice (SHA-256 over the hex encoding
of the SHA-256 of the input), and `TestHashToken` went red on **all four** subtests including
`TestHashToken/shared_parity_vector`, which reported
`HashToken("lever_dev_ParityVector…") = b726eb5e…, want b3bf065e…`. The change was reverted.

The same mutation applied to the store's `hashToken` fails
`TestHashShapeIsSHA256Hex/lever_dev_ParityVector…` with **the same wrong digest,
`b726eb5e…`**, against the same expected literal. Two independently-written implementations
producing a byte-identical wrong answer under the same mutation is direct evidence that they
were computing the same algorithm before it was broken — which is precisely the equivalence
the shared vector exists to protect.

## 6. What remains UNPROVEN after this

Stated plainly, because the pin is narrower than it first looks.

**No test anywhere can prove `hashToken(x) == auth.HashToken(x)` for a randomly minted
token.** A minted token is random, so no test can hold its digest: there is no literal to
assert against, and a test that computed the expected value with the implementation under
test would be the circular test card #20 warns about.

So the pin is on the **ALGORITHM**, not on the minting path. It proves the two functions agree
on fixed inputs — which, since both are plain SHA-256 lowercase hex, is the whole of what they
do — and it does not prove anything about how a token is minted, returned or threaded through
the claim.

**The integration test is what covers a minted token against a real database**:
`TestStoredTokenHashIsSHA256HexOfTheReturnedToken` asserts the stored value's shape and its
consistency with the lookup path against a live Postgres. It is `//go:build integration` and
skips without `LEVER_DATABASE_URL`, so it does not run in plain `go test ./...`.

### Card #20's Done-when, updated honestly

> a test fails if either side starts hashing twice, and the test is not circular — it would go
> red if `store_pairing.go`'s local hash diverged from `auth.HashToken`.

**Satisfied, in the strongest form the dependency rule permits.** Both sides are asserted
against one shared external constant, so either side diverging fails its own test, and no
expectation is derived from the implementation it checks. The claim goes no further than
algorithmic parity: proving parity on a *randomly minted* token is not expressible in the
tree, for the reason in §6, and the integration test covers the minted path against a real
database instead.

---

## 7. Part A — the split's outcome (card #23 item 10)

`internal/auth/pairing.go` had been carried over AGENTS.md's 600-line tripwire by three runs
(it reached 574, then 592, then 649 lines). AGENTS.md says "a file you are about to grow past
~600 lines is split in the same commit that grows it". This commit is that split.

**The seam** is the one `internal/store` already uses — `store.go` (the interface) plus
`store_pairing.go`, `store_devices.go`, `store_users.go` — and the one `scope.go` was the
second worked example of: depend on the method, not the type. `pairing.go` held two subjects:
the credential primitives, and the `PairingService` orchestrator over `PairingStore`.

**What moved**, into the new `internal/auth/service.go`, located by symbol and not by line:

- `PairingService` and its doc comment
- `NewPairingService`
- `sanitizeDeviceName`
- `PairingService.MintPairingCode`
- `PairingService.ClaimPairingCode`
- `PairingService.RevokeDevice`
- `PairingService.VerifyDeviceToken`

**What deliberately did NOT move:**

- **`PairingStore` stays in `pairing.go`.** It is the seam the persistence layer satisfies
  structurally, and it belongs beside `TokenVerifier` and the sentinel errors it wraps: those
  three are one subject, the boundary's vocabulary. Moving the interface to `service.go` would
  split that vocabulary across two files, which is the accumulation this split exists to undo.
- **`VerifyDeviceTokenWithScope` stays in `scope.go`.** It landed with the device-token scope
  work and already has its own file; moving it would undo a split this change is not asking to
  revisit. `VerifyDeviceToken` delegating to it is fine inside one package.

**Nothing was renamed.** A move inside one package is not a rename: `HashToken`,
`PairingService`, `NewPairingService`, `PairingStore`, `TokenVerifier`, `Device`,
`DeviceFrom`, every `Err*` sentinel, `NewDeviceToken`, `NewPairingCode`,
`MaxDeviceNameLength`, `PairingCodeTTL`, `TokenPrefix`, `PairingCodePrefix` and
`ScopeResolver` all keep their names, and `go doc ./internal/auth` lists the same exported
names before and after. **No caller outside `internal/auth` changed at all** — that is the
property that made this a safe move to review. `internal/server`, `cmd/lever`,
`README.md`, `.env.example`, `ARCHITECTURE.md` and the rest of `docs/` are untouched by it.
(Scope note, added by a later pass: the claim above is true of THE SPLIT COMMIT and
only of it — `a64da85`'s only non-`internal/auth/` file is this research doc, and the
commit body's own "apart from the one new research doc" says the same. It was never a
claim about the branch the commit sits on: this same branch's own docs pass — the `/64`
canonicalisation cards and the review fixes — went on to edit `README.md`,
`.env.example` and `ARCHITECTURE.md` after it. Read it as "the split commit touched no
file outside `internal/auth/`", which is what it meant.)

**Imports:** `service.go` declares `context`, `errors`, `fmt`, `log/slog`, `strings`,
`unicode`, `unicode/utf8` and `time`. `pairing.go` lost exactly `log/slog`, `unicode` and
`unicode/utf8` — the three that only the moved code used — and the compiler confirmed nothing
else went, since an unused or missing import is a build error.

**"A split file gets a split test file" is NOT satisfied today, and this
document used to claim otherwise.** The honest position: the production split has no
test-side counterpart. `internal/auth/pairing_test.go` holds eleven tests, and they
cover TWO subjects — the primitives (`TestHashToken`, `TestHashTokenIsStableAndDistinct`,
`TestConstantTimeEqual`, `TestNewDeviceTokenIsUnpredictable`,
`TestNewPairingCodeIsUnpredictable`, `TestDeviceFromOnEmptyContext`,
`TestDeviceRedactsNothingButCarriesNoSecret`,
`TestErrNotImplementedMessagePointsAtTheCard`) and the `RequireDeviceToken` middleware
(`TestRequireDeviceToken`, `TestRequireDeviceTokenPassesRawTokenToVerifier`,
`TestRequireDeviceTokenDoesNotLeakTheTokenIntoResponse`). Both subjects stayed in
`pairing.go` through the split, so the mirror was already imperfect before any file was
created — and an earlier version of this paragraph argued the rule was "satisfied
vacuously", which does not hold: AGENTS.md's own escape hatch is "under 600 is not
correct", a warning about length, not a licence for a length to excuse a mismatch. The
service's tests live in their own files — `pairing_service_test.go`,
`pairing_service_mint_test.go`, over `pairing_fake_store_test.go` — and no test moved
in the split; whether a `service_test.go` mirror gets created is knowingly deferred to
the consolidation card. That is a deferral with a name on it, not a satisfied rule.

**Resulting line counts** live in the commit body rather than in any source comment or durable
doc: card #23 item 10 warns explicitly against writing a line number into a comment for this
file, because the earlier split removed four of them and one went stale within the hour. Every
comment added here cites symbols, never line numbers, and this document does too. Both files
land under the 600-line breakpoint with room, so no further split is needed — which is the
claim that has to survive, and it survives without a number attached to it.
