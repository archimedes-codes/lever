---
status: current
last-verified: 2026-12-23
verified-by: code and web research — 3 independent angles plus direct source verification, 2026-12-23
task: tsk_b727e78e-f3c7-42d6-9f65-7f5f6821d2a9
---

# Browser-side vault unlock and recovery

**Settled question:** How should a signed-in browser obtain and hold the random vault key needed to open a device-enrolled corpus, and what would genuine forgotten-password recovery require?

**Evidence baseline:** lever `main@8b7c3d88c53897eaa0f8d271a2ac868aa302846e`; Archimedes `4bf4042576b9e690199d8d4fdbb94de82fd4bf23`. The working tree also contains a staged, unrelated `docs/research/consolidation-deferred-fixes-2026-12-23.md`; this report did not modify it.

## Executive summary

The card's two principal absence claims are current: `internal/web/static/sync.js` contains **zero** occurrences of `wrapped_key`, and neither the API GET response nor the browser store read returns the wrap. The shipped browser derives a password key and immediately tries to decrypt records with it; it cannot unwrap the random `WK` that devices now seal records with.

**Recommended approach for ordinary browser unlock:** after card #37 defines delivery, fetch the wrapped key and its KDF metadata through an explicit **human-session, same-origin** browser route; derive a temporary PBKDF2 wrapping key; authenticate and unwrap `WK` using the vault AAD; import the resulting 32-byte key as a **non-extractable AES-GCM `CryptoKey` with only the `decrypt` usage**; and retain that key only in current-document memory. Clear password input promptly and require it again after reload, navigation, or Lock. Do not put raw key material, the password, or a password in browser storage.

**This approach does not recover a forgotten password.** The existing `wrapped_key` is encrypted under a key derived from that same password. Fetching it supplies ciphertext, not an independent recovery secret. The card's second done-when condition therefore remains unmet unless the design separately adds a high-entropy recovery credential/wrapped copy, an unlocked-device handoff, or another explicit recovery trust model. Those options change the security and UX contract and are not settled by this report.

There are also three corrections to the surrounding material that a later plan must not inherit:

1. The existing `GET /v1/sync/vault` is behind **device-token** authentication, not a human session. Card #37's device route cannot simply be called by `sync.js` with the browser's session cookie.
2. The wrap and records share an AAD layout, and the device implementation uses the same `WK` as the wrap plaintext and record-encryption key. Browser interoperability must preserve the actual key roles and AAD unless a separately approved format migration says otherwise.
3. Random `WK` does not prevent offline password guessing. The wrapped blob plus its salt, parameters, user ID, and known AAD provides an offline candidate-password test through AES-GCM authentication.

## Findings

### 1. The browser derives the wrong key for device-enrolled records

**Verified.** `deriveVaultKey()` derives 256 bits with PBKDF2-HMAC-SHA-256 and imports them as a non-extractable AES-GCM key with only `decrypt` (`internal/web/static/sync.js:168-197`). `unlock()` assigns that derived key directly to `state.key` (`internal/web/static/sync.js:395-418`). `openRecords()` fetches ciphertext from the human-session `/sync/export` route and passes `state.key` to `openRecord()` (`internal/web/static/sync.js:445-467,521-525`).

The device path instead generates a fresh random 32-byte `WK` (`archimedes/src-tauri/src/lever/crypto.rs:292-321`; accepted specification at `archimedes/docs/decisions/0149-the-lever-vault-wrap-seals-a-random-key-under-a-password-derived-key.md:13-31`). The password-derived key wraps that random key; it is not itself `WK`. Consequently, successful PBKDF2 derivation in the current browser does not prove that the resulting key can open device records. Record decryption is the actual compatibility check.

At the current lever commit, `grep -c wrapped_key internal/web/static/sync.js` returns `0`. The state comment likewise says the page holds no wrapped key (`internal/web/static/sync.js:101-108`). This confirms the card's central browser finding at `8b7c3d8`.

### 2. Both delivery layers are absent, and they have different authentication requirements

**Verified.** The API GET response contains only `kdf_params`, `kdf_version`, `kdf_salt`, and `has_vault_key` (`internal/server/handlers_sync_vault.go:98-113,184-221`). `wrapped_key` appears only in the PUT request type (`internal/server/handlers_sync_vault.go:115-136`). The store's `VaultKeyRow` has no wrapped-key field, `ReadVaultKey` scans only the three derivation inputs, and `selectVaultKeySQL` explicitly selects no `wrapped_key` (`internal/store/store_sync_vault.go:96-113,115-143,196-213`). The composition root passes only those inputs into the browser manifest (`cmd/lever/sync.go:156-176`).

The browser cannot reuse the existing API GET as-is:

- `/v1/sync/vault` is registered behind `requireDeviceToken()` (`internal/server/routes.go:383-396`) and resolves the user from `auth.Device` (`internal/server/handlers_sync_vault.go:184-201`).
- The browser's `/sync` and `/sync/export` routes are behind `RequireHumanSession` (`internal/web/routes.go:436-441`); human identity comes from the session context, not a device token (`internal/web/handlers_sync.go:24-28`; `internal/web/middleware.go:68-123`).

**Inference/recommendation:** card #37 needs separate device and browser delivery decisions, or one carefully designed contract with two authentication adapters. A browser human session should select the owning user server-side and return the user's wrap; a caller must never supply another user ID. The device API's current “never return the key” tests and comments are intentional contract pins and must be revised explicitly, not treated as regressions to ignore (`internal/server/handlers_sync_vault.go:90-97`; `internal/store/store_sync_vault.go:196-203`). Delivery must also define cache, logging, absent-row, wrong-owner, and unsupported-KDF behavior. Card #37's body currently focuses on the device API and does not settle the browser's human-session path.

### 3. Password-based unwrap is interoperable WebCrypto, but the exact wire contract must be pinned

**Verified.** ADR 0149 specifies the wrap as AES-256-GCM under `PBKDF2(password, kdf_salt, iterations)`, framed as `nonce(12) ‖ ciphertext ‖ tag(16)`, base64-standard encoded, with AAD `build_record_aad(user_id, "vault")` (`archimedes/docs/decisions/0149-the-lever-vault-wrap-seals-a-random-key-under-a-password-derived-key.md:13-19,40-68`). The Rust unwrap reads that blob's nonce, derives from the stored salt/count, opens with the vault AAD, and requires exactly 32 bytes (`archimedes/src-tauri/src/lever/sync/seal.rs:546-605`).

WebCrypto supports the required construction: `deriveKey()` can produce an AES-GCM key with `unwrapKey` usage, and `unwrapKey()` can decrypt wrapped bytes and import a non-extractable raw AES key (`https://developer.mozilla.org/en-US/docs/Web/API/SubtleCrypto/deriveKey`; `https://developer.mozilla.org/en-US/docs/Web/API/SubtleCrypto/unwrapKey`). This is a technically viable implementation route, not yet a verified cross-language test.

The existing `internal/sync/wire_vector_test.go:1-52` explicitly says its Go vector does **not** execute `sync.js`; JavaScript framing is checked by reading/text constants. It covers record derivation/AAD/sealing, not an executed browser vault unwrap. A later implementation therefore needs an executed browser/WebCrypto interoperability test or an equivalently strong cross-runtime vector covering:

- PBKDF2-HMAC-SHA-256 output and iteration handling;
- standard base64 decoding;
- `nonce(12) ‖ ciphertext ‖ tag(16)` splitting and WebCrypto's ciphertext-plus-tag input;
- exact AAD bytes for user ID plus fixed marker `vault`;
- successful unwrap to exactly 32 bytes;
- wrong password, wrong user/AAD, malformed/truncated blob, and wrong plaintext length;
- importing the unwrapped key for record decryption.

Preserve `kdf_version` validation and stored per-row KDF parameters. Do not hardcode the production PBKDF2 count in JavaScript.

### 4. Memory-only, non-extractable key retention is the safest default among the options researched

**Verified browser behavior.** A non-extractable `CryptoKey` cannot be exported or wrapped through WebCrypto (`https://developer.mozilla.org/en-US/docs/Web/API/CryptoKey/extractable`; `https://developer.mozilla.org/en-US/docs/Web/API/SubtleCrypto/unwrapKey`). This prevents routine raw-key export but **does not** stop injected same-origin JavaScript from calling `decrypt()` with the key while it is available. WebCrypto's security model treats hostile script as equivalent to remote code execution and notes that user agents are not required to erase key material from memory/storage (`https://www.w3.org/TR/webcrypto-2/#security`).

Without explicit persistence, the key belongs to the current document/realm; reload or navigation ends that instance. `sessionStorage` survives reloads but is tab-partitioned and cleared when the tab closes (`https://developer.mozilla.org/en-US/docs/Web/API/Window/sessionStorage`). `localStorage` and IndexedDB are origin-wide; OWASP recommends avoiding sensitive values there because XSS and device/profile access can expose or modify them (`https://cheatsheetseries.owasp.org/cheatsheets/HTML5_Security_Cheat_Sheet.html`). Persisting a non-extractable `CryptoKey` in IndexedDB avoids exporting raw bytes through JavaScript, but it makes the key available across reloads/restarts and same-origin tabs and does not provide password gating or a confidentiality boundary against hostile script/device access.

| Option | Benefits | Costs | Assessment |
| --- | --- | --- | --- |
| **A. Memory-only non-extractable `CryptoKey`; re-unlock after reload** | No persistent plaintext key; no automatic cross-tab sharing; smallest retention boundary; aligns with current ADR 0007 memory-only model | Reload/navigation requires password; hostile same-origin script can still decrypt while unlocked; no guaranteed memory zeroization | **Recommended default** |
| **B. Store only password-wrapped key material; unwrap on each unlock** | Avoids persistent plaintext key; wrapped bytes can survive reload if deliberately stored | Still needs password; more lifecycle complexity; storage/XSS can read or replace wrap; offline guessing remains possible | Only if reload persistence is a explicit requirement; server already stores the wrap, so duplicating it adds risk without solving recovery |
| **C. Persist a non-extractable `CryptoKey` in IndexedDB** | Survives reload/restart and is shared across same-origin tabs; raw bytes need not be exported | Weakens password-gated access; origin-wide availability; XSS can use the persisted key; profile/device access is outside WebCrypto's protection | **Do not choose by default** for this password-gated vault |

**Recommendation:** choose A. It preserves ADR 0007's memory-only browser key lifecycle (`docs/decisions/0007-total-sync-e2ee.md:192-209`) and avoids introducing a second persisted-key trust domain. “Memory-only” must be documented as current-document lifetime, not an absolute tab-lifetime or guaranteed-erasure guarantee.

### 5. Forgotten-password recovery is not supplied by the current wrap

**Verified cryptographic dependency.** The Rust unwrap takes `password` as an explicit input and derives the key that opens `wrapped_key` (`archimedes/src-tauri/src/lever/sync/seal.rs:546-590`). ADR 0149 repeats that `vault_unwrap` needs the very password (`archimedes/docs/decisions/0149-the-lever-vault-wrap-seals-a-random-key-under-a-password-derived-key.md:71-86`). Therefore, without the password or another key-encapsulation path, there is no browser operation that can unwrap `WK`.

This contradicts the inference in the card that fetching and unwrapping `wrapped_key` “is the one that makes recovery work” for a **forgotten** password. It does make cross-device/browser access work **with the correct password**, and it removes the current inability to read a device-enrolled vault. It does not remove the password dependency.

ADR 0007 is also internally overbroad: Decision 8 says the wrapped key is the cost of “a recovery key that survives a forgotten password” (`docs/decisions/0007-total-sync-e2ee.md:125-138`), while the earlier total-sync design's actual recommendation was a **recovery key shown once at password-set time that wraps the vault key** (`docs/research/total-sync-design.md`, Recovery section). The implemented schema has one password-wrapped value, not evidence of the separate high-entropy recovery copy described by that recommendation.

`CONTEXT.md` repeats the same overclaim: its “Recovery key” entry says the wrapped vault key is “shown once at password-set time” and prevents corpus loss after a forgotten password (`CONTEXT.md:169-177`). Neither statement is established by the current enrolment/wrap code or by this research.

| Recovery option | What it provides | Principal trade-off |
| --- | --- | --- |
| **Separate high-entropy recovery key and second wrapped copy of `WK`** | Genuine recovery without the encryption password | Requires generation/display/storage/rotation UX and careful threat modeling; cannot be retroactively created for an existing vault without an unlocked client |
| **Recovery through an already-unlocked device** | Can export/transfer `WK` or create a new recovery wrap while the user is authenticated | Requires a safe client handoff protocol and availability of an unlocked device; not a browser-only recovery guarantee |
| **Server-held plaintext/re-encryption or operator reset** | Can restore access | Abandons or materially weakens the E2EE trust boundary; no operator/admin path currently exists |

**Recommendation:** split the card's acceptance criteria. Mark password-based browser access as one feature; require a separately approved recovery design before claiming forgotten-password recovery. Existing vaults cannot be retrofitted with a new recovery secret unless an unlocked client can read and re-wrap the same `WK`.

### 6. Offline password guessing remains possible

**Verified construction and inference.** An attacker who obtains `wrapped_key`, `kdf_salt`, `kdf_params`, `kdf_version`, and the owner user ID can derive candidate wrapping keys and test them against the AES-GCM authentication tag using the known vault AAD. A wrong candidate fails authentication; the correct one yields the expected 32-byte plaintext. This follows directly from the specified wrap and AES-GCM authenticated decryption (`archimedes/docs/decisions/0149-the-lever-vault-wrap-seals-a-random-key-under-a-password-derived-key.md:13-19`; `archimedes/src-tauri/src/lever/sync/seal.rs:546-590`; `https://www.rfc-editor.org/rfc/rfc5116.html`). Random `WK` makes the wrapped plaintext high entropy but does not make the password-derived wrapping key unguessable.

This does **not** justify weakening delivery authentication: the blob is still ciphertext whose useful opening requires a password, and the server cannot decrypt it. It does mean security claims must distinguish “server cannot decrypt” from “password cannot be attacked offline.” The existing KDF cost and future KDF-version strategy remain relevant; changing KDF now requires a versioned, compatible migration rather than silently replacing v1 parameters.

### 7. Terminology and cryptographic-role documentation have drifted

**Verified contradictions:**

- `CONTEXT.md:140-148` defines **Vault key** as derived directly from the password. ADR 0149 and the device implementation define **WK** as random and only the **wrapping key** as password-derived (`archimedes/docs/decisions/0149-the-lever-vault-wrap-seals-a-random-key-under-a-password-derived-key.md:13-38`).
- `internal/sync/vault.go:1-6` likewise describes a password-derived vault key. That package remains the specification of the record wire format, while the random-key device wrap is specified in ADR 0149. The two layers need distinct names: **vault key `WK`** (random record key) versus **wrapping key/KEK** (password-derived).
- ADR 0149 says the wrap's plaintext is `WK` and uses the same record-AAD layout with the fixed marker `vault` (`archimedes/docs/decisions/0149-the-lever-vault-wrap-seals-a-random-key-under-a-password-derived-key.md:40-59`), and `archimedes/src-tauri/src/lever/crypto.rs:451` explicitly says the wrap is sealed under the same key as every record. Its rejected-alternatives discussion instead describes sealing the derived key versus random key and does not establish separate wrap/record keys. Do not “fix” this by introducing new key separation only in the browser; that would break existing records/wraps.

These are documentation and design-consistency findings, not authorization to change the accepted wire format in this research session.

## Evidence

### Local primary sources

- Browser derivation, state, unlock, lock, and record opening: `internal/web/static/sync.js:101-108,168-197,199-220,270-278,279-433,445-527` at lever `8b7c3d8`.
- Browser manifest/store seam: `cmd/lever/sync.go:145-178`; `internal/store/store_sync_vault.go:96-143,196-213`.
- Device-only vault API and intentional non-delivery contract: `internal/server/handlers_sync_vault.go:90-136,184-221`; `internal/server/routes.go:383-396`.
- Human-session browser routes: `internal/web/routes.go:436-441`; `internal/web/middleware.go:68-123`; `internal/web/handlers_sync.go:24-28`.
- Accepted random-key wrap specification: `archimedes/docs/decisions/0149-the-lever-vault-wrap-seals-a-random-key-under-a-password-derived-key.md:13-86,112-140` at Archimedes `4bf4042`.
- Device key generation/AAD/unwrap: `archimedes/src-tauri/src/lever/crypto.rs:292-321,430-472`; `archimedes/src-tauri/src/lever/sync/seal.rs:546-605`.
- Earlier recovery intent and browser memory lifecycle: `docs/research/total-sync-design.md` Recovery section; `docs/decisions/0007-total-sync-e2ee.md:125-161,192-209`.
- Current testing limitation: `internal/sync/wire_vector_test.go:1-52` states that Go tests do not execute `sync.js`.

### External primary/authoritative sources

1. W3C, **Web Cryptography Level 2 — Security and Key Storage**: hostile script model and key lifetime/erasure limits. https://www.w3.org/TR/webcrypto-2/#security
2. MDN, **CryptoKey.extractable**: export/wrap restrictions. https://developer.mozilla.org/en-US/docs/Web/API/CryptoKey/extractable
3. MDN, **SubtleCrypto.deriveKey()** and **SubtleCrypto.unwrapKey()**: PBKDF2-derived AES keys and wrapped-key import. https://developer.mozilla.org/en-US/docs/Web/API/SubtleCrypto/deriveKey ; https://developer.mozilla.org/en-US/docs/Web/API/SubtleCrypto/unwrapKey
4. MDN, **Window.sessionStorage**: reload survival, tab partitioning, opener behavior, and close clearing. https://developer.mozilla.org/en-US/docs/Web/API/Window/sessionStorage
5. OWASP, **HTML5 Security Cheat Sheet — Storage APIs**: avoid sensitive web-storage values; XSS/device-profile exposure. https://cheatsheetseries.owasp.org/cheatsheets/HTML5_Security_Cheat_Sheet.html
6. IETF RFC 5116, **An Interface and Algorithms for Authenticated Encryption**: AEAD inputs, AAD, and nonce uniqueness. https://www.rfc-editor.org/rfc/rfc5116.html
7. OWASP, **Cryptographic Storage Cheat Sheet**: minimize sensitive storage and prefer authenticated modes. https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html

**Credibility:** current source code and accepted ADRs are direct evidence for shipped behavior. W3C/MDN/RFC/OWASP are authoritative for browser/cryptographic properties. Recommendations labeled as such are design judgments, not claims that the current code already implements them. No production data or real secrets were accessed.

## Unresolved contradictions

1. **Recovery semantics:** card #36 and `CONTEXT.md` imply that delivering `wrapped_key` enables forgotten-password recovery; ADR 0149's unwrap inputs and ADR 0007's own warning show that the password remains necessary.
2. **Vault-key terminology:** `CONTEXT.md` and `internal/sync/vault.go` describe a password-derived vault key; ADR 0149/device code define a random `WK` wrapped by a password-derived key.
3. **Key separation:** ADR 0149's accepted decision and Rust implementation use the same `WK` for wrap and record roles; other prose suggests distinct derived/random key roles without a coherent migration contract.
4. **Browser delivery versus card #37:** card #37 describes a device API GET, while the browser has a human session and no device token. The two cards must not assume one route solves both authentication models.
5. **Random key versus offline guessing:** ADR 0149 says PBKDF2 runs against unguessable plaintext; that is true, but it does not prevent an attacker from guessing the password-derived wrapping key and validating it against the wrap tag. Also, the wrap plaintext is `WK`, not the wrapping key itself, so the ADR's key-role wording should distinguish the random record key from the password-derived wrapping key.

## Gaps

- **Next step:** resolve delivery/authentication and recovery as separate design decisions before planning implementation. Card #37 should explicitly cover both device-token and human-session delivery, or name the separate browser route it expects.
- No executed browser/WebCrypto unwrap test exists; interoperability remains unverified until a real JS runtime/browser test or checked cross-runtime vault-wrap vector is added.
- The recovery design must decide whether to add a separate recovery credential, support unlocked-device handoff, accept permanent loss after password loss, or explicitly change the E2EE trust model. It must also address creation for existing vaults and rotation/password change without re-encrypting records.
- Delivery needs explicit response caching, log-redaction, absent-row, unsupported-KDF, wrong-owner, and revocation behavior; those were not settled by this research.
- Browser storage requirements need a product decision if reload persistence without re-entering the password is desired; the recommended default intentionally does not provide it.
- The KDF's resistance to offline guessing and any future memory-hard KDF migration remain separate versioned-design work, not prerequisites to implement the current v1 unwrap correctly.
