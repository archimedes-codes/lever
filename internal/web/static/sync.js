// sync.js — the browser's pure cryptographic half of total sync: strict base64,
// the AAD layout, the PBKDF2 wrapping-key derivation, the vault-key unwrap, and
// the record open.
//
// THIS FILE IS DELIBERATELY PURE. It touches no DOM, performs no fetch, holds no
// state and bootstraps no listeners: every one of those moved to sync-dom.js
// when the browser surface crossed the file-size breakpoint, and the split is
// what lets internal/web/sync_crypto_test.js execute THIS file unchanged in
// node:vm with Node's built-in WebCrypto. A pure asset has no `document` to
// survive, so the test loads it as-is rather than a sliced or reimplemented
// copy. The DOM half is a second classic script, loaded after this one; there
// are no ES modules, because `script-src 'self'` and a same-origin classic
// script are the whole module story this package needs.
//
// WHY THIS FILE IS AN EXTERNAL .js AND NOT AN INLINE <script>. The CSP this
// package sends is `script-src 'self'` (render.go's securityHeaders), which
// ALLOWS an external same-origin file and FORBIDS inline scripts and inline
// event handlers. So the page carries two external same-origin scripts with
// `defer` and every listener is attached by element in sync-dom.js. An inline
// <script> would be blocked by the policy the package already ships, and
// loosening the policy to admit one would be the first regression this feature
// could make. TestSyncPageCarriesNoInlineScript is the pin.
//
// THE BLOB LAYOUT, SO THE JS AND internal/sync ARE VISIBLY THE SAME FORMAT.
// A sealed record — and the wrapped vault key — is `nonce(12) ‖ ciphertext ‖
// tag(16)` under AES-256-GCM, and the AAD is `formatVersion(1) ‖ uint32-be(len(
// userID)) ‖ userID ‖ uint32-be(len(recordID)) ‖ recordID`. Both layouts are
// specified in internal/sync/vault.go's package doc and the AAD builder there is
// buildRecordAAD; this file re-implements them in WebCrypto because WebCrypto's
// AES-GCM takes an explicit IV and never generates one, which is the reason
// Seal's nonce is the CALLER's rather than random. If either side changes its
// framing, this file is the half nobody would notice failing — it would just
// report "wrong password or unopenable vault".
//
// THE ITERATION COUNT COMES FROM THE SERVER, NEVER FROM THIS FILE. The row's
// `kdf_params` holds sync.KeyParams — `{"iterations": …}`, the round count as a
// JSON number — and the page reports it; a hardcoded count here would silently
// produce garbage the moment a v2 KDF or a re-measured count landed, and a
// PBKDF2 round-count mismatch is indistinguishable from a wrong password: there
// is no error that says so. THE SAME RULE BINDS ANY FLOOR ON THE COUNT, which is
// why this file carries no minimum: a floor is a second hardcoded number, and if
// it ever disagreed with the count the row was wrapped at it would refuse to
// open a vault that is perfectly openable. What this file checks is the SHAPE of
// the count (present, a positive integer — done in sync-dom.js, where the page
// is read) and nothing about its size; the count's own justification lives in
// internal/sync and in ADR 0007, where a measurement can be recorded.
//
// THE KEY LIVES IN MEMORY AND THE LOCK CONTROL IS THE ONLY THING THAT DROPS IT.
// Server-side there is NO per-human key state to clear: signing out deletes the
// session row and clearedSessionCookieHeader expires both cookie names, and the
// session cookie is all a browser ever held of the vault — the key is never
// stored or sent anywhere by this page. So "log out" does not remove the key
// from this tab's memory. That is Proton's own caveat and it applies here
// verbatim: "logging out of your Proton account doesn't remove the index." Lock
// does. The unwrapped key is non-extractable, AES-GCM and decrypt-only, and no
// password, raw key or wrapped blob is ever written to web storage.
//
// WHAT IS DELIBERATELY NOT HERE. There is no search. Under E2EE the server
// cannot search (Proton: "prohibitive very quickly") and the shipped answers are
// a client-side index that "doesn't scale" or none; the design names v1 as list
// and open, so the absence is a decision and not a gap. There is also no
// restore: a browser cannot write a device's SQLite, so the export writes a FILE
// and the device does the rest (ADR 0007 Decision 11). And there is no
// forgotten-password recovery: the wrap is encrypted under the same password
// this page asks for, so fetching it supplies ciphertext, not an independent
// recovery secret.

"use strict";

// SYNC_VAULT_KEY_BITS is the derived key's length: AES-256, matching
// sync.VaultKeySize. It is not configurable and not a policy knob — it is the
// cipher's key size, and a different value would not be the same cipher.
var SYNC_VAULT_KEY_BITS = 256;

// SYNC_NONCE_BYTES and SYNC_TAG_BYTES are the two halves of the blob's framing:
// the GCM nonce is 96 bits and the tag is 16 bytes. Same numbers as internal/sync's
// nonceSize and tagSize, repeated here because a browser cannot import them.
var SYNC_NONCE_BYTES = 12;
var SYNC_TAG_BYTES = 16;

// SYNC_AAD_FORMAT_VERSION is the AAD's first byte, sync.formatVersion. Bump it
// only with a change to the AAD layout itself.
var SYNC_AAD_FORMAT_VERSION = 1;

// SYNC_KDF_VERSION_V1 is the KDF generation this page can derive: PBKDF2-HMAC-
// SHA-256, which docs/api-v1.md section 9 names as what `kdf_version` 1 means.
//
// IT IS NOT A ROUND COUNT AND IT IS NOT A FLOOR. TestSyncJSNeverHardcodesTheIterationCount
// forbids a derivation COST in these assets, and this is not one: the round count is
// read out of the row's own `kdf_params` on every unlock, while the generation is
// the answer to a different question — CAN this page derive from this row at all —
// and it has to be a literal here because a browser cannot import the Go constant
// that defines it. The literal is a NAME FOR ONE, not a bound on any value: every
// version this page cannot derive refuses with the same sentence, so a second
// generation is a change to the server rather than an edit here.
var SYNC_KDF_VERSION_V1 = 1;

// --- strict base64 -------------------------------------------------------------

// syncBase64Pattern is the WHOLE of standard padded base64: groups of four
// alphabet characters, optionally closed by a two- or three-character final
// group carrying `==` or `=` padding. Anchored at both ends, so a character
// outside the alphabet, padding in the middle, or a missing padding character
// fails the match rather than being silently dropped by atob.
//
// THE FULL-STRING CHECK IS THE POINT. atob is permissive: it ignores characters
// outside its alphabet and accepts unpadded input. A wrapped key or a salt that
// arrived truncated or with stray characters would decode to WRONG BYTES rather
// than to an error, and a wrong-byte derivation fails later as one GCM
// AuthenticationError that reads exactly like a wrong password. Validating the
// whole string before atob is what keeps a malformed blob a named failure
// instead of a silent one.
var syncBase64Pattern = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

// base64ToBytes decodes the export/pull's base64 into bytes. WebCrypto wants a
// BufferSource, and the wire carries base64 because JSON cannot carry bytes.
//
// IT IS STRICT ON PURPOSE: the input must be non-empty, a multiple of four
// characters, and match syncBase64Pattern in full before atob is called. Every
// caller — the wrapped key, the salt, a record payload — is wire data, and a
// malformed value throws here rather than decrypting wrong bytes downstream.
function base64ToBytes(value) {
  if (typeof value !== "string" || value.length === 0 || value.length % 4 !== 0 ||
      !syncBase64Pattern.test(value)) {
    throw new Error("invalid standard base64");
  }
  var binary = atob(value);
  var bytes = new Uint8Array(binary.length);
  for (var i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

// --- WebCrypto: the derivation, the unwrap and the open ------------------------

// assertSubtle fails VISIBLY when crypto.subtle is undefined, which is what
// plaintext HTTP looks like. WebCrypto is only exposed to potentially trustworthy
// origins, so over http:// every one of these calls is unavailable.
//
// IT THROWS RATHER THAN SETTING A STATUS LINE, because this file is pure: the
// user-facing sentence — "load lever over HTTPS" — belongs to sync-dom.js, which
// is the half that owns the page. The throw carries the words "crypto.subtle is
// unavailable" so the DOM half can tell this failure apart from a wrong password
// and report the HTTPS cause instead of one that reads like it.
function assertSubtle() {
  if (typeof crypto === "undefined" || !crypto.subtle) {
    throw new Error("crypto.subtle is unavailable: webcrypto unavailable");
  }
}

// deriveWrappingKey derives the temporary AES-256-GCM key that opens the
// wrapped vault key, with PBKDF2-HMAC-SHA-256 at the iteration count the server
// reported. The count is an ARGUMENT and never a constant in this file — see the
// header.
//
// THE RESULT IS A WRAPPING KEY AND NOTHING ELSE. It is non-extractable, AES-GCM
// and decrypt-only, and it is used for exactly one decrypt inside unwrapVaultKey.
// It is never assigned to the page's state and never survives the operation: the
// record key is the 32-byte plaintext this derivation opens, imported separately.
async function deriveWrappingKey(password, salt, iterations) {
  assertSubtle();
  var material = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    { name: "PBKDF2" },
    false,
    ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt: salt,
      iterations: iterations,
      hash: "SHA-256",
    },
    material,
    { name: "AES-GCM", length: SYNC_VAULT_KEY_BITS },
    false,
    ["decrypt"]
  );
}

// buildRecordAAD builds sync.buildRecordAAD's layout in JS:
// formatVersion(1) ‖ uint32-be(len(userID)) ‖ userID ‖ uint32-be(len(recordID))
// ‖ recordID. BOTH length prefixes are mandatory: without them ("ab","c") and
// ("a","bc") concatenate to the same bytes, and the AAD is authenticated, so two
// records would authenticate under one AAD. The strings are UTF-8 encoded, which
// is what Go's len() counts and what TextEncoder produces. The vault key's own
// wrap uses the same builder with the fixed record id "vault".
function buildRecordAAD(userID, recordID) {
  var userBytes = new TextEncoder().encode(userID);
  var recordBytes = new TextEncoder().encode(recordID);
  var out = new Uint8Array(1 + 4 + userBytes.length + 4 + recordBytes.length);
  var at = 0;
  out[at] = SYNC_AAD_FORMAT_VERSION;
  at += 1;
  new DataView(out.buffer).setUint32(at, userBytes.length, false);
  at += 4;
  out.set(userBytes, at);
  at += userBytes.length;
  new DataView(out.buffer).setUint32(at, recordBytes.length, false);
  at += 4;
  out.set(recordBytes, at);
  return out;
}

// unwrapVaultKey opens the wrapped vault key and returns the vault key itself as
// a non-extractable AES-GCM CryptoKey with only the decrypt usage.
//
// THE SEQUENCE IS DECRYPT-THEN-IMPORT, NOT WebCrypto's unwrapKey, and the reason
// is a length contract WebCrypto does not enforce: unwrapKey("raw", …) can import
// an AES-128 key, while ADR 0149's wrap plaintext is exactly 32 bytes. So the
// blob is decrypted by hand and the plaintext's length is checked BEFORE the
// import. A valid wrap of a 16-byte plaintext must reject here, not silently
// produce a key that opens nothing.
//
// THE BLOB IS `nonce(12) ‖ ciphertext ‖ tag(16)`, exactly what the delivery
// route's wrapped_key field carries. The first twelve bytes are the IV; the rest
// is ciphertext-plus-tag, which is the one argument WebCrypto's decrypt wants.
// The AAD is buildRecordAAD(userID, "vault") — the same builder as a record's,
// with the fixed marker the device side uses.
//
// A WRONG PASSWORD, A WRONG USER ID AND A CORRUPT BLOB ARE ONE FAILURE. AES-GCM
// answers a rejected AuthenticationError for all three, and this function does
// not try to tell them apart — the same "one sentinel, not three" rule
// internal/sync's ErrUnopenable states, for the same reason: a distinct error per
// cause would answer "is this someone else's record?" for anybody who can present
// a blob. sync-dom.js translates every rejection into one fixed sentence.
//
// NOTHING IS RETAINED. The password lives only in the caller's local, the derived
// wrapping key is a local of this function, and the wrapped blob is a local too;
// the only value returned is the imported vault key.
async function unwrapVaultKey(password, userID, wrappedKeyBase64, saltBase64, iterations) {
  assertSubtle();
  var blob = base64ToBytes(wrappedKeyBase64);
  var salt = base64ToBytes(saltBase64);
  if (blob.length < SYNC_NONCE_BYTES + SYNC_TAG_BYTES) {
    throw new Error("wrapped vault key blob is shorter than a nonce and a tag");
  }
  var wrappingKey = await deriveWrappingKey(password, salt, iterations);
  var plaintext = await crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv: blob.subarray(0, SYNC_NONCE_BYTES),
      additionalData: buildRecordAAD(userID, "vault"),
      tagLength: SYNC_TAG_BYTES * 8,
    },
    wrappingKey,
    blob.subarray(SYNC_NONCE_BYTES)
  );
  if (plaintext.byteLength !== SYNC_VAULT_KEY_BITS / 8) {
    throw new Error("unwrapped vault key is not exactly 32 bytes");
  }
  return crypto.subtle.importKey(
    "raw",
    plaintext,
    { name: "AES-GCM" },
    false,
    ["decrypt"]
  );
}

// openRecord decrypts one sealed blob. `blob` is the WHOLE stored value —
// nonce(12) ‖ ciphertext ‖ tag(16) — which is exactly what the export's `payload`
// field carries. The nonce is the first twelve bytes of it; WebCrypto takes the
// IV and the tagged ciphertext as two arguments and strips the tag itself.
//
// A WRONG KEY, A WRONG AAD AND A CORRUPT BLOB ARE ONE FAILURE. AES-GCM answers a
// rejected AuthenticationError for all three, and this function does not try to
// tell them apart — the same "one sentinel, not three" rule internal/sync's
// ErrUnopenable states, for the same reason: a distinct error per cause would
// answer "is this someone else's record?" for anybody who can present a blob.
async function openRecord(key, userID, recordID, blob) {
  var nonce = blob.subarray(0, SYNC_NONCE_BYTES);
  var ciphertext = blob.subarray(SYNC_NONCE_BYTES);
  var plain = await crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv: nonce,
      additionalData: buildRecordAAD(userID, recordID),
      tagLength: SYNC_TAG_BYTES * 8,
    },
    key,
    ciphertext
  );
  return new TextDecoder().decode(plain);
}
