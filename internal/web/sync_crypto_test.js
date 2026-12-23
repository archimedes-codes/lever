// sync_crypto_test.js — executes the PURE browser asset internal/web/static/sync.js
// under Node's built-in WebCrypto and proves the vault-unwrap and record-open
// contract against fixed, non-secret fixtures.
//
// WHY THIS FILE LIVES HERE AND NOT IN static/. `//go:embed static/*.js` in
// render.go embeds everything under static/, so a test file placed there would
// ship in the binary. This file sits beside render.go instead, is never embedded,
// and is run by `node --test internal/web/sync_crypto_test.js` — the `test-js`
// Make target and the CI step both call exactly that.
//
// WHY IT EXECUTES THE REAL SOURCE. The contract this file pins — strict padded
// base64, the AAD layout, the nonce/ciphertext/tag split, the 32-byte plaintext
// requirement, the non-extractable decrypt-only import — is a specification written
// down in two places (internal/sync/vault.go and static/sync.js). A test that
// reimplemented the helpers in JavaScript would agree with itself no matter what
// the asset said, which is the one way a pin can be self-fulfilling. So this file
// reads static/sync.js from disk and runs it UNCHANGED in a node:vm context, exactly
// as a browser would load it as a classic script.
//
// THE BOOTSTRAP IS DELIBERATE AND EXACT. A default vm context has no WebCrypto, no
// TextEncoder, no atob and no btoa — Node does not inject host globals into a new
// context — so the context is created with the host realm's constructors and
// WebCrypto explicitly, and the first test asserts that crypto.subtle really is an
// object before any vector runs. A context that silently lacked subtle would fail
// every vector as "crypto.subtle is unavailable", which looks like a crypto
// failure rather than a harness failure; the first assertion is what tells the two
// apart.
//
// THE FIXTURES ARE NON-SECRET AND MARKED AS SUCH. They were generated with Node
// WebCrypto over the ADR 0149 layout and independently reproduced: the wrapped
// blob decrypts to the pinned WK hex, re-encrypting that WK under the same nonce
// and AAD reproduces the pinned blob byte for byte, the record payload opens to
// the pinned plaintext, and both AAD hex values match buildRecordAAD's output.
// The password and key material are test vectors, not credentials.
//
// No npm packages, no package.json, no lockfile: node:test, node:vm, node:assert
// and Node 22's globalThis.crypto are the whole toolchain.

"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

// loadPureSyncAsset reads internal/web/static/sync.js and runs it in a fresh VM
// context carrying the browser/WebCrypto globals the asset needs. It returns the
// context, whose global object holds every top-level `var` and function
// declaration of the asset — base64ToBytes, buildRecordAAD, deriveWrappingKey,
// unwrapVaultKey, openRecord and the SYNC_* constants.
function loadPureSyncAsset() {
  const sourcePath = path.join(__dirname, "static", "sync.js");
  const source = fs.readFileSync(sourcePath, "utf8");
  const context = vm.createContext({
    crypto: globalThis.crypto,
    atob: globalThis.atob,
    btoa: globalThis.btoa,
    TextEncoder,
    TextDecoder,
    Uint8Array,
    DataView,
    console,
  });
  vm.runInContext(source, context);
  return context;
}

const context = loadPureSyncAsset();

// --- fixed, non-secret fixtures -------------------------------------------------
// Generated with Node WebCrypto over the ADR 0149 wrap layout and independently
// reproduced (see the header). The salt below is the base64 of the ASCII string
// "lever-wire-vector-salt".

const FIXTURE = {
  password: "correct-horse-battery-staple",
  saltText: "lever-wire-vector-salt",
  saltBase64: "bGV2ZXItd2lyZS12ZWN0b3Itc2FsdA==",
  userID: "user-0123456789abcdef",
  recordID: "note-7f3a9c1e",
  iterations: 1000,
  wkHex: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
  wrapNonceHex: "000102030405060708090a0b",
  recordNonceHex: "00112233445566778899aabb",
  wrappedKeyBase64:
    "AAECAwQFBgcICQoLZxR54MJU2bUYlzGoefxqqf0ChA7eS5nUM0QDGINXxzV01pGNMRoSAf6S1FDY3bnX",
  vaultAadHex:
    "0100000015757365722d30313233343536373839616263646566000000057661756c74",
  recordPayloadBase64:
    "ABEiM0RVZneImaq7oaSb2iEDaSRKDq9oH66uH01rxzl3SEGV/eZklbHGe9gM75pJkXnHNhwv57KhFUTxINq0SLgcdhLcRHAwks8jqQqkW6VR7l6Rfog=",
  recordAadHex:
    "0100000015757365722d303132333435363738396162636465660000000d6e6f74652d3766336139633165",
  recordPlaintext: '{"kind":"note","title":"wire vector","body":"fixed bytes"}',
  // A VALID wrap — same password, salt, iterations, nonce and AAD — whose plaintext
  // is 16 bytes rather than the 32 ADR 0149 requires. It authenticates perfectly and
  // must still be rejected by the length check, because WebCrypto's unwrapKey("raw", …)
  // would import it as AES-128. Generated with the same derivation as the fixtures.
  wrapped16BytePlaintextBase64:
    "AAECAwQFBgcICQoLYBJ85MFW2LUXmTykcvZjocwGlcaHC1bKrhFOvMzdwzk=",
};

function hexToBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function bytesToHex(bytes) {
  return Buffer.from(bytes).toString("hex");
}

// --- the harness assertion -------------------------------------------------------

test("the VM context carries WebCrypto before any vector runs", () => {
  assert.equal(
    typeof context.crypto.subtle,
    "object",
    "the bootstrap must supply Node's WebCrypto; a context without subtle fails every " +
      "vector as 'crypto.subtle is unavailable', which reads like a crypto failure"
  );
  assert.equal(typeof context.atob, "function");
  assert.equal(typeof context.TextEncoder, "function");
  assert.equal(typeof context.unwrapVaultKey, "function");
  assert.equal(typeof context.openRecord, "function");
  assert.equal(typeof context.buildRecordAAD, "function");
  assert.equal(typeof context.base64ToBytes, "function");
  // The pure asset must not have needed a DOM: loading it in a context with no
  // `document` at all is itself the proof.
  assert.equal(typeof context.document, "undefined");
});

// --- the AAD layout ---------------------------------------------------------------

test("buildRecordAAD reproduces the pinned vault and record AAD bytes", () => {
  assert.equal(
    bytesToHex(context.buildRecordAAD(FIXTURE.userID, "vault")),
    FIXTURE.vaultAadHex,
    "the vault AAD must be formatVersion ‖ len(userID) ‖ userID ‖ len('vault') ‖ 'vault'"
  );
  assert.equal(
    bytesToHex(context.buildRecordAAD(FIXTURE.userID, FIXTURE.recordID)),
    FIXTURE.recordAadHex,
    "the record AAD must carry both length prefixes, or two ids could collide"
  );
});

// --- strict base64 -----------------------------------------------------------------

test("base64ToBytes rejects malformed and unpadded standard base64", () => {
  const good = context.base64ToBytes(FIXTURE.wrappedKeyBase64);
  assert.equal(good.length, 60, "the pinned wrapped blob is nonce(12) + ciphertext(32) + tag(16)");
  assert.equal(bytesToHex(good.subarray(0, 12)), FIXTURE.wrapNonceHex);

  // The pinned wrapped blob is 60 bytes, so its base64 needs NO padding; a value
  // that DOES need padding is the salt, and stripping its "==" is the unpadded
  // case. Missing padding always leaves a length that is not a multiple of four,
  // which the strict check refuses before atob could coerce it.
  const unpaddedSalt = FIXTURE.saltBase64.replace(/=+$/, "");
  assert.throws(() => context.base64ToBytes(unpaddedSalt), /base64/);
  assert.throws(() => context.base64ToBytes(FIXTURE.wrappedKeyBase64 + "=="), /base64/);
  assert.throws(() => context.base64ToBytes("!!!!"), /base64/);
  assert.throws(() => context.base64ToBytes("AA=A"), /base64/);
  assert.throws(() => context.base64ToBytes(""), /base64/);
  assert.throws(() => context.base64ToBytes("ABC"), /base64/);
  assert.throws(() => context.base64ToBytes("AAAA=AAAA"), /base64/);
});

// --- the unwrap ---------------------------------------------------------------------

test("unwrapVaultKey opens the pinned wrap to the pinned 32-byte WK", async () => {
  const key = await context.unwrapVaultKey(
    FIXTURE.password,
    FIXTURE.userID,
    FIXTURE.wrappedKeyBase64,
    FIXTURE.saltBase64,
    FIXTURE.iterations
  );
  assert.equal(key.type, "secret");
  assert.equal(key.algorithm.name, "AES-GCM");
  assert.equal(key.algorithm.length, 256);
  assert.equal(
    key.extractable,
    false,
    "the unwrapped vault key must be non-extractable so it cannot be exported"
  );
  assert.deepEqual(
    Array.from(key.usages),
    ["decrypt"],
    "the unwrapped vault key must carry only the decrypt usage"
  );
});

test("unwrapVaultKey rejects a wrong password with one authentication failure", async () => {
  await assert.rejects(
    context.unwrapVaultKey(
      "not-the-password",
      FIXTURE.userID,
      FIXTURE.wrappedKeyBase64,
      FIXTURE.saltBase64,
      FIXTURE.iterations
    ),
    (err) => {
      assert.equal(err.name, "OperationError", "a wrong password is a GCM AuthenticationError");
      return true;
    }
  );
});

test("unwrapVaultKey rejects a wrong user id, which changes the AAD", async () => {
  await assert.rejects(
    context.unwrapVaultKey(
      FIXTURE.password,
      "user-ffffffffffffffff",
      FIXTURE.wrappedKeyBase64,
      FIXTURE.saltBase64,
      FIXTURE.iterations
    ),
    (err) => {
      assert.equal(err.name, "OperationError", "a wrong AAD is the same single failure as a wrong password");
      return true;
    }
  );
});

test("unwrapVaultKey rejects malformed base64 before any derivation", async () => {
  // The wrapped blob's base64 needs no padding, so the unpadded case uses the salt
  // (whose base64 ends in "==") with its padding stripped, and an over-padded
  // wrapped key.
  const unpaddedSalt = FIXTURE.saltBase64.replace(/=+$/, "");
  await assert.rejects(
    context.unwrapVaultKey(
      FIXTURE.password,
      FIXTURE.userID,
      FIXTURE.wrappedKeyBase64,
      unpaddedSalt,
      FIXTURE.iterations
    ),
    /base64/
  );
  await assert.rejects(
    context.unwrapVaultKey(
      FIXTURE.password,
      FIXTURE.userID,
      FIXTURE.wrappedKeyBase64 + "==",
      FIXTURE.saltBase64,
      FIXTURE.iterations
    ),
    /base64/
  );
  await assert.rejects(
    context.unwrapVaultKey(
      FIXTURE.password,
      FIXTURE.userID,
      FIXTURE.wrappedKeyBase64,
      "not*base64*",
      FIXTURE.iterations
    ),
    /base64/
  );
});

test("unwrapVaultKey rejects a blob shorter than a nonce and a tag", async () => {
  const truncated = Buffer.from(FIXTURE.wrappedKeyBase64, "base64").subarray(0, 20).toString("base64");
  await assert.rejects(
    context.unwrapVaultKey(
      FIXTURE.password,
      FIXTURE.userID,
      truncated,
      FIXTURE.saltBase64,
      FIXTURE.iterations
    ),
    /nonce and a tag/
  );
});

test("unwrapVaultKey rejects a valid wrap whose plaintext is 16 bytes", async () => {
  // This blob AUTHENTICATES: it was sealed with the fixture's own password, salt,
  // iterations, nonce and AAD. The only defect is the plaintext's length, and the
  // length check is the whole reason this path decrypts by hand instead of calling
  // WebCrypto's unwrapKey, which would import it as AES-128.
  await assert.rejects(
    context.unwrapVaultKey(
      FIXTURE.password,
      FIXTURE.userID,
      FIXTURE.wrapped16BytePlaintextBase64,
      FIXTURE.saltBase64,
      FIXTURE.iterations
    ),
    /not exactly 32 bytes/
  );
});

// --- the record open -----------------------------------------------------------------

test("the unwrapped key opens the pinned sealed record", async () => {
  const key = await context.unwrapVaultKey(
    FIXTURE.password,
    FIXTURE.userID,
    FIXTURE.wrappedKeyBase64,
    FIXTURE.saltBase64,
    FIXTURE.iterations
  );
  const payload = context.base64ToBytes(FIXTURE.recordPayloadBase64);
  assert.equal(bytesToHex(payload.subarray(0, 12)), FIXTURE.recordNonceHex);
  const plaintext = await context.openRecord(key, FIXTURE.userID, FIXTURE.recordID, payload);
  assert.equal(plaintext, FIXTURE.recordPlaintext);
});

test("openRecord rejects the same record under a wrong key or AAD", async () => {
  const key = await context.unwrapVaultKey(
    FIXTURE.password,
    FIXTURE.userID,
    FIXTURE.wrappedKeyBase64,
    FIXTURE.saltBase64,
    FIXTURE.iterations
  );
  const payload = context.base64ToBytes(FIXTURE.recordPayloadBase64);
  await assert.rejects(
    context.openRecord(key, FIXTURE.userID, "note-someone-else", payload),
    (err) => {
      assert.equal(err.name, "OperationError");
      return true;
    }
  );
  await assert.rejects(
    context.openRecord(key, "user-ffffffffffffffff", FIXTURE.recordID, payload),
    (err) => {
      assert.equal(err.name, "OperationError");
      return true;
    }
  );
});
