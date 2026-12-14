// sync.js — the browser's half of total sync: derive the vault key, open a sealed
// record, and drop the key again.
//
// WHY THIS FILE IS AN EXTERNAL .js AND NOT AN INLINE <script>. The CSP this
// package sends is `script-src 'self'` (render.go's securityHeaders), which
// ALLOWS an external same-origin file and FORBIDS inline scripts and inline event
// handlers. So the page carries `<script src=".../static/sync.js" defer></script>`
// and every listener is attached here by element. That is not a stylistic
// preference: an inline <script> would be blocked by the policy the package
// already ships, and loosening the policy to admit one would be the first
// regression this feature could make. TestSyncPageCarriesNoInlineScript is the pin.
//
// THE BLOB LAYOUT, SO THE JS AND internal/sync ARE VISIBLY THE SAME FORMAT.
// A sealed record is `nonce(12) ‖ ciphertext ‖ tag(16)` under AES-256-GCM, and the
// AAD is `formatVersion(1) ‖ uint32-be(len(userID)) ‖ userID ‖ uint32-be(len(recordID))
// ‖ recordID`. Both layouts are specified in internal/sync/vault.go's package doc
// and the AAD builder there is buildRecordAAD; this file re-implements them in
// WebCrypto because WebCrypto's AES-GCM takes an explicit IV and never generates
// one, which is the reason Seal's nonce is the CALLER's rather than random. If
// either side changes its framing, this file is the half nobody would notice
// failing — it would just report "wrong password".
//
// THE ITERATION COUNT COMES FROM THE SERVER, NEVER FROM THIS FILE. The row's
// `kdf_params` holds sync.KeyParams — `{"iterations": …}`, the round count as a JSON
// number — and the server reports it; a hardcoded count here would silently produce
// garbage the moment a v2 KDF or a re-measured count landed, and a PBKDF2
// round-count mismatch is indistinguishable from a wrong password: there is no
// error that says so.
// THE SAME RULE BINDS ANY FLOOR ON THE COUNT, which is why this file carries no
// minimum: a floor is a second hardcoded number, and if it ever disagreed with the
// count the row was wrapped at it would refuse to open a vault that is perfectly
// openable — read by the human as a forgotten password. What this file checks is
// the SHAPE of the count (present, a positive integer) and nothing about its size;
// the count's own justification lives in internal/sync and in ADR 0007, where a
// measurement can be recorded.
//
// THE KEY LIVES IN MEMORY AND THE LOCK CONTROL IS THE ONLY THING THAT DROPS IT.
// Server-side there is NO per-human key state to clear: signing out deletes the
// session row and clearedSessionCookieHeader expires both cookie names, and the
// session cookie is all a browser ever held of the vault — the key is never stored
// or sent anywhere by this page. So "log out" does not remove the key from this
// tab's memory. That is Proton's own caveat and it applies here verbatim:
// "logging out of your Proton account doesn't remove the index." Lock does.
//
// WHAT IS DELIBERATELY NOT HERE. There is no search. Under E2EE the server cannot
// search (Proton: "prohibitive very quickly") and the shipped answers are a
// client-side index that "doesn't scale" or none; the design names v1 as list and
// open, so the absence is a decision and not a gap. There is also no restore: a
// browser cannot write a device's SQLite, so the export writes a FILE and the
// device does the rest (ADR 0007 Decision 11).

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

// SYNC_KDF_VERSION_V1 is the KDF generation this file can derive: PBKDF2-HMAC-
// SHA-256, which docs/api-v1.md section 9 names as what `kdf_version` 1 means.
//
// IT IS NOT A ROUND COUNT AND IT IS NOT A FLOOR. TestSyncJSNeverHardcodesTheIterationCount
// forbids a derivation COST in this file, and this is not one: the round count is
// read out of the row's own `kdf_params` on every unlock, while the generation is
// the answer to a different question — CAN this page derive from this row at all —
// and it has to be a literal here because a browser cannot import the Go constant
// that defines it. The literal is a NAME FOR ONE, not a bound on any value: every
// version this page cannot derive refuses with the same sentence, so a second
// generation is a change to the server rather than an edit here.
var SYNC_KDF_VERSION_V1 = 1;

// SYNC_MAX_EXPORT_RECORDS is the export route's own cap on `records=` parameters,
// internal/web's maxExportRecords, and it is used for ONE thing: telling a failed
// fetch apart by CAUSE. The route answers 400 for "no ids named" and for "more than
// this cap", so a request this file built with more ids than the cap named is a 400
// that means the snapshot is too big for one URL and nothing about the input being
// malformed — and a page that only ever printed "HTTP 400" left a human with a
// capped corpus believing their snapshot was broken rather than oversized.
//
// IT IS A COPY OF THE SERVER'S NUMBER AND IT CANNOT BE READ OUT OF THE PAGE,
// which is the opposite of the iteration count's rule and worth stating so the
// difference is not read as an inconsistency: the round count changes per row and
// rides on the row, whereas this cap is a property of the route. The cost of the
// copy is bounded by what it is used for — a wrong number only changes WHICH
// sentence a 400 prints, never whether the request is sent or whether it succeeds.
// It is deliberately NOT 5,000, the manifest's row cap: the two numbers bound
// different reads, and a reader looking for where the table's 5,000 comes from wants
// the store's maxSyncManifestRows rather than this.
var SYNC_MAX_EXPORT_RECORDS = 500;

// state holds the vault key for the lifetime of this page, and NOTHING else about
// a key: no password, no wrapped key. Lock sets it back to null.
var state = {
  key: null, // CryptoKey | null — the derived AES-256-GCM key
  userID: null,
  iterations: 0,
  salt: null,
};

// --- the small DOM helpers, all of them by element (no inline handlers) --------

// el returns the element with the given id, or null.
function el(id) {
  return document.getElementById(id);
}

// setStatus writes a message into the status line. It is textContent and not
// innerHTML on purpose: a record id is user data, and a status line that parsed
// HTML would be an injection in a file whose whole job is to touch user data.
function setStatus(message) {
  var node = el("sync-status");
  if (node) {
    node.textContent = message;
  }
}

// base64ToBytes decodes the export/pull's base64 into bytes. WebCrypto wants a
// BufferSource, and the wire carries base64 because JSON cannot carry bytes.
function base64ToBytes(value) {
  var binary = atob(value);
  var bytes = new Uint8Array(binary.length);
  for (var i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

// SYNC_EXPORT_PATH is the export route this file fetches, and it is a LITERAL
// rather than a constant read out of the page because the page does not render it:
// the export FORM on sync.html posts a plain GET to {{$.BaseURL}}/sync/export, and
// duplicating that path here is the one place the two must agree. routes.go's
// syncExportPath is the server's half of the same string, and
// TestSyncPageCarriesNoInlineScript asserts the page's form action carries it.
var SYNC_EXPORT_PATH = "/sync/export";

// --- WebCrypto: the derivation and the open -----------------------------------

// assertSubtle fails VISIBLY when crypto.subtle is undefined, which is what
// plaintext HTTP looks like. WebCrypto is only exposed to potentially trustworthy
// origins, so over http:// every one of these calls is unavailable.
//
// IT MUST NOT BE A SILENT NO-OP. A silent failure here would look exactly like a
// wrong password — the user would keep typing into a page that was never going to
// decrypt — which is the failure mode ADR 0007 Decision 10 names as the reason
// HTTPS became a hard dependency. Vaultwarden's web-build patch prints "This
// browser requires HTTPS to use the web vault" and says the same thing louder.
function assertSubtle() {
  if (typeof crypto === "undefined" || !crypto.subtle) {
    setStatus(
      "This browser cannot open a vault here: crypto.subtle is unavailable, " +
        "which is what plaintext HTTP looks like. Load lever over HTTPS and " +
        "reload this page."
    );
    throw new Error("webcrypto unavailable");
  }
}

// deriveVaultKey derives the AES-256-GCM key with PBKDF2-HMAC-SHA256 at the
// iteration count the server reported. The count is an ARGUMENT and never a
// constant in this file — see the header.
async function deriveVaultKey(password, salt, iterations) {
  assertSubtle();
  var material = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    { name: "PBKDF2" },
    false,
    ["deriveBits"]
  );
  var bits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt: salt,
      iterations: iterations,
      hash: "SHA-256",
    },
    material,
    SYNC_VAULT_KEY_BITS
  );
  return crypto.subtle.importKey(
    "raw",
    bits,
    { name: "AES-GCM" },
    false,
    ["decrypt"]
  );
}

// buildRecordAAD builds sync.buildRecordAAD's layout in JS:
// formatVersion(1) ‖ uint32-be(len(userID)) ‖ userID ‖ uint32-be(len(recordID))
// ‖ recordID. BOTH length prefixes are mandatory: without them ("ab","c") and
// ("a","bc") concatenate to the same bytes, and the AAD is authenticated, so two
// records would authenticate under one AAD. The strings are UTF-8 encoded, which
// is what Go's len() counts and what TextEncoder produces.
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

// rowFor finds the table row for one record id.
//
// IT MATCHES BY IDENTITY RATHER THAN BY A SELECTOR, and the reason is that a
// selector is the one place a record id becomes SYNTAX. Record ids are Archimedes
// row keys rather than free text, but building `tr[data-record-id="…"]` by
// concatenation means an unexpected quote ends the attribute and the query either
// throws or matches a different row — and "a different row" is the failure this
// file must not have, because the row it writes the opened size into is the row a
// human reads.
function rowFor(recordID) {
  var rows = document.querySelectorAll("tbody tr[data-record-id]");
  for (var i = 0; i < rows.length; i += 1) {
    if (rows[i].dataset.recordId === recordID) {
      return rows[i];
    }
  }
  return null;
}

// --- the unlock and lock controls ---------------------------------------------

// unlock derives the key from the password field and remembers it in memory.
// Nothing here is sent anywhere: the password goes into PBKDF2 in this tab and
// the result stays in `state.key`.
//
// THE PASSWORD IS READ OUT OF A FORM FIELD THE PAGE RENDERS. There is no
// enrollment form on this page — ADR 0007's enrollment is "the user types the
// password on each device", and a browser has no device credential to enroll with
// — so what this derives is the key a DEVICE already wrapped, from the password the
// human typed here. A human with no wrapped key has nothing to unlock; the page
// hides this control rather than letting it fail.
async function unlock() {
  var passwordNode = el("sync-password");
  var saltNode = el("sync-kdf-salt");
  var paramsNode = el("sync-kdf-params");
  var versionNode = el("sync-kdf-version");
  if (!passwordNode || !saltNode || !paramsNode || !versionNode) {
    return;
  }

  // THE KDF GENERATION IS THE FIRST THING CHECKED, BEFORE THE SALT IS DECODED AND
  // LONG BEFORE ANY DERIVATION, and docs/api-v1.md section 9 is the rule this line
  // follows: `kdf_version` tells a client which KDF produced the row — 1 is
  // PBKDF2-HMAC-SHA-256 — and it is to be read BEFORE `kdf_params`, "to know
  // whether you can derive from this row at all".
  //
  // WHY REJECTING EARLY IS THE WHOLE POINT. PBKDF2 answers a key for every
  // (password, salt, round count) triple, so deriving from a row this page cannot
  // derive from ends in one GCM failure that reads exactly like a wrong password.
  // Paying ~600,000 rounds first and then reporting "The vault key could not be
  // derived from that password." would tell every human with a v2 vault that they
  // had forgotten their own password — the failure sync.js's own header and
  // ADR 0007 Decision 10 name as the one this design must not produce. So the page
  // spends nothing and says the true reason instead.
  //
  // IT IS NOT A FLOOR AND NOT A POLICY. The set of derivable generations is the
  // server's to define; this file recognises the one it implements and refuses
  // every other value with the same sentence, including 0, which is not a version
  // any row carries — `PUT /v1/sync/vault` refuses an explicit 0 and defaults an
  // absent one to 1, so a 0 here is a page that was rendered without a vault-key
  // row rather than a vault.
  var kdfVersion = Number(versionNode.textContent);
  if (kdfVersion !== SYNC_KDF_VERSION_V1) {
    setStatus(
      "This vault was created with a KDF version this page cannot derive from " +
        "yet; update lever."
    );
    return;
  }

  var salt;
  var params;
  try {
    // BOTH READS ARE textContent, AND THE SALT'S IS THE ONE THAT SHIPPED WRONG: it
    // read the element's `.value` property, which a <div> does not have. Both
    // derivation inputs are rendered as hidden <div>s by sync.html, and an element
    // without that property yields undefined — which atob then coerces to a string
    // and rejects. The throw landed in this very try, so the user was shown "This
    // page's key parameters are unreadable", a sentence about the line BELOW the one
    // that was broken, and the unlock control was inert in every browser regardless
    // of password. textContent is what the adjacent params line already used and
    // what a hidden div carries.
    //
    // THE VERSION READ IS NOT IN THIS TRY, ON PURPOSE: a throw in here says "the
    // page's key parameters are unreadable", and a page with no version node has a
    // DIFFERENT problem — it is the guard at the top of this function that answers
    // it, not a message about parameters this row's own reader cannot parse.
    //
    // TestTheDOMPropertiesSyncJSReadsAreTheOnesTheTagCarries is the seam pin: it
    // pairs every id el() looks up against the tag that element is in sync.html, so
    // a `.value` on anything that is not an input/select/textarea fails a test.
    salt = base64ToBytes(saltNode.textContent);
    params = JSON.parse(paramsNode.textContent || "{}");
  } catch (err) {
    setStatus("This page's key parameters are unreadable; reload the page.");
    return;
  }

  // THE ITERATION COUNT IS READ OUT OF THE PAGE THE SERVER RENDERED, never
  // assumed. A row wrapped at a v2 count, or at a count Task 8 re-measures, has to
  // be openable at the count it was wrapped at — and this file has no way to
  // discover a wrong guess other than failing to decrypt.
  //
  // WHAT IS CHECKED IS THE SHAPE AND NOT THE SIZE, and the distinction is
  // load-bearing twice over. It is load-bearing because a FLOOR IS NOT THIS
  // FILE'S CALL: the round count is the wrapping machine's decision (internal/sync's
  // PBKDF2Iterations), and a second opinion here could only ever disagree with it —
  // a floor above the real count would refuse to open a vault that is perfectly
  // openable, which is a worse failure than the one it guards, because the human
  // would read it as "wrong password" and conclude they had forgotten it. It is
  // load-bearing because a floor is also a HARDCODED NUMBER IN THIS FILE, which is
  // the thing this file's header forbids: the day the count is re-measured upward,
  // a floor left behind is drift nobody notices until it locks somebody out.
  //
  // So the only refusal here is "there is no count to derive at", and the reason
  // that case is worth a message rather than a failure to decrypt is that its cause
  // is knowable and actionable: the row was written before the count was recorded,
  // and re-wrapping from a device fixes it. `iterations <= 0` is not a policy floor
  // either — PBKDF2 at zero rounds is not a derivation, it is the password itself.
  var iterations = Number(params.iterations);
  if (!Number.isInteger(iterations) || iterations <= 0) {
    setStatus(
      "This row carries no PBKDF2 iteration count, so the vault key cannot be " +
        "derived here. It was wrapped before the count was recorded; re-wrap it " +
        "from a device."
    );
    return;
  }
  if (salt.length === 0) {
    // A salt is not a secret (0007 section 11) and an empty one is not a value
    // PBKDF2 can work with: deriving anyway would give every such user the same
    // key. internal/sync refuses it with errShortSalt for the same reason, and a
    // browser has no sentinel to compare against, so it says so here.
    setStatus(
      "This row carries no salt, so the vault key cannot be derived here. " +
        "Re-wrap it from a device."
    );
    return;
  }

  // THE DERIVATION IS THE LAST THING THIS FUNCTION DOES, and the order above it is
  // the whole design rather than a reading order: the KDF GENERATION is checked
  // first (a generation this page cannot derive is not a wrong password), then the
  // SHAPE of the count and the salt (a missing input is not a wrong password either),
  // and only then does the tab spend ~600,000 rounds. Everything before this line is
  // a cause the page can NAME, and each of them returns instead of falling through —
  // which is what keeps the sentence below meaning one thing.
  try {
    state.key = await deriveVaultKey(passwordNode.value, salt, iterations);
  } catch (err) {
    // assertSubtle already said the HTTPS sentence and threw; anything else here
    // is a bad password or an unopenable wrapped key, and both read the same.
    if (typeof crypto !== "undefined" && crypto.subtle) {
      setStatus("The vault key could not be derived from that password.");
    }
    return;
  }

  // THE FIELDS ARE SET ONLY AFTER THE KEY EXISTS. Assigning state.userID,
  // state.iterations and state.salt first would leave the module looking unlocked
  // on the path above that returns, which is the one state a stale module must
  // never be in.
  state.userID = passwordNode.dataset.userID || null;
  state.iterations = iterations;
  state.salt = salt;
  passwordNode.value = "";
  var lockButton = el("sync-lock");
  if (lockButton) {
    lockButton.hidden = false;
  }
  setStatus("Unlocked. The key is held in memory only and is dropped by Lock.");
}

// lock drops the key. This is the ONLY control that does: signing out clears the
// session cookie and the session row and never touches a key, because this page
// never sent one anywhere. Proton's caveat is the reason the button exists.
function lock() {
  state.key = null;
  state.userID = null;
  state.iterations = 0;
  state.salt = null;
  var lockButton = el("sync-lock");
  if (lockButton) {
    lockButton.hidden = true;
  }
  setStatus("Locked. The vault key was dropped from this tab.");
}

// openRecords decrypts every record in the table. It reports COUNTS and SIZES and
// never writes a record's plaintext into the page: a table that rendered corpus
// text would turn this page into the one place a user's content is displayed, and
// the design's browser surface is browse and export.
//
// IT NEEDS THE SEALED BLOBS, and the page does not carry them — the browse table
// is metadata only. So the blobs are fetched from the export route, which is the
// same route the browser's own "download" button uses: one route, one content
// type, one body. That is why a failed fetch is reported rather than swallowed.
async function openRecords() {
  if (!state.key) {
    setStatus("Unlock with your encryption password first.");
    return;
  }
  var ids = [];
  var rows = document.querySelectorAll("tbody tr[data-record-id]");
  for (var i = 0; i < rows.length; i += 1) {
    ids.push(rows[i].dataset.recordId);
  }
  if (ids.length === 0) {
    setStatus("There is nothing to open.");
    return;
  }

  var query = ids
    .map(function (id) {
      return "records=" + encodeURIComponent(id);
    })
    .join("&");
  var response;
  try {
    response = await fetch(SYNC_EXPORT_PATH + "?" + query, { credentials: "same-origin" });
  } catch (err) {
    setStatus("The sealed records could not be fetched.");
    return;
  }
  if (!response.ok) {
    // THE CAP IS NAMED WHEN THIS REQUEST TRIPPED IT, and the condition is the one
    // this file already knows: the ids came out of the rendered table, so the
    // request this file built with more ids than the route accepts is a 400 that
    // means the snapshot is too big for ONE URL rather than one that means the
    // input was malformed. The route refuses with one fixed sentence for both
    // causes — a second message server-side would tell a prober which of two
    // guards it tripped — so the distinction is drawn here, where the caller knows
    // what it sent. The count is this page's OWN and is not a claim about the
    // corpus: a manifest capped by the store renders a capped table, and the page
    // says "showing the first N of more" when it is.
    if (ids.length > SYNC_MAX_EXPORT_RECORDS) {
      setStatus(
        "This table holds " +
          ids.length +
          " records and the export route accepts at most " +
          SYNC_MAX_EXPORT_RECORDS +
          " ids in one request, so lever answered HTTP " +
          response.status +
          ". Open the records in slices rather than all at once."
      );
      return;
    }
    setStatus("The sealed records could not be fetched (HTTP " + response.status + ").");
    return;
  }
  var text;
  try {
    text = await response.text();
  } catch (err) {
    setStatus("The sealed records could not be read.");
    return;
  }

  var opened = 0;
  var failed = 0;
  var lines = text.split("\n");
  for (var j = 0; j < lines.length; j += 1) {
    var line = lines[j];
    if (line.trim() === "") {
      continue;
    }
    var record;
    try {
      record = JSON.parse(line);
    } catch (err) {
      failed += 1;
      continue;
    }
    try {
      var decoded = await openRecord(
        state.key,
        state.userID,
        record.record_id,
        base64ToBytes(record.payload)
      );
      opened += 1;
      // The decoded LENGTH, not the decoded text. See the doc above.
      var row = rowFor(record.record_id);
      if (row) {
        row.dataset.openedBytes = String(new TextEncoder().encode(decoded).length);
      }
    } catch (err) {
      failed += 1;
    }
  }
  setStatus(
    "Opened " + opened + " of " + (opened + failed) + " records." +
      (failed > 0 ? " " + failed + " did not open with this key." : "")
  );
}

// wire attaches every listener by element. It is called on DOMContentLoaded
// because the template loads this file with `defer`, which runs it after the
// document is parsed — the guard is for the case where that changes.
function wire() {
  var unlockButton = el("sync-unlock");
  var lockButton = el("sync-lock");
  var openButton = el("sync-open");
  if (unlockButton) {
    unlockButton.addEventListener("click", function () {
      unlock();
    });
  }
  if (lockButton) {
    lockButton.addEventListener("click", function () {
      lock();
    });
  }
  if (openButton) {
    openButton.addEventListener("click", function () {
      openRecords();
    });
  }
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", wire);
} else {
  wire();
}