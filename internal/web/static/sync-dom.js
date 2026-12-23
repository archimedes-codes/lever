// sync-dom.js — the browser's DOM, fetch and state half of total sync.
//
// THIS FILE IS THE SECOND of two external same-origin classic scripts. sync.js
// carries the pure WebCrypto helpers — strict base64, the AAD builder, the
// wrapping-key derivation, the vault-key unwrap and the record open — and this
// file carries everything that touches the page: the in-memory state, the DOM
// helpers, the fetches, the unlock/lock/openRecords controls and the listener
// bootstrap. The split exists because sync.js crossed the file-size breakpoint
// when the unwrap landed, and because a pure asset can be executed unchanged in
// node:vm by internal/web/sync_crypto_test.js while this half needs a browser for
// manual acceptance. The file is also executed unchanged in node:vm by
// internal/web/sync_dom_test.js against a minimal fake DOM.
//
// LOAD ORDER IS THE CONTRACT. sync.html loads sync.js first and this file
// second, both with `defer`, so every function this file calls — base64ToBytes,
// buildRecordAAD, unwrapVaultKey, openRecord and the SYNC_* constants — is
// already defined when this file's bootstrap runs. There are no ES modules: the
// CSP's `script-src 'self'` allows exactly these two external same-origin files
// and forbids the inline alternative, and TestSyncPageCarriesNoInlineScript pins
// that the page carries no inline script or handler.
//
// THE KEY LIVES IN MEMORY AND THE LOCK CONTROL IS THE ONLY THING THAT DROPS IT.
// state holds ONLY the unwrapped vault key — a non-extractable AES-GCM CryptoKey
// with the decrypt usage — and the user id and temporary KDF values the unlock
// path needed. It never holds the password, the raw key bytes or the wrapped
// blob, and nothing is written to localStorage, sessionStorage or IndexedDB.
// The password field is cleared the moment it is read, on every path including
// the failures. Reload, navigation and Lock discard the in-memory key; signing
// out does not, because this page never sent a key anywhere (Proton's own
// caveat, and the reason the Lock button exists).
//
// THE PASSWORD-DERIVED KEY IS NEVER THE RECORD KEY. The browser used to derive
// a key straight from the password and try it on the records; a device wraps a
// RANDOM 32-byte vault key under that derivation instead, so the derived key
// cannot open a device-enrolled corpus. unlock() therefore fetches the wrapped
// key from GET /sync/vault-key, unwraps it with the pure helper, and assigns the
// RESULT — the unwrapped vault key — to state.key. The wrapping key exists only
// inside unwrapVaultKey's own frame and is never stored here.
//
// ONE FAILURE SENTENCE FOR THE AUTHENTICATION FAILURE. A wrong password, a wrong
// user id and a corrupt blob all surface as one AES-GCM AuthenticationError, and
// this file reports them with one fixed sentence — "wrong password or
// unopenable vault" — rather than distinguishing causes. A distinct message per
// cause would answer "is this someone else's vault?" to anybody holding a blob,
// which is the same reason internal/sync has one ErrUnopenable.
//
// WHAT IS DELIBERATELY NOT HERE. There is no search, no restore, no persistent
// key storage and no forgotten-password recovery: the wrap is encrypted under
// the same password this page asks for, so it supplies ciphertext, not an
// independent recovery secret.

"use strict";

// SYNC_VAULT_KEY_PATH is the wrapped vault key delivery route this file fetches, and
// it is a LITERAL rather than a constant read out of the page because the page
// does not render it: the route exists so the browser does not have to be told
// its own path by markup. routes.go's syncVaultKeyPath is the server's half of
// the same string, and render_test.go's pinned route list is what keeps the two
// from drifting apart.
var SYNC_VAULT_KEY_PATH = "/sync/vault-key";

// SYNC_EXPORT_PATH is the export route this file fetches, and it is a LITERAL
// rather than a constant read out of the page because the page does not render
// it as a fetch target: the export FORM on sync.html posts a plain GET to
// {{$.BaseURL}}/sync/export, and duplicating that path here is the one place the
// two must agree. routes.go's syncExportPath is the server's half of the same
// string, and TestSyncPageCarriesNoInlineScript asserts the page's form action
// carries it.
var SYNC_EXPORT_PATH = "/sync/export";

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

// state holds the vault key for the lifetime of this page, and NOTHING else
// about a key: no password, no wrapped key, no raw bytes. Lock sets it back to
// null. userID is the owner the AAD is built from, read off the password field's
// data-user-id — the page renders it from the authenticated session's human, and
// there is no second owner field anywhere. iterations and salt are the temporary
// KDF values the unlock read off the page's hidden nodes; they are cleared with
// the key because they are derivation inputs, not key material, and holding them
// after Lock would leave the page looking half-unlocked.
var state = {
  key: null, // CryptoKey | null — the UNWRAPPED AES-256-GCM vault key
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

// --- the unlock and lock controls ---------------------------------------------

// unlock fetches the wrapped vault key, unwraps it with the password the human
// just typed, and remembers ONLY the unwrapped key in memory.
//
// THE PASSWORD IS CAPTURED AND CLEARED FIRST, ON EVERY PATH. The very next
// statement after the node guard reads passwordNode.value into a local and sets
// passwordNode.value = "" — before any fetch, before any validation, before any
// derivation. A failure anywhere below therefore cannot leave the password sitting
// in a form field, and the local is the only copy this function ever holds. It is
// never persisted, never logged and never sent anywhere but into PBKDF2 inside
// this tab.
//
// THE ORDER OF THE CHECKS IS THE WHOLE DESIGN, and each one returns instead of
// falling through, which is what keeps every sentence below meaning one thing:
//
//   1. the route's answer — can this human be delivered a wrapped key at all;
//   2. the KDF GENERATION — can this page derive from this row at all;
//   3. the SHAPE of the count and the salt — is there an input to derive with;
//   4. only then the derivation and the unwrap.
//
// Everything before step 4 is a cause the page can NAME, and paying ~600,000
// rounds before reporting one of them would turn a v2 vault or a missing count
// into a "wrong password" — the failure mode ADR 0007 Decision 10 names as the
// one this design must not produce.
async function unlock() {
  var passwordNode = el("sync-password");
  var saltNode = el("sync-kdf-salt");
  var paramsNode = el("sync-kdf-params");
  var versionNode = el("sync-kdf-version");
  if (!passwordNode || !saltNode || !paramsNode || !versionNode) {
    return;
  }

  // Capture the password and clear the field IMMEDIATELY — before anything else
  // in this function can return or throw. See the function header.
  var password = passwordNode.value;
  passwordNode.value = "";

  // THE ROUTE'S ANSWER COMES FIRST. The delivery route is the only place the
  // wrapped vault key exists in the browser's reach, and its boolean says whether a
  // row exists at all: an enrolled human gets has_vault_key true and the base64
  // blob, an unenrolled one gets false with an empty key. The page hides the
  // unlock control for the latter, but a stale page or a hand-built request can
  // still reach here, so the branch is answered rather than assumed.
  var delivery;
  try {
    var response = await fetch(SYNC_VAULT_KEY_PATH, { credentials: "same-origin" });
    if (!response.ok) {
      setStatus("The wrapped vault key could not be fetched (HTTP " + response.status + ").");
      return;
    }
    delivery = await response.json();
  } catch (err) {
    setStatus("The wrapped vault key could not be fetched or read.");
    return;
  }
  if (!delivery || delivery.has_vault_key !== true) {
    setStatus("There is no enrolled vault key to unlock on any device.");
    state.key = null;
    return;
  }
  var wrappedKeyBase64 = delivery.wrapped_key;
  if (typeof wrappedKeyBase64 !== "string" || wrappedKeyBase64.length === 0) {
    setStatus("The vault key delivery carried no wrapped key; reload the page.");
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
  // Paying ~600,000 rounds first and then reporting a password failure would tell
  // every human with a v2 vault that they had forgotten their own password — the
  // failure this design must not produce. So the page spends nothing and says the
  // true reason instead.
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
    // and rejects. textContent is what the adjacent params line already used and
    // what a hidden div carries. TestTheDOMPropertiesSyncJSReadsAreTheOnesTheTagCarries
    // is the seam pin: it pairs every id el() looks up against the tag that element
    // is in sync.html, so a `.value` on anything that is not an
    // input/select/textarea fails a test.
    //
    // base64ToBytes is strict: it validates the whole string against the standard
    // padded alphabet before atob, so a salt or wrapped key that arrived truncated
    // or with stray characters throws HERE as an unreadable parameter rather than
    // decoding to wrong bytes and failing later as a wrong password.
    salt = base64ToBytes(saltNode.textContent);
    params = JSON.parse(paramsNode.textContent || "{}");
  } catch (err) {
    setStatus("This page's key parameters are unreadable; reload the page.");
    return;
  }

  // THE ITERATION COUNT IS READ OUT OF THE PAGE THE SERVER RENDERED, never
  // assumed. A row wrapped at a v2 count, or at a count a later task re-measures,
  // has to be openable at the count it was wrapped at — and this file has no way
  // to discover a wrong guess other than failing to decrypt.
  //
  // WHAT IS CHECKED IS THE SHAPE AND NOT THE SIZE, and the distinction is
  // load-bearing twice over. It is load-bearing because a FLOOR IS NOT THIS
  // FILE'S CALL: the round count is the wrapping machine's decision
  // (internal/sync's PBKDF2Iterations), and a second opinion here could only ever
  // disagree with it — a floor above the real count would refuse to open a vault
  // that is perfectly openable, which is a worse failure than the one it guards,
  // because the human would read it as "wrong password" and conclude they had
  // forgotten it. It is load-bearing because a floor is also a HARDCODED NUMBER
  // IN THIS FILE, which is the thing the assets' headers forbid: the day the count
  // is re-measured upward, a floor left behind is drift nobody notices until it
  // locks somebody out.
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

  // THE OWNER IS THE PAGE'S data-user-id AND NOBODY ELSE'S. It is rendered from
  // the authenticated session's human, so the AAD the unwrap authenticates is
  // bound to the same identity the route delivered the key for. A missing
  // attribute would build the AAD without the user id and every unwrap would read
  // as a wrong password — the pairing test asserts the attribute exists.
  var userID = passwordNode.dataset.userID || null;
  if (!userID) {
    setStatus("This page does not carry the owner id the vault key is bound to; reload the page.");
    return;
  }

  // THE UNWRAP IS THE LAST THING THIS FUNCTION DOES, and the order above it is the
  // whole design rather than a reading order: the ROUTE's answer, then the KDF
  // GENERATION, then the SHAPE of the count and the salt, and only then does the
  // tab spend ~600,000 rounds. Everything before this line is a cause the page can
  // NAME, and each of them returns instead of falling through.
  try {
    // The pure helper throws or rejects on every failure — a malformed base64, a
    // short blob, a wrong password, a wrong owner, a corrupt tag, a plaintext that
    // is not 32 bytes, or WebCrypto itself being unavailable. They all land here.
    var key = await unwrapVaultKey(password, userID, wrappedKeyBase64, saltNode.textContent, iterations);
    // ASSIGN THE KEY ONLY AFTER THE IMPORT SUCCEEDED. state.key is the unwrapped
    // vault key — never the derived wrapping key, which exists only inside the
    // pure helper's frame — and assigning it before the await would leave the page
    // looking unlocked on a path that returned an error.
    state.key = key;
  } catch (err) {
    // assertSubtle's throw is the one failure with a DIFFERENT cause: WebCrypto is
    // unavailable, which is what plaintext HTTP looks like (ADR 0007 Decision 10).
    // A silent no-op here would look exactly like a wrong password — the user would
    // keep typing into a page that was never going to decrypt — so the HTTPS
    // sentence is reported instead of the authentication one.
    if (err && err.message && err.message.indexOf("crypto.subtle is unavailable") !== -1) {
      setStatus(
        "This browser cannot open a vault here: crypto.subtle is unavailable, " +
          "which is what plaintext HTTP looks like. Load lever over HTTPS and " +
          "reload this page."
      );
      return;
    }
    // Everything else — wrong password, wrong owner, corrupt blob, a plaintext of
    // the wrong length — is ONE failure with ONE sentence. Distinguishing them
    // would answer "is this someone else's vault?" to anybody holding a blob.
    setStatus("Wrong password or unopenable vault.");
    return;
  }

  // THE REMAINING FIELDS ARE SET ONLY AFTER THE KEY EXISTS, in the same order the
  // old derive-and-store path used: a page that assigns userID or the KDF values
  // first would look unlocked on the paths above that returned.
  state.userID = userID;
  state.iterations = iterations;
  state.salt = salt;
  var lockButton = el("sync-lock");
  if (lockButton) {
    lockButton.hidden = false;
  }
  setStatus("Unlocked. The key is held in memory only and is dropped by Lock.");
}

// lock drops the key. This is the ONLY control that does: signing out clears the
// session cookie and the session row and never touches a key, because this page
// never sent one anywhere. Proton's caveat is the reason the button exists.
//
// IT CLEARS THE TEMPORARY KDF STATE TOO, not just the key: iterations and salt are
// derivation inputs the unlock read off the page, and holding them after the key
// is gone would leave the page looking half-unlocked — the one state a stale page
// must never be in.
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
//
// THE KEY IT PASSES IS state.key — the UNWRAPPED vault key, never a key derived
// straight from the password. The record format is unchanged: openRecord splits
// the blob's own nonce and authenticates with the record AAD, exactly as the
// device side sealed it.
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
