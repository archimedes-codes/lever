// sync_dom_test.js — executes the DOM/fetch/state half of the browser asset
// internal/web/static/sync-dom.js under Node's built-in test runner, with a
// minimal fake document, fetch and DOM nodes. No npm packages: node:test,
// node:vm, node:assert and Node 22's globalThis.crypto are the whole toolchain.
//
// WHY THIS FILE LIVES BESIDE sync_crypto_test.js AND NOT IN static/: render.go's
// `//go:embed static/*.js` embeds everything under static/, so a test placed
// there would ship in the binary. Both test files sit beside render.go, are
// never embedded, and are run by `node --test` — the `test-js` Make target and
// the CI step call them both.
//
// WHY IT LOADS sync.js FIRST. sync-dom.js is a classic script, not a module: it
// calls base64ToBytes, buildRecordAAD, unwrapVaultKey and the SYNC_* constants
// that sync.js defines, and sync.html loads the two with `defer` in that order.
// The harness therefore runs sync.js UNCHANGED in the VM context first, then
// sync-dom.js UNCHANGED, exactly as the browser would. A test that reimplemented
// the pure helpers would agree with itself no matter what the assets said.
//
// THE FAKE DOM IS MINIMAL BY DESIGN. It provides only what sync-dom.js touches:
// document.getElementById, document.querySelectorAll, document.readyState,
// document.addEventListener, and per-node value/textContent/dataset/hidden/
// addEventListener. It is not a DOM implementation — it is the seam the asset
// reads, and each test builds the nodes its scenario needs.
//
// WHAT IS PINNED HERE (the state contract sync-dom.js's header states):
//
//   - the password field is cleared the moment it is read, on EVERY path —
//     success, delivery failure, KDF/params failure and unwrap failure alike;
//   - state.key stays null on every failure path;
//   - lock() clears state.key, state.userID, state.iterations and state.salt;
//   - a successful unlock assigns ONLY the unwrapped, non-extractable,
//     decrypt-only AES-GCM key to state.key — never the derived wrapping key,
//     never the raw bytes, never the wrapped blob.
//
// The Go static contract tests (static_dom_contract_test.go) remain the seam
// checks that pin which element ids and properties the asset reads; this file
// pins the runtime behaviour those reads produce.

"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

// loadBrowserAssets builds a VM context with the browser globals the two assets
// need, runs static/sync.js then static/sync-dom.js UNCHANGED, and returns
// { context, document, fetchCalls } so a test can drive the fake DOM and inspect
// what the asset fetched.
//
// The fake document is built per test by makeDocument(); the context is created
// with a placeholder that the test replaces before running the assets, because
// sync-dom.js's bootstrap reads document.readyState at load time.
function loadBrowserAssets(document, fetchImpl) {
  const context = vm.createContext({
    crypto: globalThis.crypto,
    atob: globalThis.atob,
    btoa: globalThis.btoa,
    TextEncoder,
    TextDecoder,
    Uint8Array,
    DataView,
    console,
    document,
    fetch: fetchImpl,
  });
  const syncPath = path.join(__dirname, "static", "sync.js");
  const domPath = path.join(__dirname, "static", "sync-dom.js");
  vm.runInContext(fs.readFileSync(syncPath, "utf8"), context, { filename: "sync.js" });
  vm.runInContext(fs.readFileSync(domPath, "utf8"), context, { filename: "sync-dom.js" });
  return context;
}

// makeNode builds one fake DOM node with the properties sync-dom.js reads.
function makeNode(overrides) {
  return Object.assign(
    {
      value: "",
      textContent: "",
      hidden: false,
      dataset: {},
      listeners: {},
      addEventListener(event, fn) {
        this.listeners[event] = fn;
      },
    },
    overrides
  );
}

// makeDocument builds the fake document for one scenario. ids maps element id to
// a node (or to a partial that makeNode fills in); rows is the array
// querySelectorAll("tbody tr[data-record-id]") answers.
function makeDocument(ids, rows) {
  const byId = {};
  for (const [id, node] of Object.entries(ids)) {
    byId[id] = node instanceof Object && "addEventListener" in node ? node : makeNode(node);
  }
  return {
    readyState: "complete",
    getElementById(id) {
      return byId[id] || null;
    },
    querySelectorAll(selector) {
      return selector === "tbody tr[data-record-id]" ? rows || [] : [];
    },
    addEventListener() {},
    _byId: byId,
  };
}

// standardNodes builds the full set of nodes sync-dom.js's unlock() reads, with
// the derivation inputs set to the values a v1 row carries. The password node
// carries data-user-id, which the AAD is built from.
function standardNodes(overrides) {
  const o = overrides || {};
  return {
    "sync-password": makeNode({
      value: o.password !== undefined ? o.password : "correct-horse-battery-staple",
      dataset: { userID: o.userID !== undefined ? o.userID : "user-0123456789abcdef" },
    }),
    "sync-kdf-salt": makeNode({ textContent: o.salt !== undefined ? o.salt : "bGV2ZXItd2lyZS12ZWN0b3Itc2FsdA==" }),
    "sync-kdf-params": makeNode({
      textContent:
        o.params !== undefined ? o.params : JSON.stringify({ iterations: o.iterations || 1000 }),
    }),
    "sync-kdf-version": makeNode({ textContent: String(o.version !== undefined ? o.version : 1) }),
    "sync-status": makeNode({}),
    "sync-lock": makeNode({ hidden: true }),
    "sync-unlock": makeNode({}),
    "sync-open": makeNode({}),
  };
}

// FIXTURE is the same non-secret wire vector sync_crypto_test.js pins: the
// wrapped blob opens to the pinned 32-byte vault key under this password, salt,
// iterations and user id. Reusing it means the DOM test's success path exercises
// the real unwrapVaultKey, not a stub.
const FIXTURE = {
  password: "correct-horse-battery-staple",
  userID: "user-0123456789abcdef",
  saltBase64: "bGV2ZXItd2lyZS12ZWN0b3Itc2FsdA==",
  iterations: 1000,
  wrappedKeyBase64:
    "AAECAwQFBgcICQoLZxR54MJU2bUYlzGoefxqqf0ChA7eS5nUM0QDGINXxzV01pGNMRoSAf6S1FDY3bnX",
};

// okDelivery builds a fetch response that answers the delivery route's success
// shape: wrapped_key and has_vault_key, and nothing else.
function okDelivery(wrappedKeyBase64, hasVaultKey) {
  return {
    ok: true,
    status: 200,
    json: async () => ({ wrapped_key: wrappedKeyBase64, has_vault_key: hasVaultKey }),
  };
}

// --- the harness ---------------------------------------------------------------

test("the VM context loads both assets and exposes the DOM half", () => {
  const document = makeDocument(standardNodes(), []);
  const context = loadBrowserAssets(document, async () => okDelivery(FIXTURE.wrappedKeyBase64, true));
  assert.equal(typeof context.unlock, "function");
  assert.equal(typeof context.lock, "function");
  assert.equal(typeof context.openRecords, "function");
  assert.equal(typeof context.state, "object");
  assert.equal(context.state.key, null);
  assert.equal(context.SYNC_VAULT_KEY_PATH, "/sync/vault-key");
  // The pure half loaded first, so its helpers are visible to the DOM half.
  assert.equal(typeof context.base64ToBytes, "function");
  assert.equal(typeof context.unwrapVaultKey, "function");
});

// --- password cleared on every path --------------------------------------------

test("unlock clears the password field on success", async () => {
  const nodes = standardNodes({ password: FIXTURE.password });
  const document = makeDocument(nodes, []);
  const context = loadBrowserAssets(document, async () => okDelivery(FIXTURE.wrappedKeyBase64, true));

  await context.unlock();

  assert.equal(
    nodes["sync-password"].value,
    "",
    "the password field must be cleared the moment it is read, on the success path too"
  );
  assert.notEqual(context.state.key, null, "a successful unlock must assign state.key");
});

test("unlock clears the password field when the delivery fetch fails", async () => {
  const nodes = standardNodes({ password: FIXTURE.password });
  const document = makeDocument(nodes, []);
  const context = loadBrowserAssets(document, async () => {
    throw new Error("network down");
  });

  await context.unlock();

  assert.equal(nodes["sync-password"].value, "", "the password must be cleared even when fetch throws");
  assert.equal(context.state.key, null, "state.key must stay null on a delivery failure");
  assert.match(nodes["sync-status"].textContent, /could not be fetched/);
});

test("unlock clears the password field when the delivery answers not-ok", async () => {
  const nodes = standardNodes({ password: FIXTURE.password });
  const document = makeDocument(nodes, []);
  const context = loadBrowserAssets(document, async () => ({ ok: false, status: 503 }));

  await context.unlock();

  assert.equal(nodes["sync-password"].value, "", "the password must be cleared on a non-ok response");
  assert.equal(context.state.key, null);
  assert.match(nodes["sync-status"].textContent, /HTTP 503/);
});

test("unlock clears the password field when there is no enrolled vault key", async () => {
  const nodes = standardNodes({ password: FIXTURE.password });
  const document = makeDocument(nodes, []);
  const context = loadBrowserAssets(document, async () => okDelivery("", false));

  await context.unlock();

  assert.equal(nodes["sync-password"].value, "");
  assert.equal(context.state.key, null);
  assert.match(nodes["sync-status"].textContent, /no enrolled vault key/);
});

test("unlock clears the password field when the KDF version is not derivable", async () => {
  const nodes = standardNodes({ password: FIXTURE.password, version: 2 });
  const document = makeDocument(nodes, []);
  const context = loadBrowserAssets(document, async () => okDelivery(FIXTURE.wrappedKeyBase64, true));

  await context.unlock();

  assert.equal(nodes["sync-password"].value, "", "the password must be cleared before the KDF check returns");
  assert.equal(context.state.key, null);
  assert.match(nodes["sync-status"].textContent, /KDF version/);
});

test("unlock clears the password field when the params are unreadable", async () => {
  const nodes = standardNodes({ password: FIXTURE.password, params: "{not json" });
  const document = makeDocument(nodes, []);
  const context = loadBrowserAssets(document, async () => okDelivery(FIXTURE.wrappedKeyBase64, true));

  await context.unlock();

  assert.equal(nodes["sync-password"].value, "");
  assert.equal(context.state.key, null);
  assert.match(nodes["sync-status"].textContent, /parameters are unreadable/);
});

test("unlock clears the password field when the iteration count is missing", async () => {
  const nodes = standardNodes({ password: FIXTURE.password, params: JSON.stringify({}) });
  const document = makeDocument(nodes, []);
  const context = loadBrowserAssets(document, async () => okDelivery(FIXTURE.wrappedKeyBase64, true));

  await context.unlock();

  assert.equal(nodes["sync-password"].value, "");
  assert.equal(context.state.key, null);
  assert.match(nodes["sync-status"].textContent, /no PBKDF2 iteration count/);
});

test("unlock clears the password field when the unwrap fails (wrong password)", async () => {
  const nodes = standardNodes({ password: "not-the-password" });
  const document = makeDocument(nodes, []);
  const context = loadBrowserAssets(document, async () => okDelivery(FIXTURE.wrappedKeyBase64, true));

  await context.unlock();

  assert.equal(nodes["sync-password"].value, "", "the password must be cleared even when unwrap rejects");
  assert.equal(context.state.key, null, "state.key must stay null when the unwrap fails");
  assert.match(nodes["sync-status"].textContent, /Wrong password or unopenable vault/);
});

test("unlock clears the password field when the wrapped key is empty", async () => {
  const nodes = standardNodes({ password: FIXTURE.password });
  const document = makeDocument(nodes, []);
  const context = loadBrowserAssets(document, async () => okDelivery("", true));

  await context.unlock();

  assert.equal(nodes["sync-password"].value, "");
  assert.equal(context.state.key, null);
  assert.match(nodes["sync-status"].textContent, /carried no wrapped key/);
});

// --- state.key stays null on failures ------------------------------------------

test("state.key remains null across every failure arm", async () => {
  const scenarios = [
    { name: "fetch throws", fetch: async () => { throw new Error("x"); }, nodes: {} },
    { name: "not ok", fetch: async () => ({ ok: false, status: 500 }), nodes: {} },
    { name: "no row", fetch: async () => okDelivery("", false), nodes: {} },
    { name: "empty key", fetch: async () => okDelivery("", true), nodes: {} },
    { name: "bad kdf version", fetch: async () => okDelivery(FIXTURE.wrappedKeyBase64, true), nodes: { version: 9 } },
    { name: "bad params", fetch: async () => okDelivery(FIXTURE.wrappedKeyBase64, true), nodes: { params: "!!" } },
    { name: "no iterations", fetch: async () => okDelivery(FIXTURE.wrappedKeyBase64, true), nodes: { params: "{}" } },
    { name: "wrong password", fetch: async () => okDelivery(FIXTURE.wrappedKeyBase64, true), nodes: { password: "wrong" } },
  ];
  for (const s of scenarios) {
    const nodes = standardNodes(s.nodes);
    const document = makeDocument(nodes, []);
    const context = loadBrowserAssets(document, s.fetch);
    await context.unlock();
    assert.equal(context.state.key, null, `state.key must be null after: ${s.name}`);
    assert.equal(context.state.userID, null, `state.userID must be null after: ${s.name}`);
    assert.equal(context.state.iterations, 0, `state.iterations must be 0 after: ${s.name}`);
    assert.equal(context.state.salt, null, `state.salt must be null after: ${s.name}`);
  }
});

// --- lock clears everything -----------------------------------------------------

test("lock clears key, userID, iterations and salt", async () => {
  const nodes = standardNodes({ password: FIXTURE.password });
  const document = makeDocument(nodes, []);
  const context = loadBrowserAssets(document, async () => okDelivery(FIXTURE.wrappedKeyBase64, true));

  await context.unlock();
  assert.notEqual(context.state.key, null, "precondition: unlock succeeded");
  assert.equal(context.state.userID, FIXTURE.userID);
  assert.equal(context.state.iterations, FIXTURE.iterations);
  assert.notEqual(context.state.salt, null);
  assert.equal(nodes["sync-lock"].hidden, false, "a successful unlock shows the lock button");

  context.lock();

  assert.equal(context.state.key, null, "lock must drop the key");
  assert.equal(context.state.userID, null, "lock must drop the user id");
  assert.equal(context.state.iterations, 0, "lock must drop the iteration count");
  assert.equal(context.state.salt, null, "lock must drop the salt");
  assert.equal(nodes["sync-lock"].hidden, true, "lock hides the lock button");
  assert.match(nodes["sync-status"].textContent, /Locked/);
});

// --- successful unlock assigns only the unwrapped decrypt-only key --------------

test("a successful unlock assigns only the unwrapped non-extractable decrypt-only key", async () => {
  const nodes = standardNodes({ password: FIXTURE.password });
  const document = makeDocument(nodes, []);
  const context = loadBrowserAssets(document, async () => okDelivery(FIXTURE.wrappedKeyBase64, true));

  await context.unlock();

  const key = context.state.key;
  assert.notEqual(key, null, "state.key must be assigned");
  assert.equal(key.type, "secret");
  assert.equal(key.algorithm.name, "AES-GCM");
  assert.equal(key.algorithm.length, 256);
  assert.equal(key.extractable, false, "the vault key must be non-extractable");
  assert.deepEqual(Array.from(key.usages), ["decrypt"], "the vault key must carry only decrypt");
  assert.equal(context.state.userID, FIXTURE.userID);
  assert.equal(context.state.iterations, FIXTURE.iterations);
  assert.notEqual(context.state.salt, null);
  assert.match(nodes["sync-status"].textContent, /Unlocked/);
});

test("the assigned key opens the pinned sealed record", async () => {
  // The record vector is the same one sync_crypto_test.js pins: the unwrapped
  // vault key from FIXTURE opens it. This proves state.key holds the UNWRAPPED
  // vault key, not the derived wrapping key — a wrapping key would fail the
  // record AAD.
  const nodes = standardNodes({ password: FIXTURE.password });
  const document = makeDocument(nodes, []);
  const context = loadBrowserAssets(document, async () => okDelivery(FIXTURE.wrappedKeyBase64, true));

  await context.unlock();

  const recordPayloadBase64 =
    "ABEiM0RVZneImaq7oaSb2iEDaSRKDq9oH66uH01rxzl3SEGV/eZklbHGe9gM75pJkXnHNhwv57KhFUTxINq0SLgcdhLcRHAwks8jqQqkW6VR7l6Rfog=";
  const plaintext = await context.openRecord(
    context.state.key,
    FIXTURE.userID,
    "note-7f3a9c1e",
    context.base64ToBytes(recordPayloadBase64)
  );
  assert.equal(plaintext, '{"kind":"note","title":"wire vector","body":"fixed bytes"}');
});

// --- the delivery fetch target ---------------------------------------------------

test("unlock fetches the wrapped vault key from /sync/vault-key with same-origin credentials", async () => {
  const nodes = standardNodes({ password: FIXTURE.password });
  const document = makeDocument(nodes, []);
  const calls = [];
  const context = loadBrowserAssets(document, async (url, opts) => {
    calls.push({ url, opts });
    return okDelivery(FIXTURE.wrappedKeyBase64, true);
  });

  await context.unlock();

  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, "/sync/vault-key");
  assert.equal(calls[0].opts.credentials, "same-origin");
});
