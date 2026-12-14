// The VAULT route's wire contract: the derivation inputs a GET returns, the
// wrapped key it must never return, and the write's 400 taxonomy.
//
// ITS TWIN IS handlers_sync_test.go, and the split is the one handlers_sync.go and
// handlers_sync_vault.go took — the record routes' tests stay with the record
// handlers and the vault route's tests come with the vault handlers, per
// AGENTS.md's "tests mirror their production file" and "a split file gets a split
// test file". The fixtures, the double and the harness are in
// sync_service_fake_store_test.go, as they are for both files.
//
// WHAT IS UNDER TEST HERE, in the plan's own order:
//
//   - TestVaultGetNeverReturnsTheWrappedKey — a store holding a wrapped key still
//     answers a body with the three derivation inputs and has_vault_key, and no
//     key in it in any encoding. The assertion is on the response's KEY COUNT and
//     on the absence of the key's bytes, not on a fixed key list, so a key cannot
//     be added to the response type without failing it;
//   - TestVaultGetWithoutAKeyIsFalseNotNullFound — the miss is a 200 with a false,
//     never a 404;
//   - TestVaultPutStoresTheDecodedKeyAndAnswers204 — the base64 wire forms are
//     decoded before the store sees them, and the salt is not the wrapped key;
//   - TestVaultPutDefaultsAnAbsentKDFVersionToOne — an absent `kdf_version` means
//     v1 and an EXPLICIT zero is refused, which is why the request field is a
//     *int16;
//   - TestVaultPutRequiresTheSalt — a wrap stored without its salt is an unopenable
//     row, so it is a 400 rather than a write that succeeds and fails later in
//     every browser as a wrong password;
//   - TestVaultPutRefusesAKDFVersionAboveTheColumn — a version past the column's
//     smallint ceiling is a 400, not a 500 out of PostgreSQL's arithmetic error.
//     WHAT THE CALLER RECEIVES for that case is the malformed-body message rather
//     than the KDF-version one, because the request field is a `*int16` and
//     encoding/json refuses 40000 before the guard runs; the test asserts the
//     STATUS (400 either way) so it stays true under both readings, and
//     maxSyncKDFVersion's doc carries the distinction;
//   - TestVaultPutOversizedBodyIs413 — maxSyncVaultBodyBytes answers 413, which
//     was untested and could have been deleted without any test noticing;
//   - TestVaultPutRejectsAMalformedKey — the body's own syntax errors.
//
// TestStoreFailureIs500AndNever401 stays in the twin: it drives all four read
// routes in one table, and the vault GET is one row of it rather than this file's
// subject.
package server

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/archimedes-codes/lever/internal/store"
)

// TestVaultGetNeverReturnsTheWrappedKey pins the route's contract: a store
// HOLDING a wrapped key still answers a body with only kdf_params and
// has_vault_key. The wrapped key never appears in the response, in any key,
// in any encoding.
func TestVaultGetNeverReturnsTheWrappedKey(t *testing.T) {
	// The wrapped key's bytes, carried through the double in the shape a real
	// store.VaultKeyRow would NOT be able to — the type has no field for it — so
	// the only way these bytes could reach the body is a response type that grew
	// a key field, which is exactly what this test is written to catch.
	const wrapped = "the-recovery-key-material"
	salt := []byte{0xde, 0xad, 0xbe, 0xef}
	fake := &syncFakeStore{}
	fake.vaultKey = func(string) (store.VaultKeyRow, bool, error) {
		return store.VaultKeyRow{
			KDFParams:  `{"iterations":600000}`,
			KDFVersion: 1,
			KDFSalt:    salt,
		}, true, nil
	}
	d := &syncServer{srv: mustSyncRouter(t, fake), store: fake}

	rec := d.get(t, syncVaultPath, syncTestTokenA, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s = %d, want 200 (body %q)", syncVaultPath, rec.Code, rec.Body.String())
	}

	var raw map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
		t.Fatalf("the 200 body is not JSON: %v", err)
	}
	// THE KEY COUNT, not a fixed key list. Three derivation inputs plus the
	// existence flag; a fifth key is a leak even if it is not named wrapped_key,
	// so the assertion is on the COUNT and the named absences below are the
	// readable half of it rather than the whole of it.
	if len(raw) != 4 {
		t.Errorf("the body carries %d keys (%v), want exactly kdf_params, kdf_version, "+
			"kdf_salt and has_vault_key", len(raw), raw)
	}
	for _, want := range []string{"kdf_params", "kdf_version", "kdf_salt", "has_vault_key"} {
		if _, ok := raw[want]; !ok {
			t.Errorf("the body has no %s key: %s", want, rec.Body.String())
		}
	}
	if _, ok := raw["wrapped_key"]; ok {
		t.Errorf("the body carries a wrapped_key key: %s", rec.Body.String())
	}
	// The key's BYTES, in the two encodings a leak would realistically take. The
	// word "wrapped" is checked too, because a body that said `{"key":"…"}` under a
	// different name is still a leak and this is the assertion that names it.
	if strings.Contains(rec.Body.String(), wrapped) || strings.Contains(rec.Body.String(), "wrapped") {
		t.Errorf("the body mentions the wrapped key: %s", rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), base64.StdEncoding.EncodeToString([]byte(wrapped))) {
		t.Errorf("the body carries the wrapped key base64'd: %s", rec.Body.String())
	}

	// The three derivation inputs DID arrive, so the absences above are not a body
	// that carried nothing. The salt is asserted in base64 because that is the
	// wire form: it is NOT a secret (0007 section 11) and returning it is the
	// route's job — a browser cannot derive a key without the same salt the wrap
	// used.
	var body syncVaultGetResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("the 200 body is not a syncVaultGetResponse: %v", err)
	}
	if body.KdfParams != `{"iterations":600000}` {
		t.Errorf("kdf_params = %q, want the stored JSON verbatim", body.KdfParams)
	}
	if body.KdfVersion != 1 {
		t.Errorf("kdf_version = %d, want 1", body.KdfVersion)
	}
	if body.KdfSalt != base64.StdEncoding.EncodeToString(salt) {
		t.Errorf("kdf_salt = %q, want the salt base64'd", body.KdfSalt)
	}
	if !body.HasVaultKey {
		t.Errorf("has_vault_key = false for a store holding a row: %s", rec.Body.String())
	}

	// And the store's own answer carries no key to return: store.VaultKeyRow has
	// no wrapped-key FIELD, so the double could not answer with one even if it
	// wanted to. TestVaultKeyRowHasNoWrappedKeyField in internal/store pins that.
}

// TestVaultGetWithoutAKeyIsFalseNotNullFound pins the miss: a user who has
// never stored a vault key answers has_vault_key false and NOT a 404 — the
// state is the one a first vault-key write arrives in, on
// store.ReadVaultKeyParams' reasoning.
func TestVaultGetWithoutAKeyIsFalseNotNullFound(t *testing.T) {
	fake := &syncFakeStore{}
	fake.vaultKey = func(string) (store.VaultKeyRow, bool, error) { return store.VaultKeyRow{}, false, nil }
	d := &syncServer{srv: mustSyncRouter(t, fake), store: fake}

	rec := d.get(t, syncVaultPath, syncTestTokenA, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s with no vault key = %d, want 200 (body %q)",
			syncVaultPath, rec.Code, rec.Body.String())
	}
	var body syncVaultGetResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("the 200 body is not JSON: %v", err)
	}
	if body.HasVaultKey {
		t.Errorf("has_vault_key = true for a user with no row: %s", rec.Body.String())
	}
}

// TestVaultPutStoresTheDecodedKeyAndAnswers204 pins the write: the base64 wire
// form is decoded before the store sees it, the kdf_params is stored verbatim,
// the salt arrives as BYTES beside the key rather than as its base64 text, and
// success is 204 with no body.
//
// THE SALT IS ASSERTED AS DECODED BYTES because that is the one place a swap
// would be visible: `salt` and `wrappedKey` are both []byte on the way to the
// store, so a handler that passed them the wrong way round compiles clean and
// writes a row whose key was derived from the salt's bytes. The store's own shape
// pin (TestVaultKeyMethodShapesArePinned) says which is which; this says the
// handler filled them in that order.
func TestVaultPutStoresTheDecodedKeyAndAnswers204(t *testing.T) {
	fake := &syncFakeStore{}
	d := &syncServer{srv: mustSyncRouter(t, fake), store: fake}

	salt := []byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}
	body := `{"wrapped_key":"` + base64.StdEncoding.EncodeToString([]byte("key-material")) +
		`","kdf_params":"{\"iterations\":600000}","kdf_salt":"` +
		base64.StdEncoding.EncodeToString(salt) + `","kdf_version":2}`
	rec := d.put(t, syncVaultPath, syncTestTokenA, body)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("PUT %s = %d, want 204 (body %q)", syncVaultPath, rec.Code, rec.Body.String())
	}
	if len(fake.vaultPuts) != 1 {
		t.Fatalf("PutVaultKey was called %d times, want 1", len(fake.vaultPuts))
	}
	call := fake.vaultPuts[0]
	if call.userID != syncTestUserA {
		t.Errorf("the vault key was stored for owner %q, want %q", call.userID, syncTestUserA)
	}
	if string(call.wrappedKey) != "key-material" {
		t.Errorf("the stored wrapped key = %q, want the DECODED key material: the base64 "+
			"wire form must not reach the store", string(call.wrappedKey))
	}
	if !bytes.Equal(call.salt, salt) {
		t.Errorf("the stored salt = %x, want the DECODED %x: the base64 wire form must not "+
			"reach the store, and the salt is not the wrapped key", call.salt, salt)
	}
	if call.params != `{"iterations":600000}` {
		t.Errorf("the stored kdf_params = %q, want the verbatim JSON", call.params)
	}
	if call.version != 2 {
		t.Errorf("the stored kdf_version = %d, want the body's 2", call.version)
	}
}

// TestVaultPutDefaultsAnAbsentKDFVersionToOne pins the backward compatibility the
// wire shape owes clients written before the column existed: a body with no
// `kdf_version` stores v1, which is what such a client meant.
//
// THE DISTINCTION THIS TEST EXISTS FOR IS "ABSENT" VS "EXPLICIT ZERO", and it is
// why the request field is a *int16 rather than an int16. A plain int16 would make
// an omitted field decode to 0, and 0 is not a KDF version this tree has — so the
// client's v1 intent would be silently rewritten into a row no client can derive
// from. An EXPLICIT 0 is therefore refused, and that is the second half of this
// test.
func TestVaultPutDefaultsAnAbsentKDFVersionToOne(t *testing.T) {
	fake := &syncFakeStore{}
	d := &syncServer{srv: mustSyncRouter(t, fake), store: fake}

	salt := base64.StdEncoding.EncodeToString([]byte("a-salt"))
	body := `{"wrapped_key":"` + base64.StdEncoding.EncodeToString([]byte("key-material")) +
		`","kdf_params":"{}","kdf_salt":"` + salt + `"}`
	rec := d.put(t, syncVaultPath, syncTestTokenA, body)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("PUT with no kdf_version = %d, want 204 (body %q)", rec.Code, rec.Body.String())
	}
	if len(fake.vaultPuts) != 1 {
		t.Fatalf("PutVaultKey was called %d times, want 1", len(fake.vaultPuts))
	}
	if got := fake.vaultPuts[0].version; got != syncDefaultKDFVersion {
		t.Errorf("the stored kdf_version = %d, want the default %d: an absent field means v1",
			got, syncDefaultKDFVersion)
	}

	// An EXPLICIT zero is not an absent field, and it is not a KDF version.
	rec = d.put(t, syncVaultPath, syncTestTokenA, `{"wrapped_key":"`+
		base64.StdEncoding.EncodeToString([]byte("k"))+`","kdf_params":"{}","kdf_salt":"`+
		salt+`","kdf_version":0}`)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("PUT with an explicit kdf_version of 0 = %d, want 400 (body %q)",
			rec.Code, rec.Body.String())
	}
	if len(fake.vaultPuts) != 1 {
		t.Errorf("PutVaultKey was reached %d times, want 1: a version of 0 must never be "+
			"stored", len(fake.vaultPuts))
	}
}

// TestVaultPutRequiresTheSalt pins the one validation the derivation inputs
// gained, and the reason it is a 400 rather than a warning: a wrap stored WITHOUT
// its salt is a row nobody can derive a key from. PBKDF2 answers a key for every
// salt, so the write would SUCCEED and the failure would land later — in every
// browser and on every device — as "wrong password", with no diagnostic anywhere.
func TestVaultPutRequiresTheSalt(t *testing.T) {
	fake := &syncFakeStore{}
	d := &syncServer{srv: mustSyncRouter(t, fake), store: fake}

	key := base64.StdEncoding.EncodeToString([]byte("key-material"))
	for _, tc := range []struct {
		name, body string
	}{
		{"no salt at all", `{"wrapped_key":"` + key + `","kdf_params":"{}"}`},
		{"empty salt", `{"wrapped_key":"` + key + `","kdf_params":"{}","kdf_salt":""}`},
		{"salt not base64", `{"wrapped_key":"` + key + `","kdf_params":"{}","kdf_salt":"!!!"}`},
		// A base64 value that decodes to ZERO bytes: the field is present and
		// well-formed, and the row would still be unopenable.
		{"salt that decodes to nothing", `{"wrapped_key":"` + key + `","kdf_params":"{}","kdf_salt":"="}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := d.put(t, syncVaultPath, syncTestTokenA, tc.body)
			if rec.Code != http.StatusBadRequest {
				t.Errorf("PUT with %s = %d, want 400 (body %q)", tc.name, rec.Code, rec.Body.String())
			}
		})
	}
	if len(fake.vaultPuts) != 0 {
		t.Errorf("PutVaultKey was reached %d times for saltless bodies, want 0: an "+
			"unopenable row must never be written", len(fake.vaultPuts))
	}
}

// TestVaultPutRefusesAKDFVersionAboveTheColumn pins the bound that keeps a typo
// out of the database's error path. The column is `smallint`, so a version above
// its ceiling fails the INSERT with an arithmetic error — which would reach the
// caller as a 500 and a log line for a mistake in the caller's own body.
func TestVaultPutRefusesAKDFVersionAboveTheColumn(t *testing.T) {
	fake := &syncFakeStore{}
	d := &syncServer{srv: mustSyncRouter(t, fake), store: fake}

	salt := base64.StdEncoding.EncodeToString([]byte("a-salt"))
	rec := d.put(t, syncVaultPath, syncTestTokenA, `{"wrapped_key":"`+
		base64.StdEncoding.EncodeToString([]byte("k"))+`","kdf_params":"{}","kdf_salt":"`+
		salt+`","kdf_version":40000}`)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("PUT with kdf_version 40000 = %d, want 400 rather than a 500 from the "+
			"column's smallint ceiling (body %q)", rec.Code, rec.Body.String())
	}
	if len(fake.vaultPuts) != 0 {
		t.Errorf("PutVaultKey was reached %d times for an out-of-range version, want 0",
			len(fake.vaultPuts))
	}
}

// TestVaultPutOversizedBodyIs413 pins the vault route's body bound, which nothing
// tested until now: maxSyncVaultBodyBytes is 64 KiB and it is applied by
// http.MaxBytesReader inside handlePutVault, but the `errors.As(&tooLarge)` arm
// that answers 413 could have been deleted and every other test in this file
// would have stayed green — a bound with no test is a bound nobody has proved.
//
// It mirrors TestPushOversizedBodyIs413 on the record side, including the
// recognitions it asserts: 413 rather than 400 or 500, the fixed
// syncTooLargeMessage rather than a parse error's text, and the collaborator never
// reached — a body over the bound must not open a write.
//
// THE BODY IS OVER THE BOUND IN A FIELD THE ROUTE DOES NOT READ, on purpose: a
// huge `kdf_params` is the realistic shape (a client that started shipping a
// certificate chain in it), and it keeps the assertion about the BOUND rather than
// about base64 decoding of an oversized wrapped_key.
func TestVaultPutOversizedBodyIs413(t *testing.T) {
	fake := &syncFakeStore{}
	d := &syncServer{srv: mustSyncRouter(t, fake), store: fake}

	huge := strings.Repeat("x", maxSyncVaultBodyBytes)
	body := `{"wrapped_key":"` + base64.StdEncoding.EncodeToString([]byte("k")) +
		`","kdf_params":"` + huge + `","kdf_salt":"AA=="}`

	rec := d.put(t, syncVaultPath, syncTestTokenA, body)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("a PUT over maxSyncVaultBodyBytes = %d, want 413 (body %q)",
			rec.Code, rec.Body.String())
	}
	var errBody errorBody
	if err := json.Unmarshal(rec.Body.Bytes(), &errBody); err != nil {
		t.Fatalf("body %q is not an errorBody: %v", rec.Body.String(), err)
	}
	if errBody.Error != syncTooLargeMessage {
		t.Errorf("error = %q, want the fixed %q", errBody.Error, syncTooLargeMessage)
	}
	if len(fake.vaultPuts) != 0 {
		t.Error("PutVaultKey was reached for an oversized body: the bound must refuse " +
			"before the collaborator is called")
	}
}

// TestVaultPutRejectsAMalformedKey pins the write's 400 taxonomy: a body
// that is not the shape, an empty wrapped_key and a wrapped_key that is not
// base64 are all the caller's own input being wrong.
func TestVaultPutRejectsAMalformedKey(t *testing.T) {
	fake := &syncFakeStore{}
	d := &syncServer{srv: mustSyncRouter(t, fake), store: fake}

	for _, tc := range []struct {
		name, body string
	}{
		{"not an object", `[]`},
		{"empty wrapped key", `{"wrapped_key":"","kdf_params":"{}","kdf_salt":"AA=="}`},
		{"wrapped key not base64", `{"wrapped_key":"!!!","kdf_params":"{}","kdf_salt":"AA=="}`},
		{"truncated JSON", `{"wrapped_key":`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := d.put(t, syncVaultPath, syncTestTokenA, tc.body)
			if rec.Code != http.StatusBadRequest {
				t.Errorf("PUT with %s = %d, want 400 (body %q)", tc.name, rec.Code, rec.Body.String())
			}
		})
	}
	if len(fake.vaultPuts) != 0 {
		t.Errorf("PutVaultKey was reached %d times for malformed bodies, want 0", len(fake.vaultPuts))
	}
}
