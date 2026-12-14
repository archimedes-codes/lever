// THE WIRE VECTOR: one fixed set of inputs, and the three values the browser has
// to agree with — the derived key, the AAD and the sealed blob — pinned as
// checked-in literals.
//
// WHY THIS FILE EXISTS, in the words internal/web/static_dom_contract_test.go
// already uses about itself: "it never RUNS the JavaScript, so a wrong COMPUTATION
// … passes: the AAD layout, the nonce/tag split, the tag length and the shape of
// kdf_params are all out of reach here. Those are two-sided specifications in
// static/sync.js's header, and closing them needs a real runner or a Go-side
// golden vector against internal/sync." This is that golden vector. The tree has
// no JavaScript toolchain and no runner, so a test here CANNOT execute
// sync.js; what it can do is make the framing a LITERAL that any change to it
// breaks, with the JS expression that must produce the same bytes written beside
// each one so a reader can see the two side by side.
//
// WHAT IS PINNED AND WHAT IS NOT, stated plainly because the difference is the
// whole value of the file:
//
//   - PINNED (by this test, by machine): the GO side. DeriveVaultKey,
//     buildRecordAAD and Seal reproduce these exact bytes, so a change to the
//     PBKDF2 parameters, the key length, the AAD layout, the nonce/tag split, the
//     tag length or the blob framing fails here rather than in somebody's browser.
//   - NOT PINNED (by reading, against the JS comment under each value): the JS
//     side. internal/web/static/sync.js re-implements the same format in
//     WebCrypto and no test in the tree executes it. The JS is pinned by a reader
//     comparing its expression with the literal below; that is weaker than an
//     assertion and it is the strongest available claim without a runner. The ONE
//     exception is TestTheFramingConstantsMatchBetweenGoAndJS, which reads sync.js
//     as TEXT and compares the numbers it declares against this package's
//     constants — a text check, not an execution, and it covers the constants
//     rather than any computation.
//
// WHY THE AAD IS THE FRAGILE HALF. sync.js builds it with `out.set(...)` and
// `new DataView(out.buffer).setUint32(...)` on a `new Uint8Array(n)`, which is
// correct only because `new Uint8Array(n)` guarantees byteOffset 0 — a future
// edit to the `new Uint8Array(buf, offset, len)` form would write the same bytes
// into a VIEW of a bigger buffer and leave the returned array zero-filled, which
// decrypts as "wrong password" for every record in the vault and produces no
// error anywhere. The AAD literal below is the byte string such a bug would have
// to keep producing, and TestWireVectorAADIsTheLayoutTheDocSpecifies rebuilds it
// field by field, so the claim is about the LAYOUT and not only about the value.
//
// HOW THESE VALUES WERE MADE, so a reader can reproduce them instead of trusting
// them: the three literals are what THIS package's real functions returned for
// the fixed inputs below (DeriveVaultKey at wireVectorIterations,
// buildRecordAAD, Seal), cross-checked by deriving and sealing a SECOND time from
// the same inputs and requiring byte-for-byte equality, and by opening the blob
// again under the same key, nonce and AAD. They are re-derivable in a browser
// console with the JS expressions quoted under each value. Nothing here is
// generated at run time: the salt and the nonce are INPUTS, not NewSalt and not
// crypto/rand, which is what makes the vector a vector.
//
// NOTHING IN THIS FILE IS A SECRET. The password, the salt, the two ids and the
// plaintext are fixtures written in the open in a test file; they are not a real
// vault, and a reader should never mistake any of them for one.
package sync

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"
)

// The fixed inputs. Every one is a fixture and none is generated: a vector whose
// inputs move is not a vector.
const (
	// wireVectorPassword is the encryption password. It is a TEST FIXTURE and not
	// a password anybody uses — it is a literal in the open, in a test file, and
	// the real one never reaches this package from here.
	wireVectorPassword = "correct-horse-battery-staple"
	// wireVectorSalt is the per-user salt, 22 bytes and fixed. A real salt comes
	// from NewSalt (16 bytes of crypto/rand, saltSize); this one is fixed because
	// a derivation is only reproducible if its salt is.
	wireVectorSalt = "lever-wire-vector-salt"
	// wireVectorUserID and wireVectorRecordID are the two immutable strings the
	// AAD binds. The user id is shaped like the federated subject a real row
	// carries and the record id like an Archimedes natural key; both are
	// fixtures.
	wireVectorUserID   = "user-0123456789abcdef"
	wireVectorRecordID = "note-7f3a9c1e"
	// wireVectorPlaintext is the sealed payload. It is opaque JSON like a real
	// record's, and the only thing it has to be is fixed.
	wireVectorPlaintext = `{"kind":"note","title":"wire vector","body":"fixed bytes"}`
	// wireVectorIterations is the round count the vector is derived at, and it is
	// NOT PBKDF2Iterations: at the shipped count the whole package's test binary
	// would spend its wall clock on one derivation. The count IS an input to the
	// wire format — kdf_params carries it per row and the browser reads it out of
	// the page — so a vector at a fixed count pins the SHAPE of the derivation
	// (PBKDF2-HMAC-SHA256, 32 bytes out) without smuggling the shipped number in
	// as an assumption. The shipped number is pinned once, separately, by
	// TestDeriveWithDefaultAgreesWithTheADRRecordedRoundCount.
	wireVectorIterations = 1_000
)

// wireVectorNonce is the 12-byte GCM nonce, fixed and NOT generated: Seal takes
// the nonce as an argument precisely so that a device and a browser can
// re-derive the same blob from the same inputs (WebCrypto's AES-GCM takes an
// explicit IV and never generates one). A random nonce would make the blob
// literal uncheckable.
var wireVectorNonce = []byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb}

// The three pinned outputs, in the encodings a reader can compare against a
// browser console.
const (
	// wireVectorKeyHex is the 32-byte derived key (VaultKeySize, AES-256) in hex.
	//
	// THE EQUIVALENT JS (sync.js's deriveVaultKey):
	//
	//   var material = await crypto.subtle.importKey("raw",
	//     new TextEncoder().encode("correct-horse-battery-staple"),
	//     { name: "PBKDF2" }, false, ["deriveBits"]);
	//   var bits = await crypto.subtle.deriveBits(
	//     { name: "PBKDF2",
	//       salt: new TextEncoder().encode("lever-wire-vector-salt"),
	//       iterations: 1000, hash: "SHA-256" }, material, 256);
	//   [...new Uint8Array(bits)].map(b => b.toString(16).padStart(2, "0")).join("")
	//
	// Three of the four parameters are agreed here rather than assumed: the hash
	// is SHA-256 on both sides, the key length is 256 BITS in JS and VaultKeySize
	// BYTES in Go, and the salt is the raw UTF-8 bytes on both sides — Go hashes
	// the string's bytes and TextEncoder produces the same bytes.
	wireVectorKeyHex = "82264ef4fa4bc6fdb698100663d7cde2c6fa6061ca1428909ad063ac05abd110"

	// wireVectorAADHex is the 43-byte authenticated-additional-data in hex:
	//
	//   01            formatVersion (sync.formatVersion, SYNC_AAD_FORMAT_VERSION)
	//   00000015      uint32-be(len(userID)) = 21
	//   75736572…6666 "user-0123456789abcdef"
	//   0000000d      uint32-be(len(recordID)) = 13
	//   6e6f7465…3165 "note-7f3a9c1e"
	//
	// THE EQUIVALENT JS (sync.js's buildRecordAAD):
	//
	//   var out = new Uint8Array(1 + 4 + userBytes.length + 4 + recordBytes.length);
	//   var at = 0;
	//   out[at] = SYNC_AAD_FORMAT_VERSION; at += 1;
	//   new DataView(out.buffer).setUint32(at, userBytes.length, false); at += 4;
	//   out.set(userBytes, at); at += userBytes.length;
	//   new DataView(out.buffer).setUint32(at, recordBytes.length, false); at += 4;
	//   out.set(recordBytes, at);
	//   [...out].map(b => b.toString(16).padStart(2, "0")).join("")
	//
	// The `false` in setUint32 is the big-endian flag and it is the one argument
	// that would silently invert this value: Go writes uint32 BE with
	// binary.BigEndian, and a little-endian prefix is a different AAD, which is an
	// authentication failure and not a readable diagnostic.
	wireVectorAADHex = "0100000015757365722d30313233343536373839616263646566" +
		"0000000d6e6f74652d3766336139633165"

	// wireVectorBlobB64 is the sealed record in base64 — the encoding the wire
	// carries, since JSON cannot carry bytes — and it is 86 bytes: nonce(12) ‖
	// ciphertext(58) ‖ tag(16).
	//
	// THE EQUIVALENT JS (the browser only DECRYPTS — sync.js's openRecord — so
	// this is subtle.encrypt, the inverse of what that file does, written out to
	// show the bytes it would have had to produce):
	//
	//   var iv = new Uint8Array([0x00,0x11,0x22,0x33,0x44,0x55,
	//                            0x66,0x77,0x88,0x99,0xaa,0xbb]); // SYNC_NONCE_BYTES
	//   var sealed = await crypto.subtle.encrypt(
	//     { name: "AES-GCM", iv: iv, additionalData: buildRecordAAD(userID, recordID),
	//       tagLength: SYNC_TAG_BYTES * 8 }, key, plaintext);
	//   var blob = new Uint8Array(iv.length + sealed.byteLength);
	//   blob.set(iv, 0); blob.set(new Uint8Array(sealed), iv.length);
	//   btoa(String.fromCharCode(...blob))
	//
	// The split this pins is the one a reader cannot see from either file alone:
	// Go's Seal returns nonce ‖ ciphertext ‖ tag, and WebCrypto's encrypt returns
	// ciphertext ‖ tag — the NONCE IS NOT IN IT — so sync.js re-attaches the IV by
	// hand and hands openRecord `iv` and `ciphertext` as two arguments. A blob
	// that carried the nonce twice, or a tagLength other than 128 bits, or a
	// ciphertext that stopped 16 bytes short, all fail to open and all read as
	// "wrong password".
	wireVectorBlobB64 = "ABEiM0RVZneImaq7YebL7HyqEw45pvOoHMq030t8j66yPDV1hlwVS3FZ1l7VVMN8" +
		"4gQDExvSoTJqzZBxgFx+IwZ3H8X+II2CW/uS2zoYcW68TYhnJrk="
)

// TestWireVectorIsTheCheckedInVector is the regression test for the framing: the
// package reproduces the checked-in key, AAD and blob EXACTLY, from the fixed
// inputs above.
//
// WHAT FAILS HERE WHEN SOMETHING CHANGES. A different PBKDF2 parameter, a
// different key length, a reordered or re-prefixed AAD, a different tag length, a
// blob whose nonce moved or whose tag is missing — each of those changes a
// literal, and each of those changes is a change to what the browser must
// implement. That is the point: "the JS matches Go" stops being a fact a reader
// verified once by reading both files and becomes a diff in this file.
//
// IT ALSO ASSERTS THE ROUND TRIP AND THE FRAMING'S LENGTH, so the vector cannot
// pass as a frozen constant that the code no longer produces: the blob is opened
// back to the plaintext under the same key, nonce and AAD, and its length is
// nonce + plaintext + tag.
func TestWireVectorIsTheCheckedInVector(t *testing.T) {
	key, err := DeriveVaultKey(wireVectorPassword, []byte(wireVectorSalt), wireVectorIterations)
	if err != nil {
		t.Fatalf("DeriveVaultKey() at the vector's count returned an error: %v", err)
	}
	if got := hexOf(key); got != wireVectorKeyHex {
		t.Errorf("the derived key is\n  %s\nwant\n  %s\n\nthe key is a WIRE VALUE: the browser derives it "+
			"with crypto.subtle.deriveBits and compares, so a change here is a vault that reports "+
			"\"wrong password\" for every record", got, wireVectorKeyHex)
	}
	if len(key) != VaultKeySize {
		t.Errorf("the derived key is %d bytes, want VaultKeySize (%d): the length is the cipher's key "+
			"size, and sync.js asks for SYNC_VAULT_KEY_BITS (256) of them", len(key), VaultKeySize)
	}

	aad := buildRecordAAD(wireVectorUserID, wireVectorRecordID)
	if got := hexOf(aad); got != wireVectorAADHex {
		t.Errorf("the AAD is\n  %s\nwant\n  %s\n\nthe AAD is AUTHENTICATED: two sides that build it "+
			"differently do not get two answers, they get an authentication failure", got, wireVectorAADHex)
	}

	blob, err := Seal(key, wireVectorNonce, aad, []byte(wireVectorPlaintext))
	if err != nil {
		t.Fatalf("Seal() at the vector's inputs returned an error: %v", err)
	}
	if got := base64.StdEncoding.EncodeToString(blob); got != wireVectorBlobB64 {
		t.Errorf("the sealed blob is\n  %s\nwant\n  %s\n\nthe blob's framing is nonce(12) ‖ ciphertext ‖ "+
			"tag(16) and the browser re-assembles it by hand, so this literal is the framing", got, wireVectorBlobB64)
	}
	if want := minBlobLength + len(wireVectorPlaintext); len(blob) != want {
		t.Errorf("the blob is %d bytes, want %d (nonce %d + plaintext %d + tag %d)",
			len(blob), want, nonceSize, len(wireVectorPlaintext), tagSize)
	}

	// The round trip, under the SAME three inputs: a vector whose bytes the code
	// no longer produces would fail above, and a vector whose bytes the code
	// produces but cannot read back would fail here.
	opened, err := Open(key, wireVectorNonce, aad, blob)
	if err != nil {
		t.Fatalf("Open() on the vector's own blob returned an error: %v", err)
	}
	if string(opened) != wireVectorPlaintext {
		t.Errorf("Open() returned %q, want %q", opened, wireVectorPlaintext)
	}
}

// TestWireVectorAADIsTheLayoutTheDocSpecifies pins the AAD's STRUCTURE against
// the literals' own bytes, independently of the hex string above.
//
// WHY BOTH. The hex comparison proves the value did not change; it cannot say
// which PART changed. This test rebuilds the expected bytes FIELD BY FIELD — the
// version byte, the two uint32-be prefixes, the two ids — so a reader sees that
// 00000015 is 21 and not 21+1, and a change that swaps or re-orders a field
// fails against an expectation built independently of buildRecordAAD's own
// order rather than against the same code that produced the value.
//
// THE JS SIDE OF THE SAME ASSERTION is `out[at] = SYNC_AAD_FORMAT_VERSION` and
// the two `setUint32(at, …, false)` calls in sync.js's buildRecordAAD: same byte
// order, same order of fields, same big-endian flag.
func TestWireVectorAADIsTheLayoutTheDocSpecifies(t *testing.T) {
	aad := buildRecordAAD(wireVectorUserID, wireVectorRecordID)
	if got := hexOf(aad); got != wireVectorAADHex {
		t.Fatalf("the AAD is %s, want the checked-in %s: this test reads the layout out of the value "+
			"the vector pins", got, wireVectorAADHex)
	}

	want := strings.Join([]string{
		"01",                              // formatVersion
		"00000015",                        // uint32-be(len("user-0123456789abcdef")) = 21
		hexOf([]byte(wireVectorUserID)),   // the user id's UTF-8 bytes
		"0000000d",                        // uint32-be(len("note-7f3a9c1e")) = 13
		hexOf([]byte(wireVectorRecordID)), // the record id's UTF-8 bytes
	}, "")
	if got := hexOf(aad); got != want {
		t.Errorf("the AAD's parts are not the layout the package doc specifies:\n  got  %s\n  want %s",
			got, want)
	}
	// And the two length prefixes are the LENGTHS, in bytes, which is what a
	// JS-side `userBytes.length` produces — the count of UTF-8 bytes and not of
	// runes, which for these two ASCII fixtures is the same number and would not
	// be for a non-ASCII id.
	if prefix := hexOf(aad[1:5]); prefix != hexOf([]byte{0, 0, 0, byte(len(wireVectorUserID))}) {
		t.Errorf("the AAD's first length prefix is %s, want the byte length of the user id (%d)",
			prefix, len(wireVectorUserID))
	}
	if len(aad) != 1+4+len(wireVectorUserID)+4+len(wireVectorRecordID) {
		t.Errorf("the AAD is %d bytes, want %d: one version byte, two uint32-be prefixes and the two ids",
			len(aad), 1+4+len(wireVectorUserID)+4+len(wireVectorRecordID))
	}
}

// TestWireVectorSealIsDeterministicForTheFixedInputs proves the vector is
// reproducible rather than merely remembered: deriving and sealing a SECOND time
// from the same fixed inputs gives the same bytes, and the blob opens under a
// key derived again rather than under the one this test happened to hold.
//
// A vector that only the first run could reproduce is not a vector — it is a
// snapshot of one process's memory — and the browser's whole job is to arrive at
// the same bytes from the same inputs on a machine that has seen neither.
func TestWireVectorSealIsDeterministicForTheFixedInputs(t *testing.T) {
	firstKey, err := DeriveVaultKey(wireVectorPassword, []byte(wireVectorSalt), wireVectorIterations)
	if err != nil {
		t.Fatalf("DeriveVaultKey() returned an error: %v", err)
	}
	secondKey, err := DeriveVaultKey(wireVectorPassword, []byte(wireVectorSalt), wireVectorIterations)
	if err != nil {
		t.Fatalf("DeriveVaultKey() returned an error: %v", err)
	}
	if !bytes.Equal(firstKey, secondKey) {
		t.Error("two derivations from the vector's fixed inputs differ: the KDF is not a pure function " +
			"of its inputs, so no browser could reproduce the vector")
	}

	aad := buildRecordAAD(wireVectorUserID, wireVectorRecordID)
	firstBlob, err := Seal(firstKey, wireVectorNonce, aad, []byte(wireVectorPlaintext))
	if err != nil {
		t.Fatalf("Seal() returned an error: %v", err)
	}
	secondBlob, err := Seal(secondKey, wireVectorNonce, aad, []byte(wireVectorPlaintext))
	if err != nil {
		t.Fatalf("Seal() returned an error: %v", err)
	}
	if !bytes.Equal(firstBlob, secondBlob) {
		t.Error("two seals from the vector's fixed inputs differ: GCM under one key, nonce and AAD is " +
			"deterministic, so a difference here means a nonce or a key is being generated rather than supplied")
	}

	// The round trip through a key derived AGAIN, which is the browser's shape:
	// it derives the key, reads the stored blob, and opens it.
	rederived, err := DeriveVaultKey(wireVectorPassword, []byte(wireVectorSalt), wireVectorIterations)
	if err != nil {
		t.Fatalf("DeriveVaultKey() returned an error: %v", err)
	}
	opened, err := Open(rederived, wireVectorNonce, aad, firstBlob)
	if err != nil {
		t.Fatalf("Open() on a blob sealed with a re-derived key returned an error: %v", err)
	}
	if string(opened) != wireVectorPlaintext {
		t.Errorf("Open() returned %q, want %q", opened, wireVectorPlaintext)
	}
}

// TestWireVectorIsNotALiveCredential keeps the vector honest about what it is,
// and pins the one wire value a browser reads that the three literals above do
// not carry: the round count's JSON shape.
//
// THE FIXTURE ASSERTIONS ARE THE CHEAP HALF, and they are here because the
// failure mode is real and permanent: a future editor pasting a real password, a
// real salt or a wrapped key into a checked-in literal puts a live secret in the
// git history for as long as the repo lives, and no later commit removes it. The
// assertions refuse an empty fixture and a non-ASCII id — both of which would
// change the AAD's meaning rather than merely its value.
//
// THE JSON HALF IS THE SUBSTANTIVE ONE. sync_vault_keys.kdf_params is
// sync.KeyParams, the browser reads it out of the page as
// `Number(params.iterations)`, and its check is the SHAPE and not the size
// (sync.js's unlock). A round count that marshalled as a string, or under another
// key, or not at all, is the "This page's key parameters are unreadable" path —
// a user-visible failure with no error anywhere.
func TestWireVectorIsNotALiveCredential(t *testing.T) {
	// The password is a fixed literal in this file, never an environment value,
	// and it is short of nothing that matters: it is a fixture.
	if runes := utf8.RuneCountInString(wireVectorPassword); runes < minPasswordRunes {
		t.Fatalf("the fixture password is %d runes, under minPasswordRunes (%d): the vector would fail "+
			"on the length floor rather than on the framing", runes, minPasswordRunes)
	}
	if len(wireVectorSalt) == 0 {
		t.Error("the fixture salt is empty: a derivation with no salt is a derivation anybody can " +
			"reproduce, and the vector would pin nothing about the salt's contribution")
	}
	if len(wireVectorNonce) != nonceSize {
		t.Errorf("the fixture nonce is %d bytes, want %d: GCM's nonce length is not a free parameter",
			len(wireVectorNonce), nonceSize)
	}

	// The round count travels to the browser as kdf_params, and the browser's
	// shape check is `Number.isInteger(Number(params.iterations)) && > 0`, so the
	// JSON this package writes has to carry the count as a JSON NUMBER under that
	// key. A different key, a string, or a missing field is the "This page's key
	// parameters are unreadable" path in sync.js.
	encoded, err := json.Marshal(KeyParams{Iterations: wireVectorIterations})
	if err != nil {
		t.Fatalf("marshalling KeyParams: %v", err)
	}
	if string(encoded) != `{"iterations":1000}` {
		t.Errorf("KeyParams marshalled to %s, want {\"iterations\":1000}: sync.js reads params.iterations "+
			"and nothing else", encoded)
	}
	var decoded KeyParams
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatalf("unmarshalling KeyParams: %v", err)
	}
	if decoded.Iterations != wireVectorIterations {
		t.Errorf("KeyParams round-tripped to %d iterations, want %d", decoded.Iterations, wireVectorIterations)
	}

	// And the two ids are ASCII, which is what makes the AAD's byte lengths and
	// its rune counts agree — the fixture is deliberately not exercising the
	// non-ASCII case, because TestBuildRecordAADLengthPrefixesStopTheSplitCollision
	// owns the layout and this file owns the value.
	for name, id := range map[string]string{"user": wireVectorUserID, "record": wireVectorRecordID} {
		if len(id) == 0 {
			t.Errorf("the %s id fixture is empty: an empty id is a different AAD, not this vector's", name)
		}
		if utf8.RuneCountInString(id) != len(id) {
			t.Errorf("the %s id fixture is not ASCII (%d runes, %d bytes): this vector's length prefixes "+
				"are byte counts and the fixture is meant to keep that trivially checkable",
				name, utf8.RuneCountInString(id), len(id))
		}
	}
}

// TestWireVectorBlobFramingIsNonceThenCiphertextThenTag reads the pinned blob
// apart, so the framing is asserted as STRUCTURE and not only as a string.
//
// THE THREE LENGTHS ARE THE CLAIM: the first 12 bytes are the nonce (and are
// exactly the fixture's), the last 16 are the tag, and the 58 between them are
// the ciphertext of a 58-byte plaintext — GCM's ciphertext is the plaintext's own
// length, so a blob whose middle is not the plaintext's length is not this
// framing. A reader comparing this against sync.js's openRecord sees the same
// three pieces: `blob.subarray(0, SYNC_NONCE_BYTES)`, `blob.subarray(
// SYNC_NONCE_BYTES)`, and `tagLength: SYNC_TAG_BYTES * 8`.
//
// WHAT IT ALSO DOES, and why that is not overreach: it reads internal/web's
// static/sync.js and checks that the FOUR framing constants that file declares
// are the numbers this package's constants have. That is a TEXT CHECK ON A TEXT
// FILE — it does not execute the JavaScript, it cannot, and nothing here claims
// otherwise. It is worth the cross-package read because the framing numbers are
// the one part of the wire format that is written down twice on purpose: a browser
// cannot import a Go constant, so sync.js repeats them as SYNC_VAULT_KEY_BITS,
// SYNC_NONCE_BYTES, SYNC_TAG_BYTES and SYNC_AAD_FORMAT_VERSION, and a repeated
// number is a number that can drift. TestTheFramingConstantsMatchBetweenGoAndJS
// is the only thing in the tree that would notice.
func TestWireVectorBlobFramingIsNonceThenCiphertextThenTag(t *testing.T) {
	blob, err := base64.StdEncoding.DecodeString(wireVectorBlobB64)
	if err != nil {
		t.Fatalf("the pinned blob is not valid base64: %v", err)
	}
	if len(blob) != minBlobLength+len(wireVectorPlaintext) {
		t.Fatalf("the pinned blob is %d bytes, want %d", len(blob), minBlobLength+len(wireVectorPlaintext))
	}
	if got := hexOf(blob[:nonceSize]); got != hexOf(wireVectorNonce) {
		t.Errorf("the blob's first %d bytes are %s, want the fixture nonce %s: the nonce is a PREFIX, not "+
			"a separate column", nonceSize, got, hexOf(wireVectorNonce))
	}
	if middle := len(blob) - nonceSize - tagSize; middle != len(wireVectorPlaintext) {
		t.Errorf("the blob's ciphertext is %d bytes and the plaintext is %d: GCM's ciphertext is the "+
			"plaintext's own length, so the two must agree", middle, len(wireVectorPlaintext))
	}

	// The tag is the tail, and it is the part a wrong key or a wrong AAD fails
	// on. Opening the pinned blob under an AAD whose LAST BYTE is flipped must be
	// refused as ErrUnopenable — the one sentinel this package has for a wrong
	// key, a wrong AAD and a corrupt blob alike, and the failure a framing
	// disagreement produces on whichever side changed.
	key, err := DeriveVaultKey(wireVectorPassword, []byte(wireVectorSalt), wireVectorIterations)
	if err != nil {
		t.Fatalf("DeriveVaultKey() returned an error: %v", err)
	}
	wrongAAD := append([]byte{}, buildRecordAAD(wireVectorUserID, wireVectorRecordID)...)
	wrongAAD[len(wrongAAD)-1] ^= 0x01
	if _, err := Open(key, wireVectorNonce, wrongAAD, blob); !errors.Is(err, ErrUnopenable) {
		t.Errorf("Open() under a one-byte-changed AAD returned %v, want ErrUnopenable: the AAD is "+
			"authenticated, so this is the failure a framing disagreement produces on both sides", err)
	}
	// The other half of the same claim: the vector's OWN key, nonce and AAD open
	// it. Without this the test above could pass against a blob the package can
	// no longer read.
	if _, err := Open(key, wireVectorNonce, buildRecordAAD(wireVectorUserID, wireVectorRecordID), blob); err != nil {
		t.Errorf("Open() under the vector's own key, nonce and AAD returned %v, want nil", err)
	}
}

// TestTheFramingConstantsMatchBetweenGoAndJS is the half of the wire-format
// check that CAN be made mechanical without a JavaScript runner: the framing
// constants internal/web/static/sync.js declares are the numbers this package's
// constants have.
//
// WHY A TEXT CHECK IS THE RIGHT TOOL HERE. sync.js repeats the numbers because a
// browser cannot import a Go constant, and a repeated number is a number that
// can drift: SYNC_NONCE_BYTES moved to 16 would leave every stored blob
// unopenable and every test in the tree green, because nothing in the tree reads
// the JS. This test reads the file as TEXT and compares each declaration
// against the Go constant it copies. It does NOT execute the JavaScript, does not evaluate
// an expression in it, and does not claim to: a computation inside sync.js can
// still be wrong while every constant is right, and that half stays a reading —
// which is what the literals above are for.
//
// IT IS IN internal/sync BECAUSE THE CONSTANTS ARE. The alternative was a test in
// internal/web, which would have had to import this package's unexported
// constants — impossible — or repeat them — which would have made a THIRD copy of
// the numbers, the exact thing this test exists to refuse. The cross-package READ
// is one-way and creates no import edge: internal/sync reads a text file under
// internal/web rather than importing it, so ARCHITECTURE.md's dependency
// direction is untouched and `go list -deps` shows no new edge.
//
// The file is located by walking up from this test's own directory, so the test
// runs under `go test ./...` from the module root and skips with a clear reason
// if the tree it is running against has no internal/web (a partial checkout).
func TestTheFramingConstantsMatchBetweenGoAndJS(t *testing.T) {
	path, err := syncJSPath()
	if err != nil {
		t.Skipf("internal/web/static/sync.js is not reachable from this checkout: %v", err)
	}
	source, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading %s: %v", path, err)
	}
	js := string(source)

	for _, tc := range []struct {
		decl   string
		goName string
		want   int
	}{
		{"SYNC_VAULT_KEY_BITS", "SYNC_VAULT_KEY_BITS", SYNC_VAULT_KEY_BITS},
		{"SYNC_NONCE_BYTES", "nonceSize", nonceSize},
		{"SYNC_TAG_BYTES", "tagSize", tagSize},
		{"SYNC_AAD_FORMAT_VERSION", "formatVersion", formatVersion},
		// THE KDF GENERATION IS HERE TOO, because THIS package defines what
		// generation 1 IS and the browser has to know it before it derives: see
		// wireVectorKDFGeneration.
		{"SYNC_KDF_VERSION_V1", "wireVectorKDFGeneration", wireVectorKDFGeneration},
	} {
		got, ok := jsIntegerDeclaration(js, tc.decl)
		if !ok {
			t.Errorf("sync.js no longer declares %s as a plain integer: this test compares the framing "+
				"constants and cannot see that one any more", tc.decl)
			continue
		}
		if got != tc.want {
			t.Errorf("sync.js declares %s = %d and this package's %s is %d: the two sides of the wire "+
				"format disagree, and the failure a browser would report is \"wrong password\" for "+
				"every record", tc.decl, got, tc.goName, tc.want)
		}
	}
}

// wireVectorKDFGeneration is the KDF generation this package's format IS: 1,
// PBKDF2-HMAC-SHA-256 over a user-supplied password. It is the number
// sync_vault_keys.kdf_version carries and the number sync.js compares against
// its own SYNC_KDF_VERSION_V1 BEFORE it spends 600,000 rounds deriving from a row
// it may not be able to derive from. It is a constant of THIS package's format
// rather than of the route that stores it, because what generation 1 IS is decided
// here — internal/server's syncDefaultKDFVersion is the server's half of it.
const wireVectorKDFGeneration = 1

// SYNC_VAULT_KEY_BITS is sync.js's key length in BITS, and it is the one framing
// number this package expresses in BYTES: VaultKeySize is 32 bytes and
// SYNC_VAULT_KEY_BITS is 256 bits. It lives here rather than being derived, so
// the comparison against the JS is between two written-down numbers and not
// between a number and an arithmetic that could itself be wrong.
const SYNC_VAULT_KEY_BITS = VaultKeySize * 8

// syncJSPath locates internal/web/static/sync.js by walking up from this test's
// directory to the module root. It returns an error rather than panicking, and
// the caller skips: a checkout without internal/web has nothing to compare.
func syncJSPath() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		candidate := filepath.Join(dir, "internal", "web", "static", "sync.js")
		if _, err := os.Stat(candidate); err == nil {
			return candidate, nil
		}
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return "", fmt.Errorf("no internal/web/static/sync.js under the module root %s", dir)
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", errors.New("no go.mod and no internal/web/static/sync.js above " + dir)
		}
		dir = parent
	}
}

// jsIntegerDeclaration returns the integer sync.js assigns to `var name`, and
// whether it found a plain integer declaration at all.
//
// THE SHAPE IT ACCEPTS IS `var NAME = 256;` and nothing wider. A computed value,
// a value read from the page, or a value assigned in two places is not this
// test's subject: the claim it makes is that each number is written down ONCE on
// each side, and a wider pattern would let a second assignment somewhere else in
// the file slip past it.
func jsIntegerDeclaration(js, name string) (int, bool) {
	pattern := regexp.MustCompile(`(?m)^var\s+` + regexp.QuoteMeta(name) + `\s*=\s*(\d+)\s*;`)
	match := pattern.FindStringSubmatch(js)
	if match == nil {
		return 0, false
	}
	value, err := strconv.Atoi(match[1])
	if err != nil {
		return 0, false
	}
	return value, true
}
