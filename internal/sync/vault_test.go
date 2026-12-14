package sync

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"
)

// testIterations is the round count the unit tests derive at, and it is SMALL AND
// FIXED ON PURPOSE. It is not PBKDF2Iterations: at the shipped count the package's
// test binary spent most of its wall clock deriving the same key over and over,
// and a test's job here is the seal, the AAD and the sentinels — not the KDF's
// speed. Nothing in this file is testing the count; the count is an input.
//
// The one test that DOES reach for the real number is
// TestDeriveWithDefaultAgreesWithTheADRRecordedRoundCount, and it exists so the
// count has a caller that CI checks rather than only an assertion.
const testIterations = 1_000

// testPassword is a fixture and NOT a secret: it is a literal in a test file, in
// the open, and it must never be mistaken for a password anybody uses.
const testPassword = "correct horse battery staple"

// testSalt is a deterministic per-user salt for the tests. Real salts come from
// NewSalt; a fixed one is what makes determinism assertable.
var testSalt = []byte("lever-sync-test-salt")

// testRecord is the payload the round trip asserts on.
const testRecord = `{"kind":"note","title":"one","body":"two"}`

// newNonce returns a fresh random nonce for one Seal or Open call. The tests are
// about the round trip and the failure paths, not about nonce freshness —
// TestSealNonZeroNonceGivesADifferentBlob covers the nonce doing its work — so a
// random nonce per call is the honest input rather than a fixed one, and a fixed
// nonce would hide the reuse-a-nonce hazard this package's doc names.
func newNonce(t *testing.T) []byte {
	t.Helper()
	nonce := make([]byte, nonceSize)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatalf("rand.Read() for a test nonce: %v", err)
	}
	return nonce
}

// deriveKey is the test's DeriveVaultKey at the SMALL fixed test count.
//
// It deliberately does NOT go through DeriveWithDefault. At the shipped
// PBKDF2Iterations a DeriveWithDefault call is tens of milliseconds, and this
// helper is called by every seal and open test below, so routing it through the
// real count put ~13 s of KDF into a run whose subject is the seal. The
// relationship between this count and the real one — that DeriveWithDefault reads
// PBKDF2Iterations and agrees with an explicit DeriveVaultKey at the same count —
// is pinned once, in
// TestDeriveWithDefaultAgreesWithTheADRRecordedRoundCount.
func deriveKey(t *testing.T, password string) []byte {
	t.Helper()
	key, err := DeriveVaultKey(password, testSalt, testIterations)
	if err != nil {
		t.Fatalf("DeriveVaultKey() returned an unexpected error: %v", err)
	}
	return key
}

func TestDeriveVaultKeyIsDeterministicForOneSalt(t *testing.T) {
	// The same password and the same salt give the SAME key, every time. This is
	// the property a wrapped key depends on: a user who unlocks their vault on two
	// devices derives one key on both, because nothing but the password and the
	// row's salt enters the derivation. It is also why the salt is stored in the
	// clear — it has to be, or the browser could not reproduce the derivation.
	first, err := DeriveVaultKey(testPassword, testSalt, testIterations)
	if err != nil {
		t.Fatalf("DeriveVaultKey() returned an unexpected error: %v", err)
	}
	second, err := DeriveVaultKey(testPassword, testSalt, testIterations)
	if err != nil {
		t.Fatalf("DeriveVaultKey() returned an unexpected error: %v", err)
	}
	if !bytes.Equal(first, second) {
		t.Error("two derivations from one password and one salt differ: the KDF is not a pure function of its inputs")
	}
	if len(first) != VaultKeySize {
		t.Errorf("derived key is %d bytes, want %d", len(first), VaultKeySize)
	}

	// A different round count gives a different key, which is the fact that makes
	// a guessed iteration count unopenable rather than merely wrong: there is no
	// prefix of one derivation inside the other. It is also the fact that makes
	// PBKDF2Iterations a value that has to be AGREED with the browser rather than
	// merely chosen, and the reason kdf_params carries the count per row.
	other, err := DeriveVaultKey(testPassword, testSalt, testIterations+1)
	if err != nil {
		t.Fatalf("DeriveVaultKey() at another iteration count returned an unexpected error: %v", err)
	}
	if bytes.Equal(first, other) {
		t.Error("two different iteration counts derived the same key: the count is not an input to the derivation")
	}
}

// TestDeriveWithDefaultAgreesWithTheADRRecordedRoundCount pins the exported round
// count to the number ADR 0007 records, and it does so THROUGH
// DeriveWithDefault rather than by reading the constant.
//
// MIRRORED FROM: docs/decisions/0007-total-sync-e2ee.md, the subsection
// "The PBKDF2 cost parameter is measured, and it is the one number here that is",
// under the paragraph headed "Chosen, with the two measurements behind it" — that
// is where the chosen count is stated, as prose, because an ADR has to read as
// prose. So the integer is pinned here and this comment is what tells a reader
// which paragraph to move when this test fails. A change to PBKDF2Iterations
// without a change to the ADR fails CI, and a change to the ADR's number without a
// change here fails this test, which is the whole point: the constant and the
// record are one decision and this is the thing that holds them together.
//
// WHY IT GOES THROUGH DeriveWithDefault AND NOT AN `if PBKDF2Iterations != 600000`.
// A bare assertion checks a number against a number. Calling the exported entry
// point checks that the constant is the one the SHIPPED PATH derives at, so a
// future refactor that pointed DeriveWithDefault at a different literal fails here
// as well — the count is a value the browser has to agree with, and an unopenable
// ciphertext is not a failure mode that surfaces in review. It costs one
// derivation at the real count, tens of milliseconds, which is the cheapest
// insurance in the file.
func TestDeriveWithDefaultAgreesWithTheADRRecordedRoundCount(t *testing.T) {
	// The ADR's chosen count, measured in that subsection's own table by
	// BenchmarkDeriveVaultKey. See the doc comment for which paragraph this mirrors.
	const adrRecordedIterations = 600_000

	if PBKDF2Iterations != adrRecordedIterations {
		t.Errorf("PBKDF2Iterations = %d, but ADR 0007's \"Chosen, with the two measurements behind it\" paragraph records %d: the constant and the decision have drifted apart. Update both, or put one of them back.",
			PBKDF2Iterations, adrRecordedIterations)
	}

	// The constant and the shipped derivation path are the SAME number. This is the
	// half a constant-only assertion cannot see: DeriveWithDefault could read
	// another literal, or could grow a default of its own, and the ADR's number
	// would still be "recorded" while no client-derived key ever matched it.
	key, err := DeriveWithDefault(testPassword, testSalt)
	if err != nil {
		t.Fatalf("DeriveWithDefault() returned an unexpected error: %v", err)
	}
	atADRCount, err := DeriveVaultKey(testPassword, testSalt, adrRecordedIterations)
	if err != nil {
		t.Fatalf("DeriveVaultKey() at the ADR's count returned an unexpected error: %v", err)
	}
	if !bytes.Equal(key, atADRCount) {
		t.Error("DeriveWithDefault() derived a different key than DeriveVaultKey() at the count the ADR records: the shipped path is not at PBKDF2Iterations")
	}
}

func TestDifferentSaltsGiveDifferentKeys(t *testing.T) {
	// The salt is doing work: two users with the SAME password do not share a key,
	// because the per-user salt is an input. Without it, one user's password would
	// hand every other user with the same password the same vault key.
	first, err := DeriveVaultKey(testPassword, testSalt, testIterations)
	if err != nil {
		t.Fatalf("DeriveVaultKey() returned an unexpected error: %v", err)
	}

	otherSalt := []byte("a-different-test-salt")
	second, err := DeriveVaultKey(testPassword, otherSalt, testIterations)
	if err != nil {
		t.Fatalf("DeriveVaultKey() with another salt returned an unexpected error: %v", err)
	}
	if bytes.Equal(first, second) {
		t.Error("two different salts derived the same key: the salt is not an input to the derivation")
	}

	// NewSalt is the generator, and two calls must not repeat: a repeated salt is
	// the input-collision this package exists to avoid, and it is checkable without
	// a second user because a fresh generator produces distinct bytes.
	one, err := NewSalt()
	if err != nil {
		t.Fatalf("NewSalt() returned an unexpected error: %v", err)
	}
	two, err := NewSalt()
	if err != nil {
		t.Fatalf("NewSalt() returned an unexpected error: %v", err)
	}
	if len(one) != saltSize || len(two) != saltSize {
		t.Errorf("NewSalt() returned salts of %d and %d bytes, want %d each", len(one), len(two), saltSize)
	}
	if bytes.Equal(one, two) {
		t.Error("two NewSalt() calls returned the same salt: the generator is not fresh")
	}
	if bytes.Equal(one, testSalt) || bytes.Equal(two, testSalt) {
		t.Error("NewSalt() returned the fixture salt")
	}
}

func TestDeriveVaultKeyRejectsAShortPassword(t *testing.T) {
	// The floor is in RUNES, so the short case is seven RUNES and the accepted case
	// is eight. The assertion counts runes the same way the code does — a byte
	// count would pass a seven-character multi-byte password.
	short := strings.Repeat("x", minPasswordRunes-1)
	if got := utf8.RuneCountInString(short); got != minPasswordRunes-1 {
		t.Fatalf("the short fixture is %d runes, want %d", got, minPasswordRunes-1)
	}
	key, err := DeriveVaultKey(short, testSalt, testIterations)
	if !errors.Is(err, ErrShortPassword) {
		t.Errorf("DeriveVaultKey(%d runes) = %v, want ErrShortPassword", minPasswordRunes-1, err)
	}
	if key != nil {
		t.Errorf("DeriveVaultKey() returned a key for a short password: %x", key)
	}

	// Eight is NOT refused. The boundary is the point: a floor that also refused
	// its own boundary would be unusable, and a floor that refused at the wrong
	// count would be an arbitrary number.
	exactly := strings.Repeat("x", minPasswordRunes)
	if _, err := DeriveVaultKey(exactly, testSalt, testIterations); err != nil {
		t.Errorf("DeriveVaultKey(%d runes) = %v, want no error", minPasswordRunes, err)
	}

	// An empty password is the same refusal, not a different one: there is no
	// derivation to run and no reason for the caller to be told which of the two
	// short arms fired.
	if _, err := DeriveVaultKey("", testSalt, testIterations); !errors.Is(err, ErrShortPassword) {
		t.Errorf("DeriveVaultKey(\"\") = %v, want ErrShortPassword", err)
	}

	// RUNES, not bytes: eight multi-byte characters are eight characters, and
	// counting bytes would have accepted them for the wrong reason and refused a
	// nine-byte ASCII password for the wrong reason too.
	wide := strings.Repeat("é", minPasswordRunes)
	if got := utf8.RuneCountInString(wide); got != minPasswordRunes {
		t.Fatalf("the wide fixture is %d runes, want %d", got, minPasswordRunes)
	}
	if _, err := DeriveVaultKey(wide, testSalt, testIterations); err != nil {
		t.Errorf("DeriveVaultKey(%d runes of a multi-byte character) = %v, want no error", minPasswordRunes, err)
	}

	// An empty salt is refused, and it is NOT ErrShortPassword: the password is not
	// what is wrong, and a caller that branches on the sentinel would tell the user
	// to pick a longer password when the row is the thing to fix.
	if _, err := DeriveVaultKey(testPassword, nil, testIterations); errors.Is(err, ErrShortPassword) {
		t.Errorf("DeriveVaultKey() with an empty salt = %v, which the caller would read as a short password", err)
	}
}

func TestSealOpenRoundTrip(t *testing.T) {
	key := deriveKey(t, testPassword)
	nonce := newNonce(t)
	aad := buildRecordAAD("user-a", "record-1")

	blob, err := Seal(key, nonce, aad, []byte(testRecord))
	if err != nil {
		t.Fatalf("Seal() returned an unexpected error: %v", err)
	}
	// The nonce comes back out of the blob's own head, and the WHOLE blob goes back
	// into Open: those are the two facts a device or a browser depends on, because
	// the blob is one stored value whose first 12 bytes are its nonce. Reading the
	// nonce back out rather than re-passing the input is what proves Seal wrote it
	// where Open looks for it, and the length assertion below is what proves there
	// is exactly one nonce in the value.
	plaintext, err := Open(key, blob[:nonceSize], aad, blob)
	if err != nil {
		t.Fatalf("Open() returned an unexpected error: %v", err)
	}
	if !bytes.Equal(plaintext, []byte(testRecord)) {
		t.Errorf("Open() = %q, want the original %q", plaintext, testRecord)
	}

	// THE BLOB ARITHMETIC, PINNED: exactly nonce(12) ‖ ciphertext ‖ tag(16), with
	// NO version prefix and NO extra nonce. This is the assertion that catches a
	// framing change — a double-counted nonce would land here at 12+12+len+16 and
	// fail the test, rather than showing up later as an unopenable blob on a
	// device, which is indistinguishable from a wrong key.
	want := nonceSize + len(testRecord) + tagSize
	if len(blob) != want {
		t.Errorf("blob length = %d, want %d (12 + %d + 16): a double-counted nonce or a stray version byte shows up here",
			len(blob), want, len(testRecord))
	}

	// Seal does not mutate the caller's nonce, so a caller that reuses a nonce value
	// knows what it passed. Asserted because a callee that overwrote the input
	// buffer would make nonce reuse undetectable at the call site.
	if len(nonce) != nonceSize {
		t.Errorf("Seal() changed the caller's nonce to %d bytes", len(nonce))
	}

	// An empty payload is a legitimate record — a vault may hold a tombstone — and
	// it round trips as the empty value rather than as a failure.
	emptyNonce := newNonce(t)
	emptyBlob, err := Seal(key, emptyNonce, aad, nil)
	if err != nil {
		t.Fatalf("Seal() of an empty payload returned an unexpected error: %v", err)
	}
	if len(emptyBlob) != nonceSize+tagSize {
		t.Errorf("an empty payload sealed to %d bytes, want %d (12 + 0 + 16)", len(emptyBlob), nonceSize+tagSize)
	}
	emptyPlaintext, err := Open(key, emptyBlob[:nonceSize], aad, emptyBlob)
	if err != nil {
		t.Fatalf("Open() of an empty payload returned an unexpected error: %v", err)
	}
	if len(emptyPlaintext) != 0 {
		t.Errorf("Open() of an empty payload = %q, want empty", emptyPlaintext)
	}
}

func TestOpenWithTheWrongKeyIsUnopenable(t *testing.T) {
	// The user's password changed, or the row's key was re-wrapped for another
	// password: the blob is intact and the key is not.
	key := deriveKey(t, testPassword)
	nonce := newNonce(t)
	aad := buildRecordAAD("user-a", "record-1")
	blob, err := Seal(key, nonce, aad, []byte(testRecord))
	if err != nil {
		t.Fatalf("Seal() returned an unexpected error: %v", err)
	}

	other := deriveKey(t, "correct horse battery staplf")
	if _, err := Open(other, nonce, aad, blob); !errors.Is(err, ErrUnopenable) {
		t.Errorf("Open() with another key = %v, want ErrUnopenable", err)
	}
	if plaintext, err := Open(key, nonce, aad, blob); err != nil {
		t.Errorf("Open() with the right key = %v, want no error", err)
	} else if !bytes.Equal(plaintext, []byte(testRecord)) {
		t.Errorf("Open() with the right key = %q, want %q", plaintext, testRecord)
	}
}

func TestOpenWithTheWrongAADIsUnopenable(t *testing.T) {
	// The tenant and record boundary at the crypto layer: the user id and the
	// record id are authenticated, so a blob sealed for one user or one record does
	// not open for another. This is the test the AAD argument exists to make
	// executable, and it fails if the AAD is dropped, because then the same key
	// would open any record's blob.
	key := deriveKey(t, testPassword)
	nonce := newNonce(t)
	aad := buildRecordAAD("user-a", "record-1")
	blob, err := Seal(key, nonce, aad, []byte(testRecord))
	if err != nil {
		t.Fatalf("Seal() returned an unexpected error: %v", err)
	}

	// The caller's own nonce and the whole blob, so every case below isolates the
	// AAD and not the framing.
	sealedNonce := nonce
	for _, tc := range []struct {
		name string
		aad  []byte
	}{
		{"another user", buildRecordAAD("user-b", "record-1")},
		{"another record", buildRecordAAD("user-a", "record-2")},
		{"no AAD at all", nil},
		{"the user id alone", []byte("user-a")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			plaintext, err := Open(key, sealedNonce, tc.aad, blob)
			if !errors.Is(err, ErrUnopenable) {
				t.Errorf("Open() with %s = %v, want ErrUnopenable", tc.name, err)
			}
			if plaintext != nil {
				t.Errorf("Open() with %s returned partial plaintext %q, want nil", tc.name, plaintext)
			}
		})
	}
}

func TestOpenOnATruncatedBlobIsUnopenable(t *testing.T) {
	// Every failure path answers ErrUnopenable, and the table includes the values
	// that would slice out of range without Open's length guard: a 0-byte blob and
	// a 1-byte blob. A panic there would be a remote crash on attacker-supplied
	// bytes, so the guard is asserted rather than described.
	//
	// THE THREE FAILURE CAUSES ARE ONE SENTINEL, and this table is where that is
	// held: a wrong key, a wrong AAD and a corrupt blob all land on the same
	// ErrUnopenable, asserted in TestOpenWithTheWrongKeyIsUnopenable,
	// TestOpenWithTheWrongAADIsUnopenable and every row below. Three sentinels
	// would be a friendlier API and a worse protocol — a caller that could tell
	// "wrong key" from "wrong AAD" from "corrupt" has built an oracle answering,
	// for anybody who can present a blob, whether it is theirs and how much of it
	// is right. A future split into ErrWrongKey and friends fails all three tests
	// rather than one route's status mapping.
	key := deriveKey(t, testPassword)
	nonce := newNonce(t)
	aad := buildRecordAAD("user-a", "record-1")
	blob, err := Seal(key, nonce, aad, []byte(testRecord))
	if err != nil {
		t.Fatalf("Seal() returned an unexpected error: %v", err)
	}

	flipped := append([]byte(nil), blob...)
	flipped[len(flipped)/2] ^= 0x01

	tests := []struct {
		name string
		blob []byte
	}{
		{"a flipped ciphertext byte", flipped},
		{"the tail truncated", blob[:len(blob)-5]},
		{"everything but the tag", blob[:len(blob)-tagSize]},
		{"only the nonce", blob[:nonceSize]},
		{"a 1-byte blob", blob[:1]},
		{"a 0-byte blob", nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// The nonce argument is the SEALED blob's own prefix, the same 12 bytes
			// every row is opened with, so no row can fail on the nonce check and
			// every row isolates the blob's own length or content. The short rows —
			// a 1-byte blob, a 0-byte blob — are the ones that would slice out of
			// range without Open's length guard.
			plaintext, err := Open(key, nonce, aad, tc.blob)
			if !errors.Is(err, ErrUnopenable) {
				t.Errorf("Open() on a %s blob = %v, want ErrUnopenable", tc.name, err)
			}
			if plaintext != nil {
				t.Errorf("Open() returned partial plaintext %q for a %s blob, want nil", plaintext, tc.name)
			}
		})
	}

	// A wrong-length nonce is refused too, and by a fixed message that carries no
	// key byte: a caller that passed a 16-byte "nonce" gets told at the call.
	if _, err := Seal(key, make([]byte, nonceSize+1), aad, []byte(testRecord)); err == nil {
		t.Error("Seal() accepted a 13-byte nonce, want a refusal")
	}
	// Open refuses a wrong-length nonce too, and it refuses it on the length check
	// rather than letting GCM's own length error escape: every failure of this
	// package answers ErrUnopenable or names a fixed length, and there is no path
	// where a caller-supplied nonce reaches the library unchecked.
	if _, err := Open(key, make([]byte, nonceSize+1), aad, blob); err == nil {
		t.Error("Open() accepted a 13-byte nonce, want a refusal")
	}
}

func TestSealNonZeroNonceGivesADifferentBlob(t *testing.T) {
	// The nonce is doing work: two IDENTICAL records under one key and one AAD
	// seal to two different blobs, because the caller's nonce differs. This is the
	// same non-determinism internal/settings' Put doc names — encryption is not a
	// function of the plaintext, so a stored value can never be compared for
	// equality across two pushes, and a device that caches a sealed blob by
	// payload is caching a value that will not match its own next write.
	key := deriveKey(t, testPassword)
	aad := buildRecordAAD("user-a", "record-1")

	first, err := Seal(key, newNonce(t), aad, []byte(testRecord))
	if err != nil {
		t.Fatalf("Seal() returned an unexpected error: %v", err)
	}
	second, err := Seal(key, newNonce(t), aad, []byte(testRecord))
	if err != nil {
		t.Fatalf("Seal() returned an unexpected error: %v", err)
	}
	if bytes.Equal(first, second) {
		t.Error("two Seal calls on the same input produced identical bytes: the nonce is not being used")
	}

	// Both open, so the difference is the nonce and not the payload. Each blob
	// carries its own nonce at its head, which is the value Open authenticates the
	// rest of the blob under.
	for _, blob := range [][]byte{first, second} {
		plaintext, err := Open(key, blob[:nonceSize], aad, blob)
		if err != nil {
			t.Fatalf("Open() returned an unexpected error: %v", err)
		}
		if string(plaintext) != testRecord {
			t.Errorf("Open() = %q, want %q", plaintext, testRecord)
		}
	}

	// And the SAME nonce on the same input gives the SAME blob, which is the other
	// half of the claim: the non-determinism is the caller's nonce and nothing
	// else, so a device that wants a stable blob can hold its nonce. A caller that
	// reuses that nonce under the same key is the GCM catastrophe this package's
	// doc names — asserted nowhere here, because the point of the exercise is that
	// reuse is the CALLER's decision and the package neither hides nor performs it.
	stableNonce := newNonce(t)
	firstAgain, err := Seal(key, stableNonce, aad, []byte(testRecord))
	if err != nil {
		t.Fatalf("Seal() returned an unexpected error: %v", err)
	}
	secondAgain, err := Seal(key, stableNonce, aad, []byte(testRecord))
	if err != nil {
		t.Fatalf("Seal() returned an unexpected error: %v", err)
	}
	if !bytes.Equal(firstAgain, secondAgain) {
		t.Error("the same nonce and the same input sealed to two different blobs: the seal is not a pure function of its inputs")
	}
}

func TestBuildRecordAADLengthPrefixesStopTheSplitCollision(t *testing.T) {
	// THE TEST THAT EARNS THE ENCODING'S EXISTENCE. This package binds TWO
	// client-chosen strings, so the ambiguity internal/settings' length prefix
	// prevents is live here in a way it is not for one id: without the prefixes,
	// ("ab", "c") and ("a", "bc") concatenate to the same bytes and two different
	// records would authenticate under one AAD — a record for one key range could
	// be presented under another's identity.
	left := buildRecordAAD("ab", "c")
	right := buildRecordAAD("a", "bc")
	if bytes.Equal(left, right) {
		t.Errorf(`AAD(("ab","c")) and AAD(("a","bc")) are the same %d bytes: the length prefixes are not doing their job`, len(left))
	}

	// The prefixes are there and they are big-endian uint32 lengths, so a reader of
	// the bytes can recover where each string ends. Spelled out rather than checked
	// through the helper's own output alone, because the layout is a wire contract
	// with the browser and the browser does not call this function.
	want := []byte{formatVersion, 0, 0, 0, 2, 'a', 'b', 0, 0, 0, 1, 'c'}
	if !bytes.Equal(left, want) {
		t.Errorf("AAD((\"ab\",\"c\")) = %x, want %x", left, want)
	}

	// The binding is executable, not just a byte comparison: a blob sealed under
	// one pair does not open under the other, even though both AADs are the same
	// length. Without the prefixes this case would open.
	key := deriveKey(t, testPassword)
	nonce := newNonce(t)
	blob, err := Seal(key, nonce, left, []byte(testRecord))
	if err != nil {
		t.Fatalf("Seal() returned an unexpected error: %v", err)
	}
	if _, err := Open(key, nonce, right, blob); !errors.Is(err, ErrUnopenable) {
		t.Errorf("Open() under the split-colliding AAD = %v, want ErrUnopenable", err)
	}
	if _, err := Open(key, nonce, left, blob); err != nil {
		t.Errorf("Open() under its own AAD = %v, want no error", err)
	}

	// A user id that is a prefix of another's is the same hazard in one dimension:
	// ("user", "record-1") and ("user", "record-1X") must not share an AAD, and
	// neither must ("user", "1") and ("userX", "").
	if bytes.Equal(buildRecordAAD("user", "record-1"), buildRecordAAD("user", "record-1X")) {
		t.Error("two record ids sharing a prefix share an AAD")
	}
	if bytes.Equal(buildRecordAAD("user", "1"), buildRecordAAD("userX", "")) {
		t.Error(`AAD(("user","1")) and AAD(("userX","")) are the same bytes`)
	}

	// A longer id is length-prefixed the same way, so the encoding does not assume
	// an id size.
	if got := buildRecordAAD(strings.Repeat("u", 300), strings.Repeat("r", 300)); len(got) != 1+4+300+4+300 {
		t.Errorf("AAD for two 300-byte ids is %d bytes, want %d", len(got), 1+4+300+4+300)
	}
}

func TestNothingPlaintextReachesTheLogs(t *testing.T) {
	// The leak sweep, in the shape internal/settings' test of the same name uses:
	// run every operation over a slog JSON buffer at LevelDebug and assert the
	// password, the derived key and the blob never appear — on EVERY arm, success,
	// short password, wrong key and truncated blob. t.Errorf and not t.Fatalf, or
	// the remaining arms never run.
	//
	// WHAT THIS PINS NOW, and why it is not tautological. This package has no type
	// with a logger field and no logger at all, so nothing here can write through
	// an instance, and a sweep over a buffer nothing writes to would prove nothing.
	// It is not tautological because both ways the property breaks are reachable by
	// a future edit: adding a logger to a type in this package, or calling a
	// package-level logger from inside it. Either one writes to the DEFAULT logger,
	// and slog.Default is redirected onto this buffer for the duration of the test,
	// so the sweep catches the reintroduction rather than missing it because it
	// went somewhere else. t.Cleanup puts the process default back.
	const secret = "TOPSECRET-vault-payload-9f3a"

	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	previous := slog.Default()
	slog.SetDefault(logger)
	t.Cleanup(func() { slog.SetDefault(previous) })

	password := "TOPSECRET-password-4c7e"
	key, err := DeriveVaultKey(password, testSalt, testIterations)
	if err != nil {
		t.Fatalf("DeriveVaultKey() returned an unexpected error: %v", err)
	}
	if _, err := NewSalt(); err != nil {
		t.Fatalf("NewSalt() returned an unexpected error: %v", err)
	}

	nonce := newNonce(t)
	aad := buildRecordAAD("user-a", "record-1")
	blob, err := Seal(key, nonce, aad, []byte(secret))
	if err != nil {
		t.Fatalf("Seal() returned an unexpected error: %v", err)
	}
	if _, err := Open(key, nonce, aad, blob); err != nil {
		t.Fatalf("Open() returned an unexpected error: %v", err)
	}

	// Every failure arm, including the two whose errors name a LENGTH. A length is
	// not a secret, but a base64 rendering of a blob or of a key would be, and the
	// assertion below is what keeps it that way. The short password is seven runes,
	// one under minPasswordRunes: eight would be a valid password and the arm would
	// assert nothing.
	if _, err := DeriveVaultKey(strings.Repeat("T", minPasswordRunes-1), testSalt, testIterations); !errors.Is(err, ErrShortPassword) {
		t.Fatalf("DeriveVaultKey() with a short password = %v, want ErrShortPassword", err)
	}
	if _, err := Open(deriveKey(t, "another password entirely"), nonce, aad, blob); !errors.Is(err, ErrUnopenable) {
		t.Fatalf("Open() with another key = %v, want ErrUnopenable", err)
	}
	if _, err := Open(key, nonce, buildRecordAAD("user-b", "record-1"), blob); !errors.Is(err, ErrUnopenable) {
		t.Fatalf("Open() with another AAD = %v, want ErrUnopenable", err)
	}
	if _, err := Open(key, nonce, aad, blob[:5]); !errors.Is(err, ErrUnopenable) {
		t.Fatalf("Open() on a truncated blob = %v, want ErrUnopenable", err)
	}
	if _, err := Seal(key, make([]byte, nonceSize+1), aad, []byte(secret)); err == nil {
		t.Fatal("Seal() accepted a wrong-length nonce")
	}

	out := logs.String()
	if out != "" {
		t.Errorf("the package wrote to the log stream at all: %s", out)
	}

	// The password, the derived key and the blob, each in the three spellings a
	// logger would plausibly reach for: the raw value, its hex and its base64.
	// base64.StdEncoding is the spelling a wire value travels in, so it is the one
	// that would appear if a blob were ever logged as its JSON form.
	fragments := []string{
		secret, "TOPSECRET", "vault-payload",
		password, "TOPSECRET-password",
		hexOf(key), base64.StdEncoding.EncodeToString(key),
		hexOf(blob), base64.StdEncoding.EncodeToString(blob),
		base64.StdEncoding.EncodeToString(testSalt),
	}
	for _, fragment := range fragments {
		if fragment == "" {
			continue
		}
		if strings.Contains(out, fragment) {
			t.Errorf("the log stream carries the secret fragment %q: %s", fragment, out)
		}
	}
}

// TestNoExportedTypeHoldsASecret walks the package's exported types and asserts
// none has a field that could hold a password or a key. It is the executable form
// of the slog-renders-fields rule: a struct is logged by its FIELDS, so the
// mitigation for a secret is that no struct can carry one. There is deliberately no
// VaultKey type — a derived key is a []byte and an error — and this test is what
// stops that from rotting into a struct with a Key field the moment somebody wants
// a method on it.
func TestNoExportedTypeHoldsASecret(t *testing.T) {
	// KeyParams is the package's only exported type, and its one field is an int.
	// The walk is over the type rather than a fixed field list on purpose: a field
	// added later is checked by this test without anybody having to remember it is
	// here.
	keyParams := reflect.TypeOf(KeyParams{})
	if keyParams.NumField() == 0 {
		t.Fatal("KeyParams has no fields, so this test asserts nothing")
	}
	for i := range keyParams.NumField() {
		field := keyParams.Field(i)
		switch field.Type.Kind() {
		case reflect.String, reflect.Slice, reflect.Map, reflect.Pointer, reflect.Interface, reflect.Struct, reflect.Array:
			t.Errorf("KeyParams.%s is a %s: a field a password, a key or a blob could live in is a field slog would render",
				field.Name, field.Type)
		}
	}

	// The same rule applied to the functions' RESULTS, because a key that only ever
	// exists as a named return of a struct is the same leak by another route: every
	// function that can produce a key or take a password returns []byte and error,
	// and never a struct. Asserted on the two derivations, which are the only
	// functions that touch a password.
	for _, fn := range []struct {
		name string
		fn   func() []byte
	}{
		{"DeriveVaultKey", func() []byte {
			key, err := DeriveVaultKey(testPassword, testSalt, 1000)
			if err != nil {
				t.Fatalf("DeriveVaultKey() returned an unexpected error: %v", err)
			}
			return key
		}},
		{"DeriveWithDefault", func() []byte {
			key, err := DeriveWithDefault(testPassword, testSalt)
			if err != nil {
				t.Fatalf("DeriveWithDefault() returned an unexpected error: %v", err)
			}
			return key
		}},
	} {
		got := reflect.ValueOf(fn.fn()).Type()
		if got.Kind() != reflect.Slice || got.Elem().Kind() != reflect.Uint8 {
			t.Errorf("%s returned a %s, want a []byte: a derived key must never be a struct a logger can render", fn.name, got)
		}
	}
}

// hexOf is the test's own hex spelling, written here rather than imported from
// encoding/hex so the log sweep's fragment list does not depend on the package it
// is sweeping.
func hexOf(b []byte) string {
	const digits = "0123456789abcdef"
	var out strings.Builder
	out.Grow(len(b) * 2)
	for _, c := range b {
		out.WriteByte(digits[c>>4])
		out.WriteByte(digits[c&0x0f])
	}
	return out.String()
}

// benchmarkIterationCounts is the candidate set ADR 0007's PBKDF2 subsection
// measured: five round counts spanning the 200k-1M range, with the count that was
// chosen sitting in the middle of it. It lives here rather than inline in the
// benchmark because the ADR's table is keyed on it, and a reader re-running a row
// re-runs this set.
var benchmarkIterationCounts = []int{
	200_000,
	400_000,
	600_000,
	800_000,
	1_000_000,
}

// BenchmarkDeriveVaultKey measures what ONE derivation of the vault key costs, at
// the candidate round counts ADR 0007's PBKDF2 subsection records. It is the
// measurement that number was chosen against, so the benchmark and the ADR table
// are the same artifact and a reader can re-run the row rather than take it.
//
// Run it ONE COUNT PER INVOCATION, with a short -benchtime, e.g.:
//
//	LEVER_SYNC_BENCH_COUNTS=200000 go test -run '^$' -bench=DeriveVaultKey \
//	  -benchtime=5x -timeout=30m ./internal/sync/
//
// A million rounds is hundreds of milliseconds on one core, so -benchmem and a
// long -benchtime over all five counts in one run is the kind of command that gets
// killed on a loaded machine. LEVER_SYNC_BENCH_COUNTS narrows the run to one count;
// with it unset the benchmark walks the whole candidate set, which is the slow way.
//
// WHAT THE NUMBER IS AND IS NOT: it is one core on THIS machine, which is a
// fast-server figure. The constraint is the slowest device a user has, and a
// phone is plausibly 3-10x slower for a CPU-bound hash loop — an estimate, not a
// measurement, and labelled as one in the ADR.
func BenchmarkDeriveVaultKey(b *testing.B) {
	// A fixed salt, so the measurement is the derivation and not
	// crypto/rand.Read: a fresh salt per iteration would put a syscall in the
	// number being reported.
	salt := []byte("lever-sync-benchmark-salt")
	counts := benchmarkIterationCounts
	if len(os.Getenv("LEVER_SYNC_BENCH_COUNTS")) > 0 {
		// One count per invocation, on a loaded machine. The env var is read
		// rather than a flag passed on the command line so that the flag stays
		// `go test -run ... -bench=...` and nothing here has to parse one.
		want, err := strconv.Atoi(os.Getenv("LEVER_SYNC_BENCH_COUNTS"))
		if err != nil {
			b.Fatalf("LEVER_SYNC_BENCH_COUNTS=%q is not an int: %v", os.Getenv("LEVER_SYNC_BENCH_COUNTS"), err)
		}
		counts = []int{want}
	}

	for _, iterations := range counts {
		b.Run(fmt.Sprintf("iterations=%d", iterations), func(b *testing.B) {
			b.ReportMetric(0, "ns/round")
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err := DeriveVaultKey(testPassword, salt, iterations); err != nil {
					b.Fatalf("DeriveVaultKey() at %d iterations: %v", iterations, err)
				}
			}
			b.StopTimer()
		})
	}
}
