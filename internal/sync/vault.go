// Package sync is the end-to-end encryption seam for synced vault records: the
// vault key derivation and the record seal, and nothing else.
//
// A vault key is derived from a USER-SUPPLIED password with PBKDF2-HMAC-SHA-256,
// and one record is sealed with AES-256-GCM under that key with the user id and
// the record id bound into the AAD. EVERY IMPORT IN THIS PACKAGE IS THE STANDARD
// LIBRARY — the nine are crypto/aes, crypto/cipher, crypto/pbkdf2,
// crypto/rand, crypto/sha256, encoding/binary, errors, fmt and
// unicode/utf8 — so the direct-dependency count stays at the settled four.
// (log/slog appears in this package's TESTS and nowhere in the production
// file, which is the point: there is no logger to leak a key INTO.)
//
// THE WIRE FORMAT IS SPECIFIED HERE AND PINNED IN WIRE_VECTOR_TEST.GO, and the
// two facts belong in one paragraph because the second only makes sense after
// the first. internal/web/static/sync.js re-implements all of it in WebCrypto —
// the blob layout, the AAD layout, the PBKDF2 parameters, the tag length — and a
// framing that disagrees on either side is a vault that reports "wrong password"
// for every record, with no error that says so. wire_vector_test.go holds ONE
// FIXED VECTOR as checked-in literals: the derived key in hex, the AAD bytes in
// hex and the sealed blob in base64, each beside the JS expression that produces
// the same bytes. IT PINS THE GO SIDE ONLY. The tree has no JavaScript runner and
// this package cannot execute a browser, so the JS half is pinned by READING it
// against the vector — which is what makes a change to the framing a diff a
// reader can see in both files at once, rather than a fact nobody re-checks.
//
// WHY THIS IS A LEAF AND NOT A HANDLER PACKAGE. There are no routes here and no
// Store access: this holds a KDF, a cipher and the two byte layouts that make
// them interoperable. That is the same standing internal/settings has, and it is
// why the alternative — putting it in cmd/lever — is refused: a cryptographic seam
// in the composition root cannot be unit-tested without building the whole app.
//
// WHY IT IS A SIBLING TO internal/settings AND NOT A REUSE OF IT. The two derive a
// key for encryption and stop there. internal/settings derives a per-user key from
// an OPERATOR MASTER KEY with HKDF and binds the user id into the AAD; the vault
// key is derived from a password the user typed by PBKDF2 and must be openable by
// the browser, which has no HKDF-over-a-server-secret equivalent in this design.
// Sharing a package would fuse two lifetimes: one rotates by reconfiguring a
// process, the other by N clients re-wrapping their key. It also would put a
// browser-facing KDF in the same file as an operator-facing one, so the next
// reader of either could not tell which trust model a change belongs to. The
// duplicated shape — an AEAD, an AAD builder, a length guard — is the cheaper cost.
//
// WHAT THIS BUYS, STATED SO IT CANNOT BE OVERCLAIMED LATER.
//
// It CAN: a leak of the STORAGE LAYER — a pg_dump, a snapshot, a WAL archive, a
// replica, a read-only role, a stolen cold disk — yields ciphertext and therefore
// yields nothing, PROVIDED the user's encryption password is not also obtained.
// And unlike internal/settings, it holds even for a compromised lever PROCESS:
// the vault key is never in this process at all. It is derived in the browser from
// a password that is never stored, and this package derives one only so that
// server-side tooling agrees with the browser on the wire format rather than
// drifting from it.
//
// It CANNOT: anything about METADATA. Record ids, payload sizes, versions and
// timestamps are visible to the server and to any reader of the database, so this
// is content secrecy and not access-pattern secrecy. It also cannot repair a weak
// password — the KDF raises the cost of an exhaustive search and does not remove
// it, which is what PBKDF2Iterations is for and why its value is measured against
// a brute-forcer rather than chosen (see the note below).
//
// THE AAD LAYOUT IS SPECIFIED HERE, AND buildRecordAAD IS THE HELPER THAT BUILDS
// IT: formatVersion(1) ‖ uint32-be(len(userID)) ‖ userID ‖ uint32-be(len(recordID))
// ‖ recordID. Both length prefixes are MANDATORY, because this package binds two
// client-chosen strings and not one: without them ("ab", "c") and ("a", "bc")
// concatenate to the same bytes and two records would authenticate under one AAD —
// the exact collision internal/settings' length prefix exists to prevent, and live
// here in a way it is not for a single id.
// TestBuildRecordAADLengthPrefixesStopTheSplitCollision is the test that earns the
// encoding's existence: it asserts the two AADs differ, that the bytes are
// formatVersion ‖ 2 ‖ "ab" ‖ 1 ‖ "c" exactly, and that a blob sealed under one does
// not open under the other.
//
// ONLY IMMUTABLE DATA GOES IN. Never updated_at, never a size or a version — a
// mutable field would make a legitimate edit a permanent decrypt failure, because
// the new AAD would not match the one the ciphertext was sealed under. recordID is
// safe to bind precisely because it is immutable by construction: it is the
// Archimedes row's natural key, so a record that changed its id is a different
// record and is entitled to be unreadable. userID is likewise immutable.
//
// There is deliberately no key-version byte in the AAD, which is a difference from
// internal/settings and not an omission. There, the key version is a process
// constant and a downgrade is refused by reconfiguring the process; here the key
// comes from a password, so there is no process-side version to bind. The place a
// v2 KDF is recorded is KeyParams, in sync_vault_keys.kdf_params, not a byte a
// browser would have to guess.
//
// THE BLOB LAYOUT IS nonce(12) ‖ ciphertext ‖ tag(16), and THE NONCE IS THE
// CALLER'S. Seal does not generate one, which is the opposite of what a Go-only
// reader would expect and is the whole point: WebCrypto's AES-GCM takes an
// explicit IV and never generates one, so a server that generated its own nonce
// would be describing a wire format that the only implementation which matters
// cannot produce. NewSalt is the one generator in this package and it uses
// crypto/rand; a nonce is never random here, it is supplied, so that a device and
// a browser can re-derive the same blob layout from the same inputs. Reusing a
// nonce under one key is a catastrophic GCM failure (it leaks the authentication
// key), which is why the nonce is a required argument and not an optional one.
//
// THE SHAPE IS THE MITIGATION, NOT ANY METHOD ON A TYPE. slog's JSON handler
// renders a struct by its FIELDS, not through String() — the mistake
// internal/web's TestHumanNeverLeaksTheSessionID pins, and the reason a String
// method would be false comfort here. So there is NO VaultKey type: a derived key
// is a []byte and an error, and there is no struct for a logger to render. No type
// in this package has a field that could hold a password or a key, which is a
// property a reader can check by looking at the exported surface rather than by
// trusting a comment.
//
// THE PACKAGE LOGS NOTHING, and that is a property rather than an omission: there
// is no logger field, no counter and no diagnostic state anywhere in it, and the
// production file imports no logger at all.
// TestNothingPlaintextReachesTheLogs pins the absence by running every operation
// over a slog buffer at LevelDebug — with slog.Default redirected onto that
// buffer, so a future reintroduction writes somewhere the sweep is looking — and
// asserting the password, the derived key and the blob never appear. The plaintext
// mitigation is therefore UNREACHABILITY, not erasure: Go keeps a slice on the
// stack until it goes out of scope, there is no memclr, and a 600k-round PBKDF2 is
// not a value worth a memory-clearing pass. What makes that acceptable is the
// type-level guarantee above. Error text follows the same rule from the other
// direction: no password, no key, no salt and no blob byte appears in any error
// this package returns, only fixed strings, and a caller branches with
// errors.Is rather than by comparing text (AGENTS.md).
//
// THE ROUND COUNT IS MEASURED, AND IT IS STILL NOT A DEFENCE IN DEPTH.
// PBKDF2Iterations below is the count two measurements chose — the cost one
// derivation pays on the slowest device a user has, and the cost an offline
// guesser pays — and ADR 0007's subsection "The PBKDF2 cost parameter is measured,
// and it is the one number here that is" records both. Neither measurement makes
// PBKDF2 the RIGHT kdf: memory-hard KDFs (Argon2, scrypt) are not in the standard
// library, so choosing one is a fifth direct dependency, and PBKDF2 is the choice
// made inside that constraint rather than the choice made on its merits. A reader
// who lifts the constraint should be able to see from the ADR that the number was
// never defence in depth.
//
// The package is named internal/sync because that is the seam it serves — the
// synced vault — and not because it imports "sync": the standard library's sync is
// in its dependency graph only transitively, through crypto/rand.
package sync

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"unicode/utf8"
)

const (
	// PBKDF2Iterations is the round count the vault key is derived at. It is
	// exported because a wrapped key is only recoverable at the SAME count, and a
	// client that guessed wrong gets an unopenable ciphertext with no diagnostic —
	// there is no error to distinguish a wrong count from a wrong password.
	//
	// THE NUMBER IS MEASURED, NOT COPIED, and both measurements are in ADR 0007's
	// subsection "The PBKDF2 cost parameter is measured, and it is the one number
	// here that is". BenchmarkDeriveVaultKey in this package's tests is the
	// benchmark that produced the derivation-cost table: 72.2 ms for one
	// derivation of this count on the measuring machine, against 24.4 ms at 200k
	// and 120.9 ms at 1M. The candidate set was 200k / 400k / 600k / 800k / 1M and
	// 600k is what survived both constraints — bearable on the slowest device a
	// user has, and long enough against an offline guesser that the honest answer
	// is that the round count is not where that fight is won.
	//
	// TestDeriveWithDefaultAgreesWithTheADRRecordedRoundCount pins this value to
	// the ADR's, reached through DeriveWithDefault, so the constant cannot drift
	// from the record it was chosen in.
	//
	// DeriveWithDefault is this constant's reader, and it is an exported function
	// for exactly that reason: a constant nothing reads is a number nobody has to
	// keep in step with the ADR, and the browser's decrypt path must agree with it.
	PBKDF2Iterations = 600_000

	// VaultKeySize is the length of a derived vault key: AES-256. It is also the
	// length aes.NewCipher is handed, since 32 is one of the three sizes it
	// accepts, so a change here would be a change to the cipher as well as to the
	// KDF.
	VaultKeySize = 32

	// formatVersion is the AAD layout's version, its first byte. Bump it only with
	// a change to the AAD layout itself, because a ciphertext sealed under the
	// previous layout will not open under the new one — the AAD is authenticated,
	// so a mismatch is an authentication failure and not a readable diagnostic.
	// The blob carries no version byte for the same reason the AAD has no
	// key-version byte; see the package doc.
	formatVersion = 1

	// nonceSize and tagSize are the two halves of the blob's framing: the GCM
	// nonce is 96 bits and the authentication tag is 16 bytes, which is what
	// crypto/cipher.NewGCM documents and what WebCrypto's AES-GCM uses.
	nonceSize = 12
	tagSize   = 16

	// minBlobLength is nonceSize + tagSize: the shortest value this package can
	// ever produce (an empty payload), and therefore the shortest value Open will
	// slice into.
	minBlobLength = nonceSize + tagSize

	// minPasswordRunes is the floor on the encryption password, in RUNES and not
	// bytes: a password of eight non-ASCII characters is eight characters, and
	// counting bytes would silently make it longer than the caller typed.
	//
	// WHAT IT IS AND WHAT IT IS NOT. It is a floor against the shortest plausible
	// typo — "abc" is not a password anybody meant to use, and a vault key derived
	// from it is a vault key an attacker reaches without any search at all. It is
	// NOT an entropy claim: PBKDF2 raises the cost of a search, it does not supply
	// the entropy the password was missing, and a password manager's output needs
	// no floor at all. The honest figure for that comes from PBKDF2Iterations and
	// from the user's own choice, neither of which a length check touches.
	minPasswordRunes = 8

	// saltSize is NewSalt's output: 16 bytes of crypto/rand, against the 8 bytes
	// RFC 8018 recommends as a minimum. It is generous rather than minimal because
	// a salt is stored in the clear next to the wrapped key and costs nothing to
	// make long, and because a per-user salt is the one input where being wrong
	// means two users share a derivation input.
	saltSize = 16
)

// KeyParams is the JSON stored in sync_vault_keys.kdf_params. It is empty in v1
// and exists so a v2 KDF can coexist with a v1 row: a reader that finds a
// parameter set it does not recognise has somewhere to look, instead of a row it
// can only fail to open.
type KeyParams struct {
	// Iterations is the PBKDF2 round count the row's wrapped key was derived at.
	// It is a field rather than only a package constant because a v2 KDF may
	// choose a different count per row, and a v1 row's count must be recoverable
	// from the row itself — a wrapped key is only openable at the count it was
	// wrapped at.
	Iterations int `json:"iterations"`
}

// ErrShortPassword means the encryption password is too short to derive a vault
// key: fewer than minPasswordRunes runes. It is a floor against the shortest
// plausible typo and not an entropy claim — see the constant's note.
var ErrShortPassword = errors.New("sync: the encryption password is too short to derive a vault key")

// ErrUnopenable means the record cannot be opened with this key. It is returned for
// a wrong key, a wrong AAD, and a truncated or corrupt blob, and those THREE ARE
// DELIBERATELY NOT TOLD APART: they are one sentinel and not three, for the
// enumeration reason internal/server's settingsIfMatch states — a distinct error
// per cause would answer "is this someone else's record?" or "how many bytes of
// this are right?" for anybody who can present a blob. A caller branches with
// errors.Is and never by comparing error text.
var ErrUnopenable = errors.New("sync: the record cannot be opened with this key")

// The package's remaining failures are fixed sentences with no caller to branch:
// they mean the caller passed a value this package's own contract forbids, so
// there is nothing for a route to answer differently for. They are unexported
// rather than spelled errors.New at each call site because errBadNonceLength is
// the same sentence at two of them today, and a shared sentinel is what lets a
// future caller branch on "this is a length rule" with errors.Is instead of by
// comparing text.
//
// A wrong-length vault key is deliberately NOT one of them. aes.NewCipher already
// refuses it with "crypto/aes: invalid key length", a message that names the length
// and no key byte, and a second sentinel would say the same thing twice — which is
// the reason newAEAD wraps that error plainly rather than mapping it.
var (
	// errShortSalt means the row's salt is empty, so there is no derivation input
	// and deriving anyway would give every such user the same key.
	errShortSalt = errors.New("the salt is empty")
	// errBadNonceLength means a nonce of the wrong length was supplied. GCM panics
	// on one, so it is refused before the library sees it, in Seal and in Open.
	errBadNonceLength = errors.New("bad nonce length")
	// errBadBlobLength means a produced blob is not the length the framing says it
	// is: an assertion about this package's own output, not about the caller's.
	errBadBlobLength = errors.New("unexpected blob length")
)

// DeriveVaultKey derives the vault key from an encryption password and a
// per-user salt, at the round count given. It is PBKDF2-HMAC-SHA-256 over
// crypto/pbkdf2's five-argument Key — sha256.New, the password, the salt, the
// iteration count and the key length — and returns VaultKeySize bytes.
//
// THE SIGNATURE IS THE FIVE-ARGUMENT ONE, AND A READER SHOULD NOT "FIX" IT. The
// stdlib is
//
//	func Key[Hash hash.Hash](h func() Hash, password string, salt []byte, iter, keyLength int) ([]byte, error)
//
// and golang.org/x/crypto's pbkdf2 — the shape most people remember, because it is
// the one every older tutorial shows — takes a SIXTH argument, the hash function
// func() Hash. That six-argument call does not compile against the standard
// library's, and the difference is the whole reason this package imports
// crypto/pbkdf2 and not x/crypto: taking the six-argument form is taking a fifth
// direct dependency, which go.mod's comment block records as a board decision
// rather than an implementation one.
//
// THE FLOOR IS go.mod's OWN DIRECTIVE, go 1.27.4, and it is what this import
// actually required: crypto/pbkdf2 was verified to build in a throwaway module
// declaring go 1.27.4 on this repo's toolchain, with no bump. The measurement in
// ADR 0007 was taken on go1.27.5-X:nodwarf5, which is ONE MINOR AHEAD of the
// floor, so 1.27.4 is the claim and 1.27.5 is only where it was observed.
//
// THE PASSWORD IS A SECRET AND NOTHING ABOUT IT APPEARS IN AN ERROR'S TEXT. The
// only error this returns is crypto/pbkdf2's own, for an iteration count or key
// length outside the range the library accepts, and that error names neither the
// password nor the salt. A short password is refused here as ErrShortPassword
// BEFORE the KDF runs, so a typo fails cheaply and identically everywhere rather
// than at PBKDF2Iterations' hundreds of thousands of rounds.
//
// The caller owns the returned slice and must not put it on a type a logger could
// render; see the package doc's "the shape is the mitigation" paragraph. Most
// callers want DeriveWithDefault, which fixes the round count at
// PBKDF2Iterations.
func DeriveVaultKey(password string, salt []byte, iterations int) ([]byte, error) {
	// Counted in RUNES, not bytes. The check is a floor against a typo and not an
	// entropy claim — see minPasswordRunes.
	if utf8.RuneCountInString(password) < minPasswordRunes {
		return nil, fmt.Errorf("sync: derive vault key: %w", ErrShortPassword)
	}
	if len(salt) == 0 {
		// A salt is not a secret and an empty one is not a refusal the caller can
		// act on by typing harder: it means the row was written without one, and
		// deriving anyway would give every such user the same key.
		return nil, fmt.Errorf("sync: derive vault key: %w", errShortSalt)
	}

	key, err := pbkdf2.Key(sha256.New, password, salt, iterations, VaultKeySize)
	if err != nil {
		// crypto/pbkdf2 refuses an iteration count below 1 and a key length above
		// (2^32-1) * h.Size(); both are fixed strings from the library and neither
		// carries the password or the salt, so wrapping it plainly is safe and
		// keeps the library's own wording.
		return nil, fmt.Errorf("sync: derive vault key: %w", err)
	}
	return key, nil
}

// DeriveWithDefault derives the vault key at PBKDF2Iterations. It exists so the
// exported constant has a caller: a constant nothing reads is a number nobody has
// to keep in step with the ADR, and the browser's decrypt path must agree with it
// — a client that guessed the round count wrong gets an unopenable ciphertext with
// no diagnostic, so the count has to be a shared constant and not a literal at
// each call site.
//
// Pass iterations explicitly to DeriveVaultKey only when reading a count out of a
// row's kdf_params, which is what the field is for.
func DeriveWithDefault(password string, salt []byte) ([]byte, error) {
	return DeriveVaultKey(password, salt, PBKDF2Iterations)
}

// NewSalt returns a fresh random salt for one user's vault: saltSize bytes from
// crypto/rand. It is the only generator in this package — deliberately, because a
// salt is the one input that must never repeat across users, and because the
// record nonce is NOT generated here (see the package doc's WebCrypto paragraph).
//
// The salt is not a secret: it is stored in the clear beside the wrapped key. It
// is still never logged, since it is the input a derivation is keyed on.
func NewSalt() ([]byte, error) {
	salt := make([]byte, saltSize)
	if _, err := rand.Read(salt); err != nil {
		// crypto/rand has no failure mode short of a broken platform entropy
		// source, and Go's own read panic is not something to paper over: a caller
		// that proceeds with a partially-filled salt would derive a key two users
		// can collide on.
		return nil, fmt.Errorf("sync: new salt: %w", err)
	}
	return salt, nil
}

// Seal encrypts one record's payload under the vault key, returning the blob a
// device or a browser will later Open: nonce(12) ‖ ciphertext ‖ tag(16).
//
// THE NONCE IS SUPPLIED BY THE CALLER AND NOT GENERATED HERE, and the reason is
// the browser rather than taste: WebCrypto's AES-GCM takes an explicit IV and
// never generates one, so a server that generated its own nonce would be
// describing a wire format that the only implementation which matters cannot
// produce. nonce must be exactly nonceSize bytes.
//
// aad is the authenticated additional data buildRecordAAD builds — the user id and
// the record id, length-prefixed — so a blob sealed for one user or one record
// does not open for another. Only immutable values go in; see the package doc.
//
// THE ARITHMETIC, BECAUSE IT READS CORRECTLY AND IS EASY TO DOUBLE-COUNT:
// cipher.AEAD.Seal returns ciphertext ‖ tag(16) — it does NOT prepend the nonce,
// unlike the NewGCMWithRandomNonce form internal/settings uses — so Seal's own job
// is the 12-byte prefix and the wire value is exactly
// 12 + len(plaintext) + 16 bytes.
//
// THE OUTPUT BUFFER IS HAND-BUILT AND NOT HANDED TO Seal AS dst, and that is a
// measured constraint rather than a style choice: crypto/cipher's FIPS 140 GCM path
// writes its ciphertext into dst BEFORE the nonce, so Seal(dst, nonce, …) returns
// nonce ‖ ciphertext ‖ tag only when dst has EXACTLY nonceSize bytes, and returns
// ciphertext ‖ tag with the nonce dropped entirely for any other buffer — a nil
// dst included. A nil dst therefore produces a blob with no nonce in it at all,
// which then fails to open as an authentication error and reads exactly like a
// wrong key. The blob below is assembled by hand for that reason, and
// TestSealOpenRoundTrip's length assertion is what catches a future change to the
// library's behaviour rather than leaving it to surface on somebody's device.
//
// The caller owns both inputs and the output. Seal does not retain any of them,
// and the output is the only value that may be persisted: it is ciphertext, so
// unlike its inputs it is safe in a log or a database.
func Seal(vaultKey, nonce, aad, plaintext []byte) ([]byte, error) {
	// The length guard comes FIRST, because crypto/cipher's GCM PANICS on a
	// wrong-length nonce rather than returning an error. A panic is an AGENTS.md
	// violation in its own right and would be a remote crash on a nonce this
	// package does not even own, so the one input that can kill the process is
	// checked before it reaches the library.
	if len(nonce) != nonceSize {
		return nil, fmt.Errorf("sync: seal: nonce is %d bytes, want %d: %w", len(nonce), nonceSize, errBadNonceLength)
	}

	aead, err := newAEAD(vaultKey)
	if err != nil {
		return nil, err
	}

	// seal is ciphertext ‖ tag(16); dst is nil because nothing is appended to it and
	// Seal's own output buffer is the one below.
	blob := make([]byte, 0, minBlobLength+len(plaintext))
	blob = append(blob, nonce...)
	blob = append(blob, aead.Seal(nil, nonce, plaintext, aad)...)
	if len(blob) != minBlobLength+len(plaintext) {
		// Unreachable while crypto/cipher appends exactly a tag, and worth keeping
		// anyway: this is the assertion that the framing is what the doc says it is.
		return nil, fmt.Errorf("sync: seal: produced %d bytes, want %d: %w", len(blob), minBlobLength+len(plaintext), errBadBlobLength)
	}
	return blob, nil
}

// Open decrypts a blob sealed by Seal, returning the plaintext the caller owns.
//
// blob IS THE WHOLE BLOB, nonce and all: nonce(12) ‖ ciphertext ‖ tag(16), exactly
// as Seal returned it, and nonce is the caller's own 12 bytes. The two must be the
// same 12 bytes — Open authenticates blob's TAIL under the nonce argument, so a
// caller that reassembled a blob from a row's columns and a browser holding one
// stored string agree, and a nonce that disagrees with the blob's own head is an
// authentication failure like every other cause below.
//
// The nonce is an argument rather than only a prefix because crypto/cipher's
// AEAD.Open takes the nonce separately from the value it authenticates, and because
// a device may hold the nonce beside the blob rather than inside it. Passing the
// blob WITHOUT its nonce is refused by the length guard, not silently misread.
//
// ErrUnopenable is returned for a wrong key, a wrong AAD, or a truncated or corrupt
// blob — and the three are deliberately NOT told apart. They are one sentinel and
// not three, for the enumeration reason internal/server's settingsIfMatch states:
// telling them apart would answer "is this someone else's record?" and "how much of
// this blob is right?" for anybody who can present a blob, which is the same
// information a distinguishing error message would give. The returned plaintext is
// nil on every failure path, never partial.
func Open(vaultKey, nonce, aad, blob []byte) ([]byte, error) {
	// The nonce length is checked FIRST, before the AEAD is even built and before
	// any slicing, because crypto/cipher's GCM PANICS on a wrong-length nonce. A
	// caller presenting attacker-influenced bytes must not be able to take the
	// process down, and the guard is a fixed string that carries no key byte.
	if len(nonce) != nonceSize {
		return nil, fmt.Errorf("sync: open: nonce is %d bytes, want %d: %w", len(nonce), nonceSize, errBadNonceLength)
	}

	aead, err := newAEAD(vaultKey)
	if err != nil {
		return nil, err
	}

	// THE LENGTH GUARD, BEFORE ANY SLICING, AND IT IS LOAD-BEARING RATHER THAN
	// BELT-AND-BRACES. crypto/cipher's GCM.Open rejects a value shorter than its own
	// 16-byte tag, but a value between 16 and 28 bytes is long enough to reach the
	// cipher while the framing is already a lie: blob[12:] of a 20-byte blob is 8
	// bytes, which GCM would read as a negative ciphertext and refuse — and a
	// 28-byte floor is what makes "the value is at least a nonce and a tag" a
	// property of THIS package rather than an accident of the library's tag length.
	// The 0-byte and 12-byte rows in TestOpenOnATruncatedBlobIsUnopenable are the
	// ones that would run out of range here. Do not "simplify" it away.
	if len(blob) < minBlobLength {
		return nil, fmt.Errorf("sync: open: %w: blob is %d bytes, want at least %d", ErrUnopenable, len(blob), minBlobLength)
	}

	// blob[nonceSize:] IS ciphertext ‖ tag: crypto/cipher's AEAD.Open authenticates
	// the value it is handed and does NOT strip a nonce off the front of it, so the
	// nonce goes in as its own argument and the blob's head comes off here. Handing
	// the whole blob to Open instead would authenticate the nonce as ciphertext and
	// fail every call — which is what a first reading of this package gets wrong, and
	// why TestSealOpenRoundTrip's length assertion exists.
	plaintext, err := aead.Open(nil, nonce, blob[nonceSize:], aad)
	if err != nil {
		// err is Go's own "cipher: message authentication failed", which carries no
		// value, so wrapping it is safe — and the wrap maps it onto ErrUnopenable
		// so no caller above this package has to know the library's wording. Both
		// %w verbs stay in: errors.Is finds ErrUnopenable through this chain.
		return nil, fmt.Errorf("sync: open: %w: %w", ErrUnopenable, err)
	}
	return plaintext, nil
}

// buildRecordAAD builds the AAD the package doc specifies: formatVersion(1) ‖
// uint32-be(len(userID)) ‖ userID ‖ uint32-be(len(recordID)) ‖ recordID.
//
// It is unexported on purpose. The exported surface of this package is the KDF and
// the seal, and a BuildAAD export would be a second way to produce the value that
// a caller could get wrong while the one way that cannot is a private function —
// the layout is a wire contract between this package and the browser, so it is
// documented here and enforced here. The non-collision the length prefixes buy is
// pinned by TestBuildRecordAADLengthPrefixesStopTheSplitCollision in this
// package's tests, through Seal and Open, rather than through an exported builder.
//
// Both length prefixes are mandatory. This package binds TWO client-chosen
// strings, so the ambiguity is live here in a way it is not for internal/settings'
// single id: without the prefixes ("ab", "c") and ("a", "bc") concatenate to the
// same bytes and two different records authenticate under one AAD. The prefixes
// make the split unrecoverable, because a reader of the bytes cannot tell where the
// user id ends without the count.
//
// Only IMMUTABLE data goes in — never updated_at, never a size or a version, never
// a device id: a mutable field would make a legitimate edit a permanent decrypt
// failure. userID is immutable, and recordID is immutable by construction because
// it is the Archimedes row's natural key.
func buildRecordAAD(userID, recordID string) []byte {
	aad := make([]byte, 0, 1+4+len(userID)+4+len(recordID))
	aad = append(aad, formatVersion)
	aad = binary.BigEndian.AppendUint32(aad, uint32(len(userID)))
	aad = append(aad, userID...)
	aad = binary.BigEndian.AppendUint32(aad, uint32(len(recordID)))
	return append(aad, recordID...)
}

// newAEAD builds the AES-256-GCM cipher over a vault key. It exists because Seal
// and Open both need it and because the two failure modes below are the same
// failure to say twice.
//
// Its error is an impossible input in practice — aes.NewCipher accepts exactly 16,
// 24 and 32 byte keys and a vault key is always VaultKeySize — and it is wrapped
// plainly rather than mapped onto a sentinel, because a wrong-length key is a
// programming error in the caller and not a state a route answers for. The library
// message names the key LENGTH and never its bytes, so the wrap carries no secret.
func newAEAD(vaultKey []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(vaultKey)
	if err != nil {
		// The key LENGTH is named and the key itself is not: aes.NewCipher's own
		// message already says "key is too short" or "invalid key length", and
		// printing the length here would only restate it. No value from vaultKey
		// reaches this text.
		return nil, fmt.Errorf("sync: aes cipher: %w", err)
	}
	aead, err := cipher.NewGCMWithNonceSize(block, nonceSize)
	if err != nil {
		return nil, fmt.Errorf("sync: gcm: %w", err)
	}
	return aead, nil
}
