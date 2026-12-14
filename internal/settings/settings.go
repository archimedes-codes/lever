// Package settings is the at-rest encryption seam for synced settings documents.
//
// AES-256-GCM over one data-encryption key per user, derived from an operator
// supplied master key with HKDF-SHA-256, with the user id bound into the AAD so
// a ciphertext sealed for one user cannot be opened for another. Every import
// below is the standard library: the direct-dependency count stays at four.
//
// WHAT THIS BUYS, STATED SO IT CANNOT BE OVERCLAIMED LATER.
//
// It CAN: a leak of the STORAGE LAYER — a pg_dump, a snapshot, a WAL archive, a
// replica, a read-only role, a stolen cold disk — yields ciphertext and
// therefore yields nothing, PROVIDED the decryption key is not also obtained.
//
// It CANNOT: anything about the lever PROCESS. An attacker who reads lever's
// memory, its environment (whoever can become the lever user or root reads it
// through /proc/<pid>/environ or ps eww — the file's mode is irrelevant to
// that), or its logs after a bug, obtains the plaintext. (`systemctl show` is
// NOT that surface: measured on systemd 262 it prints the EnvironmentFile
// PATH, not its contents — an inline Environment= value is what it prints.
// Re-measure on the actual lever host before repeating that. ADR 0010 carries
// the measurement and its limit.)
//
// OWASP's Cryptographic Storage Cheat Sheet names the case this is in: "where
// the KEK and DEK cannot be stored separately, there is limited value to this
// approach, as an attacker is likely to be able to obtain both of the keys at
// the same time." An env key on the lever host IS that case.
//
// THIS IS A LEAF AND NOT A HANDLER PACKAGE, which is the design's own rejection
// answered rather than ignored: the design said "no new internal/settings/"
// about a package holding ROUTES. This holds a cipher and imports nothing of
// lever's — the same standing internal/oidc has. The alternative, putting it in
// cmd/lever, would put a cryptographic seam where it cannot be unit-tested
// without building the whole app.
//
// THE SHAPE IS THE MITIGATION, NOT ANY METHOD ON A TYPE. slog's JSON handler
// renders a struct by its FIELDS, not through String() — the mistake
// internal/web/session_test.go's TestHumanNeverLeaksTheSessionID pins, and the
// reason auth.Device.String() would be false comfort here. So no type in this
// package has a field holding a document, and the plaintext goes from one
// function straight to a response writer. A String method would be decoration.
//
// THE PACKAGE LOGS NOTHING, and that is a property rather than an omission: the
// only mitigation it claims is the shape above. Service holds no logger, no
// counter and no diagnostic state, and TestNothingPlaintextReachesTheLogs pins
// the absence by running every operation over a slog buffer and asserting the
// plaintext never appears. The plaintext mitigation is therefore UNREACHABILITY,
// not erasure — Go keeps a slice on the stack until it goes out of scope, there
// is no memclr, and AES-GCM over a few hundred bytes is not a value worth a
// memory-clearing pass. What makes that acceptable is the type-level guarantee:
// no field of Service, and no field of web.SettingsStatus, is one a document
// could live in.
//
// KEY VERSION AND ROTATION, STATED SO NOBODY LOOKS FOR A COLUMN. The key version
// is a single constant, not a per-row field: there is no key_version column and
// there cannot be one, because Open takes no key-version argument — the version
// comes from the blob or from the process, never from the caller. It is bound
// into the AAD, so two Services with different key versions cannot open each
// other's output, and a downgrade requires reconfiguring the process, not
// editing a row. Rotation is therefore a process-level RE-WRAP, not a migration;
// ASVS v5.0.0-11.2.2 (L2) asks that replacement be possible, and this makes it
// possible. The re-wrap tool is `cmd/lever rewrap` (offline: open each row
// under the old key, seal the plaintext under the new one, CAS it back at a
// version bump); a per-row key version is not one, and is not coming — it would
// be the downgrade path the design refuses. There is still no RECOVERY path:
// losing the key loses every document, permanently. Rotating it is a separate
// operation that needs `lever rewrap` first; changing the key without it is a
// data-loss event, not a rotation. ADR 0010 is the record.
package settings

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
)

const (
	// dekLength is AES-256's key size and the length every derived DEK has.
	// Same constant for both roles: HKDF needs a length to derive, and
	// aes.NewCipher must be handed a 16, 24 or 32 byte slice.
	dekLength = 32

	// masterKeyBase64Len is the CHARACTER count of the base64 spelling of
	// dekLength bytes: ceil(32/3)*4 = 44, the last group padded with one "=". It
	// is computed rather than written as a literal because a literal would be a
	// second place to update if the key length ever changed, and a stale one would
	// read a wrong-length value as a base64 spelling. It is the same arithmetic
	// internal/config's masterKeyBase64Len does, for the same reason; the two are
	// held equal by a test, not by a shared constant, because config may not
	// import this package.
	masterKeyBase64Len = (dekLength/3 + 1) * 4

	// dekSalt is HKDF's salt: a FIXED application string, deliberately not the
	// user id. The salt is a mixing input; putting the user id there while also
	// putting it in the info and the AAD would be three mechanisms for one job.
	dekSalt = "lever-settings-v1"

	// dekInfoPrefix carries the user id in HKDF's info, so two users never share
	// a DEK. That is what makes Go's 2^32-messages-per-nonce bound unreachable
	// (a per-user stream writes a fraction of that) and what makes revoking one
	// user's settings a re-wrap of one key.
	dekInfoPrefix = "user-settings/"

	// keyVersion is the cipher's version, bound into the AAD and written as the
	// blob's first byte. One constant for the whole process: a ciphertext
	// sealed under a different version cannot be presented to this cipher,
	// because the AAD would differ and GCM would fail authentication. There is
	// deliberately no per-row key version — see the package doc.
	keyVersion = 1

	// formatVersion is the wire format's version, also in the AAD and also the
	// blob's second byte, so a format change is detectable before any cipher
	// call. Bump it only with a change to the blob's own layout.
	formatVersion = 1

	// nonceSize and tagSize are the sizes NewGCMWithRandomNonce's Seal and Open
	// are documented to use: Seal PREPENDS a random 96-bit nonce, and the GCM
	// tag is 16 bytes.
	nonceSize = 12
	tagSize   = 16

	// versionBytes is the pair of version bytes this package prepends to Seal's
	// output before it becomes a blob.
	versionBytes = 2

	// minBlobLength is versionBytes + nonceSize + tagSize: the shortest value
	// this package can ever store, and therefore the shortest value Open will
	// slice into.
	minBlobLength = versionBytes + nonceSize + tagSize
)

// ErrNotConfigured means no master key was supplied, so nothing can be sealed or
// opened. It is a CONFIGURATION fact, and the route answers 503 for it — the same
// answer store.ErrDisabled gets, and for the same reason.
var ErrNotConfigured = errors.New("settings: no master key is configured")

// ErrUndecryptable means the sealed value cannot be opened with this key: it was
// written under a different key version or format version, a different user, or
// it is corrupt or truncated. This is NOT a client error and must not be reported
// as one — the handler answers 500.
var ErrUndecryptable = errors.New("settings: document cannot be decrypted")

// Service seals and opens one user's settings document. It holds the master key
// and the key version — never a document, deliberately no derived DEK either
// (the DEK is a local inside Seal and Open for the length of one call), and no
// logger, because this package logs nothing.
// A nil *Service is usable and reports Configured() == false, so a keyless
// deployment still boots.
type Service struct {
	// masterKey is the operator's key, copied at construction. Exactly
	// dekLength bytes is the configured state; anything else — nil, empty, or a
	// wrong length — is "not configured", because sealing under a key nobody
	// can prove is worse than refusing.
	masterKey []byte
	// keyVersion is the constant above, a field only so the test can build a
	// second Service at a different version and prove the AAD binding.
	keyVersion byte
}

// New builds the service. masterKey must be exactly 32 bytes (AES-256). A nil or
// wrong-length key is NOT an error here: Configured() reports false and every
// Seal and Open returns ErrNotConfigured, so a deployment with no key boots and
// the route answers 503.
func New(masterKey []byte) *Service {
	return &Service{masterKey: append([]byte(nil), masterKey...), keyVersion: keyVersion}
}

// newForTest builds the service at a key version other than the package
// constant. It exists because keyVersion is an unexported constant by design —
// the downgrade test needs two Services at different versions, and the export
// would be a lever for the wrong kind of caller.
func newForTest(masterKey []byte, kv byte) *Service {
	return &Service{masterKey: append([]byte(nil), masterKey...), keyVersion: kv}
}

// DecodeMasterKey turns a configured master-key VALUE into the 32 bytes the cipher
// uses, and reports whether the value was one of the two accepted spellings.
//
// The rule, and it is LENGTH FIRST and then a byte count:
//
//   - a value of exactly dekLength characters is a RAW key, used verbatim. Raw
//     bytes are the shape an operator gets from `openssl rand -raw 32` into a
//     binary env file, and it is the only spelling that can carry the characters
//     base64 cannot represent.
//   - a value of masterKeyBase64Len characters is the base64 spelling, decoded
//     with base64.StdEncoding, and the DECODED value must be exactly dekLength
//     bytes. Decoding alone is not the test: 44 characters are valid base64 for
//     any of 33 bytes, and 44 hex characters are the case that matters, because
//     they are the right SHAPE and decode to 33 bytes — an AES-192 length, which
//     aes.NewCipher would accept and Configured() would then call configured.
//   - anything else is false. No length decodes as both spellings, so the two can
//     never be confused: 32 != 44.
//
// WHY IT IS EXPORTED, and why it lives HERE. This package already owns "what a
// master key is" — dekLength, the derivation and Configured's length rule are all
// here — and it is a leaf whose every import is the standard library, so exporting
// the rule costs no dependency and adds no import direction. The alternative was
// for internal/config to call it, and that is REFUSED on purpose: AGENTS.md
// documents config as "env parsing only; a leaf package everything may import",
// and making it depend on a crypto package to share one line of arithmetic would
// invert a settled dependency direction. So config keeps its own shape-only check
// and the two are held in step by a test — TestConfigAndSettingsAgreeOnEveryMaster
// KeyShape in internal/config — rather than by a shared implementation.
//
// WHAT THE SECOND RETURN IS FOR. The caller decides what "not a key" means:
// cmd/lever answers nil, which settings.New reports as unconfigured and every
// route answers 503 for, rather than panicking or handing a wrong-length key to
// aes.NewCipher.
//
// The value is a secret, so nothing about it is ever logged or echoed by this
// function — it returns bytes and a bool, and the two spellings are told apart by
// length alone.
func DecodeMasterKey(value string) ([]byte, bool) {
	switch len(value) {
	case dekLength:
		return []byte(value), true
	case masterKeyBase64Len:
		decoded, err := base64.StdEncoding.DecodeString(value)
		if err != nil {
			return nil, false
		}
		if len(decoded) != dekLength {
			return nil, false
		}
		return decoded, true
	default:
		return nil, false
	}
}

// Configured reports whether a master key of the right length was supplied.
// False means every Seal and Open answers ErrNotConfigured; it is the flag the
// route's 503 branches on. A wrong-length key is the same state as no key —
// refusing to seal under a key nobody can prove is the point.
func (s *Service) Configured() bool {
	if s == nil {
		return false
	}
	return len(s.masterKey) == dekLength
}

// Seal canonicalises nothing — it encrypts the bytes it is given. The caller
// (server.SettingsService.Put) canonicalises BEFORE calling, which is what makes
// two devices' identical settings converge. The handler never sees this step.
//
// The returned json.RawMessage is a JSON string holding base64.StdEncoding of
// keyVersion(1) ‖ formatVersion(1) ‖ Seal's output, where Seal's output already
// IS nonce(12) ‖ ciphertext ‖ tag(16) — the arithmetic is stated at the call
// below, because it reads correctly and is easy to double-count.
//
// ctx is accepted for the caller's cancellation plumbing and is not consumed
// here: AES-GCM over a few hundred bytes of JSON is not a call worth
// interrupting, and nothing below it blocks — HKDF is HMAC, and the cipher
// construction is pure CPU.
func (s *Service) Seal(ctx context.Context, userID string, plaintext []byte) (json.RawMessage, error) {
	// Configured() is nil-receiver safe and is the first statement, so a nil
	// *Service answers ErrNotConfigured here rather than panicking on the
	// field reads below.
	if !s.Configured() {
		return nil, ErrNotConfigured
	}
	if len(plaintext) == 0 {
		// A sealed document is never empty in practice — the size bound lives
		// at the HTTP layer — but sealing zero bytes would produce a value
		// that opens to an empty document, and refusing it here keeps that
		// state unreachable.
		return nil, fmt.Errorf("settings: seal: %w", errors.New("plaintext is empty"))
	}

	dek, err := deriveDEK(s.masterKey, userID)
	if err != nil {
		return nil, err
	}
	aead, err := newAEAD(dek)
	if err != nil {
		return nil, err
	}

	// THE ARITHMETIC, BECAUSE IT READS CORRECTLY AND IS EASY TO DOUBLE-COUNT:
	// aead.Seal ALREADY returns nonce(12) ‖ ciphertext ‖ tag(16) —
	// crypto/cipher's gcm.go allocates 12+len(plaintext)+16 and prepends the
	// random nonce itself. This package adds NO nonce: the caller's whole job is
	// the two version bytes, so the wire value is exactly
	// 2 + 12 + len(plaintext) + 16 bytes before base64. A caller who generated
	// and passed a nonce would get a PANIC from the library, and a caller who
	// prepended a second nonce would get a value that never opens.
	sealed := aead.Seal(nil, nil, plaintext, s.aad(userID))

	blob := make([]byte, 0, versionBytes+len(sealed))
	blob = append(blob, s.keyVersion, formatVersion)
	blob = append(blob, sealed...)

	// json.RawMessage marshals as its raw bytes, so json.Marshal of the string
	// is the only way to get a quoted JSON string; encoding this slice directly
	// would produce a bare base64 run, which is not valid JSON.
	encoded, err := json.Marshal(base64.StdEncoding.EncodeToString(blob))
	if err != nil {
		// encoding/json cannot fail to marshal a string, so this is
		// unreachable; %w and not %v keeps errors.Is transparent per AGENTS.md.
		return nil, fmt.Errorf("settings: encode blob: %w", err)
	}
	return json.RawMessage(encoded), nil
}

// Open returns the plaintext. The returned slice is owned by the caller, which
// must write it to a response and drop it — never store it on a type a handler
// might log.
//
// ctx is accepted for the caller's cancellation plumbing and is not consumed
// here: AES-GCM over a few hundred bytes of JSON is not a call worth
// interrupting, and nothing below it blocks — HKDF is HMAC, and the cipher
// construction is pure CPU.
func (s *Service) Open(ctx context.Context, userID string, sealed json.RawMessage) ([]byte, error) {
	// Configured() is nil-receiver safe and is the first statement, so a nil
	// *Service answers ErrNotConfigured here rather than panicking on the
	// field reads below.
	if !s.Configured() {
		return nil, ErrNotConfigured
	}

	var encoded string
	if err := json.Unmarshal(sealed, &encoded); err != nil {
		return nil, fmt.Errorf("settings: open: %w: %w", ErrUndecryptable, err)
	}
	blob, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("settings: open: %w: %w", ErrUndecryptable, err)
	}
	// The length guard before ANY slicing. It is belt-and-braces rather than
	// load-bearing: gcm.go's Open already rejects a ciphertext shorter than
	// nonce+tag with "cipher: message authentication failed", so without this
	// guard a truncated value would still fail — as an errOpen wrap, not as
	// ErrUndecryptable. The guard exists so the guard's own message is honest
	// for a 0-byte or 1-byte blob, the two that would run out of range. Do not
	// "simplify" by deleting it; do not claim it catches anything the library
	// does not.
	if len(blob) < minBlobLength {
		return nil, fmt.Errorf("settings: open: %w: blob is %d bytes, want at least %d", ErrUndecryptable, len(blob), minBlobLength)
	}
	if blob[0] != s.keyVersion || blob[1] != formatVersion {
		return nil, fmt.Errorf("settings: open: %w: blob carries key version %d, format version %d; this cipher is key version %d, format version %d",
			ErrUndecryptable, blob[0], blob[1], s.keyVersion, formatVersion)
	}

	dek, err := deriveDEK(s.masterKey, userID)
	if err != nil {
		return nil, err
	}
	aead, err := newAEAD(dek)
	if err != nil {
		return nil, err
	}

	// blob[2:] IS nonce ‖ ciphertext ‖ tag — Open strips the nonce itself and
	// authenticates the tag; pass nothing else, and no nonce, ever.
	plaintext, err := aead.Open(nil, nil, blob[versionBytes:], s.aad(userID))
	if err != nil {
		// err is Go's own "cipher: message authentication failed", which carries
		// no value, so wrapping it is safe — and the wrap maps it onto
		// ErrUndecryptable so no caller above this package has to know the
		// sentinel's name. Both %w verbs stay in: errors.Is finds
		// ErrUndecryptable through this chain.
		return nil, fmt.Errorf("settings: open: %w: %w", ErrUndecryptable, err)
	}
	return plaintext, nil
}

// aad is the authenticated additional data: keyVersion(1) ‖ formatVersion(1) ‖
// uint32-be(len(userID)) ‖ userID. The length prefix is what stops "ab"+"c"
// colliding with "a"+"bc". Only IMMUTABLE data goes in: never updated_at, never
// device_id — a mutable field would make a legitimate edit a permanent
// decrypt failure.
func (s *Service) aad(userID string) []byte {
	aad := make([]byte, 0, versionBytes+4+len(userID))
	aad = append(aad, s.keyVersion, formatVersion)
	aad = append(aad, byte(len(userID)>>24), byte(len(userID)>>16), byte(len(userID)>>8), byte(len(userID)))
	aad = append(aad, userID...)
	return aad
}

// deriveDEK derives the per-user data-encryption key with HKDF-SHA-256. Its
// error is returned WRAPPED AS A PLAIN fmt.Errorf from both Seal and Open, and
// it is deliberately neither sentinel: the master key exists (so it is not
// ErrNotConfigured) and nothing was decrypted (so it is not ErrUndecryptable).
// Its only failure mode is an over-long info, which a fixed prefix plus a user
// id cannot produce, so a third sentinel would be dead code — the handler's
// status mapping has a defined third input: any other error, which logs and
// answers 500.
func deriveDEK(masterKey []byte, userID string) ([]byte, error) {
	dek, err := hkdf.Key(sha256.New, masterKey, []byte(dekSalt), dekInfoPrefix+userID, dekLength)
	if err != nil {
		return nil, fmt.Errorf("settings: derive dek: %w", err)
	}
	return dek, nil
}

// newAEAD builds the AES-256-GCM cipher with random nonces over a DEK. Its
// error is an impossible input (aes.NewCipher only refuses lengths other than
// 16, 24 or 32, and a DEK is always dekLength), so it is wrapped plainly rather
// than mapped onto a sentinel.
func newAEAD(dek []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(dek)
	if err != nil {
		return nil, fmt.Errorf("settings: aes cipher: %w", err)
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, fmt.Errorf("settings: gcm: %w", err)
	}
	return aead, nil
}
