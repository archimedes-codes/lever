// Package notifycred is the at-rest encryption seam for per-user notification
// credentials — the Discord/Slack webhook URLs and the Pushover token/user
// pair that the queued-delivery resolver (Task 4) and the website preferences
// (Task 5) will hold.
//
// It is stdlib-only, a leaf, and it imports nothing of lever's: the direct
// dependency count stays at four, exactly as internal/settings' AES-256-GCM
// over an HKDF-derived key cost nothing. The store must NEVER import this
// package — internal/store stores opaque bytes and decides nothing about what
// they mean (ARCHITECTURE.md's dependency rule, store_settings.go's header
// states the same boundary) — so the composition root in cmd/lever performs
// the key decoding with settings.DecodeMasterKey and hands the bytes here.
//
// THE SHAPE IS THE MITIGATION. Service holds the master key and process
// constants only: no plaintext field, no logger, no counter, no diagnostic
// state. slog renders a struct by its FIELDS, not through String(), so no type
// here can leak a document into a log line. The plaintext goes from Seal
// straight to the caller and from Open straight to the caller, and is never
// retained. TestNothingPlaintextReachesTheLogs pins the absence.
//
// DOMAIN SEPARATION FROM internal/settings. Both packages derive their DEKs
// from the SAME operator master key (LEVER_SETTINGS_MASTER_KEY), which is what
// makes key rotation a single re-wrap operation (Task 6). The two domains are
// kept apart by the HKDF salt and info and by the purpose bound into the AAD:
// a ciphertext sealed for settings cannot be opened here, and a notification
// credential cannot be opened by the settings cipher.
// TestWrongPurposeCannotOpen pins the settings→notifycred direction here, and
// TestSettingsCipherCannotOpenANotificationCredential pins the reverse, so both
// directions are asserted.
//
// WHAT THIS BUYS, AND WHAT IT CANNOT. A leak of the storage layer yields
// ciphertext and therefore yields nothing, provided the key is not also
// obtained. It cannot protect the lever process itself: an attacker who reads
// lever's memory or environment obtains the plaintext. internal/settings's
// package doc records that limit in full; it is the same limit here, and this
// file does not repeat it — a reader comes here for the construction, not for
// a second copy of the threat model.
//
// KEY VERSION AND ROTATION. The key version is a single process constant,
// bound into the AAD and written as the blob's first byte. There is no
// per-row key version and there cannot be one: Open takes no key-version
// argument, so a downgrade requires reconfiguring the process, and rotation is
// a process-level re-wrap (cmd/lever rewrap, Task 6), not a migration.
package notifycred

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

// Channel names one per-user notification channel. It is a string type rather
// than an int so the value is the spelling the store's CHECK constraint and
// the website's form field both use, and so a caller cannot confuse two
// channels by position.
type Channel string

const (
	// ChannelDiscord is the Discord incoming-webhook channel.
	ChannelDiscord Channel = "discord"
	// ChannelSlack is the Slack incoming-webhook channel.
	ChannelSlack Channel = "slack"
	// ChannelPushover is the Pushover token/user channel.
	ChannelPushover Channel = "pushover"
)

// Valid reports whether c is one of the three channels this package knows.
// The store's CHECK constraint and the website's channel validation are held
// to the same set by tests; an unknown channel is refused here before it can
// reach either.
func (c Channel) Valid() bool {
	switch c {
	case ChannelDiscord, ChannelSlack, ChannelPushover:
		return true
	}
	return false
}

const (
	// dekLength is AES-256's key size and the length every derived DEK has.
	dekLength = 32

	// credentialSalt is HKDF's salt: a FIXED application string naming the
	// notification domain. It differs from internal/settings's dekSalt, which
	// is what keeps the two domains' DEKs apart even before the info and the
	// AAD are consulted.
	credentialSalt = "lever-notifycred-v1"

	// credentialInfoPrefix carries the user id and the channel in HKDF's info,
	// so two users and two channels never share a DEK. That is what makes Go's
	// 2^32-messages-per-nonce bound unreachable for this stream and what makes
	// revoking one user's credential a re-wrap of one key.
	credentialInfoPrefix = "notification-credential/"

	// purpose is the fixed notification purpose, bound into every AAD. Callers
	// do NOT supply it: the purpose is a property of the package, not of the
	// call, which is what makes a settings-domain ciphertext unopenable here
	// without a caller having to remember to say so.
	purpose = "notification-credential"

	// keyVersion is the cipher's version, bound into the AAD and written as the
	// blob's first byte. One constant for the whole process: a ciphertext
	// sealed under a different version cannot be presented to this cipher,
	// because the AAD would differ and GCM would fail authentication.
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

// ErrNotConfigured means no master key of the right length was supplied, so
// nothing can be sealed or opened. It is a CONFIGURATION fact, and the caller
// answers 503 for it — the same answer store.ErrDisabled gets, and for the
// same reason.
var ErrNotConfigured = errors.New("notifycred: no master key is configured")

// ErrUndecryptable means the sealed value cannot be opened with this key: it
// was written under a different key version or format version, a different
// user, a different channel, a different purpose, a different key, or it is
// corrupt or truncated. This is NOT a client error and must not be reported as
// one — the handler answers 500, and the row can still be disabled or cleared
// without ever being opened.
var ErrUndecryptable = errors.New("notifycred: credential cannot be decrypted")

// Service seals and opens one user's notification credential. It holds the
// master key and the key version — never a plaintext, deliberately no derived
// DEK either (the DEK is a local inside Seal and Open for the length of one
// call), and no logger, because this package logs nothing.
//
// A nil *Service is usable and reports Configured() == false, so a keyless
// deployment still boots and every call answers ErrNotConfigured.
type Service struct {
	// masterKey is the operator's key, copied at construction. Exactly
	// dekLength bytes is the configured state; anything else — nil, empty, or a
	// wrong length — is "not configured", because sealing under a key nobody
	// can prove is worse than refusing.
	masterKey []byte
}

// New builds the service. masterKey must be exactly 32 bytes (AES-256). A nil
// or wrong-length key is NOT an error here: Configured() reports false and
// every Seal and Open returns ErrNotConfigured, so a deployment with no key
// boots and the route answers 503.
func New(masterKey []byte) *Service {
	return &Service{masterKey: append([]byte(nil), masterKey...)}
}

// Configured reports whether a master key of the right length was supplied.
// False means every Seal and Open answers ErrNotConfigured; it is the flag the
// caller's 503 branches on. A wrong-length key is the same state as no key —
// refusing to seal under a key nobody can prove is the point.
func (s *Service) Configured() bool {
	if s == nil {
		return false
	}
	return len(s.masterKey) == dekLength
}

// Seal encrypts plaintext for (userID, channel) and returns it as a
// json.RawMessage holding a JSON string of base64. The store's credential
// column is jsonb, so the value can be written without a cast, and a write
// that is not valid JSON is refused at the door.
//
// The wire value is keyVersion(1) ‖ formatVersion(1) ‖ nonce(12) ‖
// ciphertext ‖ tag(16), base64-encoded. crypto/cipher's gcm.go allocates
// 12+len(plaintext)+16 and prepends the random nonce itself, so this package
// adds NO nonce of its own: the caller's whole job is the two version bytes.
//
// ctx is accepted for the caller's cancellation plumbing and is not consumed
// here: AES-GCM over a few hundred bytes of JSON is not a call worth
// interrupting, and nothing below it blocks — HKDF is HMAC, and the cipher
// construction is pure CPU.
func (s *Service) Seal(ctx context.Context, userID string, channel Channel, plaintext []byte) (json.RawMessage, error) {
	// Configured() is nil-receiver safe and is the first statement, so a nil
	// *Service answers ErrNotConfigured here rather than panicking on the
	// field reads below.
	if !s.Configured() {
		return nil, ErrNotConfigured
	}
	if !channel.Valid() {
		return nil, fmt.Errorf("notifycred: seal: unknown channel %q", string(channel))
	}
	if len(plaintext) == 0 {
		// A sealed credential is never empty in practice — the size bound lives
		// at the HTTP layer — but sealing zero bytes would produce a value that
		// opens to an empty document, and refusing it here keeps that state
		// unreachable.
		return nil, fmt.Errorf("notifycred: seal: %w", errors.New("plaintext is empty"))
	}

	dek, err := deriveDEK(s.masterKey, userID, channel)
	if err != nil {
		return nil, err
	}
	aead, err := newAEAD(dek)
	if err != nil {
		return nil, err
	}

	sealed := aead.Seal(nil, nil, plaintext, s.aad(userID, channel))

	blob := make([]byte, 0, versionBytes+len(sealed))
	blob = append(blob, keyVersion, formatVersion)
	blob = append(blob, sealed...)

	// json.RawMessage marshals as its raw bytes, so json.Marshal of the string
	// is the only way to get a quoted JSON string; encoding this slice directly
	// would produce a bare base64 run, which is not valid JSON.
	encoded, err := json.Marshal(base64.StdEncoding.EncodeToString(blob))
	if err != nil {
		// encoding/json cannot fail to marshal a string, so this is
		// unreachable; %w and not %v keeps errors.Is transparent per AGENTS.md.
		return nil, fmt.Errorf("notifycred: encode blob: %w", err)
	}
	return json.RawMessage(encoded), nil
}

// Open returns the plaintext for (userID, channel). The returned slice is
// owned by the caller, which must use it and drop it — never store it on a
// type a handler might log.
//
// Every failure to open — malformed JSON, bad base64, a truncated blob, a
// version byte this cipher does not know, a wrong user, channel, purpose or
// key, or a tampered body — is returned wrapped in ErrUndecryptable, so a
// caller above this package branches on ONE sentinel and never on a string.
//
// ctx is accepted for the caller's cancellation plumbing and is not consumed
// here, for the same reason Seal's is.
func (s *Service) Open(ctx context.Context, userID string, channel Channel, sealed json.RawMessage) ([]byte, error) {
	// Configured() is nil-receiver safe and is the first statement, so a nil
	// *Service answers ErrNotConfigured here rather than panicking on the
	// field reads below.
	if !s.Configured() {
		return nil, ErrNotConfigured
	}
	if !channel.Valid() {
		return nil, fmt.Errorf("notifycred: open: %w: unknown channel %q", ErrUndecryptable, string(channel))
	}

	var encoded string
	if err := json.Unmarshal(sealed, &encoded); err != nil {
		return nil, fmt.Errorf("notifycred: open: %w: %w", ErrUndecryptable, err)
	}
	blob, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("notifycred: open: %w: %w", ErrUndecryptable, err)
	}
	// The length guard before ANY slicing. It is belt-and-braces rather than
	// load-bearing: gcm.go's Open already rejects a ciphertext shorter than
	// nonce+tag with "cipher: message authentication failed", so without this
	// guard a truncated value would still fail — as an errOpen wrap, not as
	// ErrUndecryptable. The guard exists so the guard's own message is honest
	// for a 0-byte or 1-byte blob, the two that would run out of range. Do not
	// "simplify" by deleting it.
	if len(blob) < minBlobLength {
		return nil, fmt.Errorf("notifycred: open: %w: blob is %d bytes, want at least %d", ErrUndecryptable, len(blob), minBlobLength)
	}
	if blob[0] != keyVersion || blob[1] != formatVersion {
		return nil, fmt.Errorf("notifycred: open: %w: blob carries key version %d, format version %d; this cipher is key version %d, format version %d",
			ErrUndecryptable, blob[0], blob[1], keyVersion, formatVersion)
	}

	dek, err := deriveDEK(s.masterKey, userID, channel)
	if err != nil {
		return nil, err
	}
	aead, err := newAEAD(dek)
	if err != nil {
		return nil, err
	}

	// blob[versionBytes:] IS nonce ‖ ciphertext ‖ tag — Open strips the nonce
	// itself and authenticates the tag; pass nothing else, and no nonce, ever.
	plaintext, err := aead.Open(nil, nil, blob[versionBytes:], s.aad(userID, channel))
	if err != nil {
		// err is Go's own "cipher: message authentication failed", which carries
		// no value, so wrapping it is safe — and the wrap maps it onto
		// ErrUndecryptable so no caller above this package has to know the
		// sentinel's name. Both %w verbs stay in: errors.Is finds
		// ErrUndecryptable through this chain.
		return nil, fmt.Errorf("notifycred: open: %w: %w", ErrUndecryptable, err)
	}
	return plaintext, nil
}

// aad is the authenticated additional data: keyVersion(1) ‖ formatVersion(1)
// ‖ for each of purpose, userID and channel, a uint32-be length prefix
// followed by the bytes. The length prefixes are what stop "ab"+"c" colliding
// with "a"+"bc" across the three fields.
//
// Only IMMUTABLE data goes in: never updated_at, never the row's version — a
// mutable field would make a legitimate edit a permanent decrypt failure. The
// purpose is the package constant, so a caller cannot accidentally seal for
// one domain and open for another.
func (s *Service) aad(userID string, channel Channel) []byte {
	ch := string(channel)
	aad := make([]byte, 0, versionBytes+12+len(purpose)+len(userID)+len(ch))
	aad = append(aad, keyVersion, formatVersion)
	aad = appendLengthPrefixed(aad, purpose)
	aad = appendLengthPrefixed(aad, userID)
	aad = appendLengthPrefixed(aad, ch)
	return aad
}

// appendLengthPrefixed appends a uint32-be length prefix and then the bytes,
// so two concatenations of differently-split fields cannot collide.
func appendLengthPrefixed(dst []byte, value string) []byte {
	n := len(value)
	dst = append(dst, byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
	return append(dst, value...)
}

// deriveDEK derives the per-(user, channel) data-encryption key with
// HKDF-SHA-256 over the notification domain's salt and info. Its error is
// returned WRAPPED AS A PLAIN fmt.Errorf from both Seal and Open, and it is
// deliberately neither sentinel: the master key exists (so it is not
// ErrNotConfigured) and nothing was decrypted (so it is not ErrUndecryptable).
// Its only failure mode is an over-long info, which a fixed prefix plus a user
// id and a channel cannot produce, so a third sentinel would be dead code.
func deriveDEK(masterKey []byte, userID string, channel Channel) ([]byte, error) {
	info := credentialInfoPrefix + userID + "/" + string(channel)
	dek, err := hkdf.Key(sha256.New, masterKey, []byte(credentialSalt), info, dekLength)
	if err != nil {
		return nil, fmt.Errorf("notifycred: derive dek: %w", err)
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
		return nil, fmt.Errorf("notifycred: aes cipher: %w", err)
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, fmt.Errorf("notifycred: gcm: %w", err)
	}
	return aead, nil
}
