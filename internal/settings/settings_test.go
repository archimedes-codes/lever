package settings

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"reflect"
	"strings"
	"testing"
)

// testKey is a deterministic 32-byte master key for the tests. It is not a
// secret and must never be mistaken for one.
var testKey = bytes.Repeat([]byte("k"), 32)

// testDoc is a known document to seal and open.
const testDoc = `{"theme":"dark","locale":"en-GB","rows":[1,2,3]}`

// docBlob decodes the wire value back to the raw blob: base64 of
// keyVersion ‖ formatVersion ‖ nonce ‖ ciphertext ‖ tag. The double base64
// decode mirrors Open's own path, which is the point — the assertions below are
// about the bytes a caller would have to reassemble.
func docBlob(t *testing.T, sealed json.RawMessage) []byte {
	t.Helper()
	var encoded string
	if err := json.Unmarshal(sealed, &encoded); err != nil {
		t.Fatalf("sealed value is not a JSON string: %v", err)
	}
	blob, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatalf("sealed value is not base64: %v", err)
	}
	return blob
}

func TestSealOpenRoundTrip(t *testing.T) {
	svc := New(testKey)
	ctx := t.Context()

	sealed, err := svc.Seal(ctx, "user-a", []byte(testDoc))
	if err != nil {
		t.Fatalf("Seal() returned an unexpected error: %v", err)
	}
	plaintext, err := svc.Open(ctx, "user-a", sealed)
	if err != nil {
		t.Fatalf("Open() returned an unexpected error: %v", err)
	}
	if string(plaintext) != testDoc {
		t.Errorf("Open() = %q, want the original %q", plaintext, testDoc)
	}

	// THE NONCE ARITHMETIC, PINNED. The blob is exactly
	// 2 version bytes + 12 nonce bytes + len(plaintext) + 16 tag bytes. This is
	// the assertion that catches a double-counted nonce: Seal already prepends
	// the nonce, so a caller who prepended a second one would land on
	// 2+12+len+16+12, and this fails HERE rather than at a later reader's
	// Open, which would fail silently as an authentication error.
	blob := docBlob(t, sealed)
	want := versionBytes + nonceSize + len(testDoc) + tagSize
	if len(blob) != want {
		t.Errorf("blob length = %d, want %d (2 + 12 + %d + 16): a double-counted nonce shows up here, not at a later Open",
			len(blob), want, len(testDoc))
	}
	if blob[0] != keyVersion || blob[1] != formatVersion {
		t.Errorf("blob version bytes = (%d, %d), want (%d, %d)", blob[0], blob[1], keyVersion, formatVersion)
	}
}

func TestSealNonceIsFreshSoCachingIsForbidden(t *testing.T) {
	svc := New(testKey)
	ctx := t.Context()

	// Two Seal calls on the SAME input produce DIFFERENT bytes — a fresh random
	// nonce per call. This is also the assertion that proves the design's
	// "two pushes produce identical stored bytes" claim is FALSE: encryption is
	// non-deterministic by construction, so canonicalisation (which the SERVICE
	// does, before calling Seal) is load-bearing and the round trip is stated in
	// terms of the DOCUMENT, not the stored bytes. A future reader who tries to
	// "simplify" by caching the sealed value will fail this test — do not weaken
	// it.
	first, err := svc.Seal(ctx, "user-a", []byte(testDoc))
	if err != nil {
		t.Fatalf("Seal() returned an unexpected error: %v", err)
	}
	second, err := svc.Seal(ctx, "user-a", []byte(testDoc))
	if err != nil {
		t.Fatalf("Seal() returned an unexpected error: %v", err)
	}
	if bytes.Equal(first, second) {
		t.Error("two Seal calls on the same input produced identical bytes: the nonce is not fresh, or the result is being cached")
	}

	// Different, but both open — the difference is the nonce, not the payload.
	for _, sealed := range []json.RawMessage{first, second} {
		plaintext, err := svc.Open(ctx, "user-a", sealed)
		if err != nil {
			t.Fatalf("Open() returned an unexpected error: %v", err)
		}
		if string(plaintext) != testDoc {
			t.Errorf("Open() = %q, want %q", plaintext, testDoc)
		}
	}
}

func TestOpenFailsAcrossUsers(t *testing.T) {
	svc := New(testKey)
	ctx := t.Context()

	sealed, err := svc.Seal(ctx, "user-a", []byte(testDoc))
	if err != nil {
		t.Fatalf("Seal() returned an unexpected error: %v", err)
	}

	// The tenant boundary at the crypto layer: the user id is in the AAD, so a
	// value sealed for one user cannot be opened for another. This is the test
	// the design's AAD argument exists to make executable — and it fails if the
	// AAD is removed, because without it the same DEK would decrypt any user's
	// blob.
	if _, err := svc.Open(ctx, "user-b", sealed); !errors.Is(err, ErrUndecryptable) {
		t.Errorf("Open() for another user = %v, want ErrUndecryptable", err)
	}
}

func TestKeyVersionBindsTheAAD(t *testing.T) {
	ctx := t.Context()

	// The expressible form of the design's downgrade argument. There is no
	// per-row key version, so "sealed under version 1 fails Open under version
	// 2" is not a per-row assertion — but two Services with DIFFERENT key
	// versions cannot open each other's output, because the key version is
	// bound into the AAD. A downgrade requires reconfiguring the process, not
	// editing a row.
	v1 := newForTest(testKey, 1)
	v2 := newForTest(testKey, 2)

	sealedByV1, err := v1.Seal(ctx, "user-a", []byte(testDoc))
	if err != nil {
		t.Fatalf("Seal() under key version 1 returned an unexpected error: %v", err)
	}
	sealedByV2, err := v2.Seal(ctx, "user-a", []byte(testDoc))
	if err != nil {
		t.Fatalf("Seal() under key version 2 returned an unexpected error: %v", err)
	}

	if _, err := v1.Open(ctx, "user-a", sealedByV2); !errors.Is(err, ErrUndecryptable) {
		t.Errorf("key version 1 opened key version 2's output = %v, want ErrUndecryptable", err)
	}
	if _, err := v2.Open(ctx, "user-a", sealedByV1); !errors.Is(err, ErrUndecryptable) {
		t.Errorf("key version 2 opened key version 1's output = %v, want ErrUndecryptable", err)
	}

	// Each still opens its own, so the failures above are the version binding
	// and not a broken cipher.
	if _, err := v1.Open(ctx, "user-a", sealedByV1); err != nil {
		t.Errorf("key version 1 failed to open its own output: %v", err)
	}
	if _, err := v2.Open(ctx, "user-a", sealedByV2); err != nil {
		t.Errorf("key version 2 failed to open its own output: %v", err)
	}
}

func TestTruncationAndCorruption(t *testing.T) {
	svc := New(testKey)
	ctx := t.Context()

	sealed, err := svc.Seal(ctx, "user-a", []byte(testDoc))
	if err != nil {
		t.Fatalf("Seal() returned an unexpected error: %v", err)
	}
	blob := docBlob(t, sealed)

	flipped := append([]byte(nil), blob...)
	flipped[len(flipped)/2] ^= 0x01

	// The truncation table includes a 1-byte and a 0-byte blob: those are the
	// two that would slice out of range without the length guard, and both must
	// answer ErrUndecryptable — never a panic, never partial plaintext. The
	// 2-byte row exercises the version check, and the tail-truncated row
	// exercises the cipher itself: long enough to slice, wrong underneath.
	tests := []struct {
		name string
		blob []byte
	}{
		{"a flipped ciphertext byte", flipped},
		{"the tail truncated", blob[:len(blob)-5]},
		{"everything but the version bytes", blob[:versionBytes]},
		{"a 1-byte blob", blob[:1]},
		{"a 0-byte blob", nil},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var encoded string
			if err := json.Unmarshal(sealed, &encoded); err != nil {
				t.Fatalf("sealed value is not a JSON string: %v", err)
			}
			tampered, err := json.Marshal(base64.StdEncoding.EncodeToString(tc.blob))
			if err != nil {
				t.Fatalf("re-encoding the tampered blob: %v", err)
			}

			plaintext, err := svc.Open(ctx, "user-a", tampered)
			if !errors.Is(err, ErrUndecryptable) {
				t.Errorf("Open() on a %s blob = %v, want ErrUndecryptable", tc.name, err)
			}
			if plaintext != nil {
				t.Errorf("Open() returned partial plaintext %q for a %s blob; want nil", plaintext, tc.name)
			}
		})
	}
}

func TestUnconfigured(t *testing.T) {
	ctx := t.Context()

	svc := New(nil)
	if svc.Configured() {
		t.Error("Configured() = true with no master key")
	}
	if _, err := svc.Seal(ctx, "user-a", []byte(testDoc)); !errors.Is(err, ErrNotConfigured) {
		t.Errorf("Seal() with no master key = %v, want ErrNotConfigured", err)
	}
	if _, err := svc.Open(ctx, "user-a", json.RawMessage(`"not-even-a-real-blob"`)); !errors.Is(err, ErrNotConfigured) {
		t.Errorf("Open() with no master key = %v, want ErrNotConfigured", err)
	}

	// A wrong-length key is the same state as no key: New does not error, and
	// Configured() says so, so a deployment with a malformed key boots and
	// answers 503 rather than sealing under a key nobody can prove.
	for _, key := range [][]byte{nil, {}, bytes.Repeat([]byte("x"), 31), bytes.Repeat([]byte("x"), 33)} {
		weak := New(key)
		if weak.Configured() {
			t.Errorf("Configured() = true for a %d-byte key, want false", len(key))
		}
		if _, err := weak.Seal(ctx, "user-a", []byte(testDoc)); !errors.Is(err, ErrNotConfigured) {
			t.Errorf("Seal() with a %d-byte key = %v, want ErrNotConfigured", len(key), err)
		}
	}

	// A nil *Service is the shape Task 6's handlers hold before the key exists,
	// so it must answer rather than panic.
	var none *Service
	if none.Configured() {
		t.Error("a nil *Service reported Configured() = true")
	}
	if _, err := none.Seal(ctx, "user-a", []byte(testDoc)); !errors.Is(err, ErrNotConfigured) {
		t.Errorf("Seal() on a nil *Service = %v, want ErrNotConfigured", err)
	}
	if _, err := none.Open(ctx, "user-a", json.RawMessage(`"x"`)); !errors.Is(err, ErrNotConfigured) {
		t.Errorf("Open() on a nil *Service = %v, want ErrNotConfigured", err)
	}
}

func TestNothingPlaintextReachesTheLogs(t *testing.T) {
	// The leak sweep, in the shape TestPairingClaimLogsNeitherTheCodeNorItsHash
	// uses: run every operation over a slog JSON buffer and assert the plaintext
	// never appears — on EVERY arm, success, unconfigured and undecryptable.
	// t.Errorf and not t.Fatalf, or the remaining arms never run.
	//
	// WHAT THIS PINS NOW, and why it is not tautological. This package holds no
	// logger — Service has no such field and takes no such argument — so nothing
	// here can write through an instance, and a sweep over a buffer nothing ever
	// writes to would prove nothing. It is not tautological because both ways the
	// property breaks are reachable by a future edit: giving Service a logger
	// again, or calling a package-level logger from inside this package. Either
	// one writes to the DEFAULT logger, and slog.Default is redirected onto this
	// buffer below for the duration of the test, so the sweep catches the
	// reintroduction rather than missing it because it went somewhere else. The
	// package-level default is the target precisely because a *Service with no
	// logger has no instance to write to, so any log call it ever makes is a
	// default-logger call. t.Cleanup puts the process default back.
	const secret = "TOPSECRET-settings-payload-9f3a"

	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	previous := slog.Default()
	slog.SetDefault(logger)
	t.Cleanup(func() { slog.SetDefault(previous) })

	ctx := t.Context()

	svc := New(testKey)
	sealed, err := svc.Seal(ctx, "user-a", []byte(secret))
	if err != nil {
		t.Fatalf("Seal() returned an unexpected error: %v", err)
	}
	if _, err := svc.Open(ctx, "user-a", sealed); err != nil {
		t.Fatalf("Open() returned an unexpected error: %v", err)
	}

	unconfigured := New(nil)
	if _, err := unconfigured.Seal(ctx, "user-a", []byte(secret)); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("Seal() with no master key = %v, want ErrNotConfigured", err)
	}
	if _, err := unconfigured.Open(ctx, "user-a", sealed); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("Open() with no master key = %v, want ErrNotConfigured", err)
	}

	if _, err := svc.Open(ctx, "user-b", sealed); !errors.Is(err, ErrUndecryptable) {
		t.Fatalf("Open() for another user = %v, want ErrUndecryptable", err)
	}
	blob := docBlob(t, sealed)
	flipped := append([]byte(nil), blob...)
	flipped[len(flipped)/2] ^= 0x01
	tampered, err := json.Marshal(base64.StdEncoding.EncodeToString(flipped))
	if err != nil {
		t.Fatalf("re-encoding the tampered blob: %v", err)
	}
	if _, err := svc.Open(ctx, "user-a", tampered); !errors.Is(err, ErrUndecryptable) {
		t.Fatalf("Open() on a corrupted blob = %v, want ErrUndecryptable", err)
	}

	out := logs.String()
	for _, fragment := range []string{secret, "TOPSECRET", "settings-payload"} {
		if strings.Contains(out, fragment) {
			t.Errorf("the log stream carries the plaintext fragment %q: %s", fragment, out)
		}
	}
}

func TestServiceCarriesNoDocument(t *testing.T) {
	// The executable form of the slog-renders-fields rule: a struct is logged by
	// its FIELDS, so the mitigation is that no field can hold a document. Walk
	// Service's fields with reflect and assert none is a []byte longer than the
	// master key, a string of document length, or a json.RawMessage.
	//
	// It is a walk and not a fixed list of two fields on purpose: a field added
	// later is checked by this test without anybody having to remember it is
	// here. That is also what makes the logger's removal visible rather than
	// silent — Service has masterKey and keyVersion and nothing else, and a
	// future field is this test's problem the moment it lands.
	svc := New(testKey)
	value := reflect.ValueOf(*svc)
	valueType := value.Type()

	for i := range value.NumField() {
		field := value.Field(i)
		name := valueType.Field(i).Name

		switch field.Kind() {
		case reflect.Slice:
			if field.Type().Elem().Kind() == reflect.Uint8 && field.Len() > dekLength {
				t.Errorf("Service field %s is a %d-byte []byte, longer than the %d-byte master key: a document-shaped field is a leak waiting to be logged",
					name, field.Len(), dekLength)
			}
			if field.Type() == reflect.TypeOf(json.RawMessage{}) {
				t.Errorf("Service field %s is a json.RawMessage: a sealed document must never sit on the service", name)
			}
		case reflect.String:
			if len(field.String()) >= len(testDoc) {
				t.Errorf("Service field %s is a %d-byte string, at document length: a document-shaped field is a leak waiting to be logged",
					name, len(field.String()))
			}
		}
	}
}
