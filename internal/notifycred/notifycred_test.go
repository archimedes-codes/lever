// Package notifycred_test is the cipher's test file: the wrong-user,
// wrong-channel, wrong-key, wrong-purpose and tamper arms, plus the
// not-configured and shape pins. It mirrors internal/notifycred/notifycred.go
// the way every other leaf package in this tree mirrors its production file.
//
// The tests need no database and no network. They pin the cipher's contract
// from the outside: a value sealed for one (user, channel) cannot be opened
// for another, a value sealed under one key cannot be opened under another,
// and a value whose bytes were touched after sealing fails authentication.
package notifycred_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/archimedes-codes/lever/internal/notifycred"
	"github.com/archimedes-codes/lever/internal/settings"
)

// testMasterKey is a fixed 32-byte TEST key. It is not a secret: it ships in
// the repository so the cipher can be driven without an environment variable.
const testMasterKey = "0123456789abcdef0123456789abcdef"

// otherMasterKey is the same length with different bytes, so a Service built
// over it must not open what the first Service sealed.
const otherMasterKey = "fedcba9876543210fedcba9876543210"

// plaintext is the credential document the tests seal and open. It is a JSON
// object the way the queued-delivery adapter's credentials are: a webhook URL
// for Discord/Slack, a token and user for Pushover.
const plaintext = `{"url":"https://discord.example.com/api/webhooks/1/abc","token":"tok","user":"usr"}`

func TestChannelValid(t *testing.T) {
	for _, tc := range []struct {
		channel notifycred.Channel
		want    bool
	}{
		{notifycred.ChannelDiscord, true},
		{notifycred.ChannelSlack, true},
		{notifycred.ChannelPushover, true},
		{notifycred.Channel("email"), false},
		{notifycred.Channel(""), false},
		{notifycred.Channel("Discord"), false}, // case-sensitive, by design
		{notifycred.Channel(" slack"), false},
	} {
		if got := tc.channel.Valid(); got != tc.want {
			t.Errorf("Channel(%q).Valid() = %v, want %v", string(tc.channel), got, tc.want)
		}
	}
}

func TestServiceConfigured(t *testing.T) {
	if svc := notifycred.New(nil); svc.Configured() {
		t.Error("New(nil).Configured() = true, want false: a keyless deployment boots and every call answers ErrNotConfigured")
	}
	if svc := notifycred.New([]byte("short")); svc.Configured() {
		t.Error("New(wrong-length).Configured() = true, want false: a wrong-length key is the same state as no key")
	}
	if svc := notifycred.New([]byte(testMasterKey)); !svc.Configured() {
		t.Error("New(32-byte key).Configured() = false, want true")
	}
	// A nil *Service is usable and reports unconfigured, so a keyless
	// deployment can still be handed a typed nil without panicking.
	var nilSvc *notifycred.Service
	if nilSvc.Configured() {
		t.Error("(*Service)(nil).Configured() = true, want false")
	}
}

func TestSealAndOpenRoundTrip(t *testing.T) {
	svc := notifycred.New([]byte(testMasterKey))
	ctx := context.Background()

	for _, channel := range []notifycred.Channel{
		notifycred.ChannelDiscord,
		notifycred.ChannelSlack,
		notifycred.ChannelPushover,
	} {
		sealed, err := svc.Seal(ctx, "user-1", channel, []byte(plaintext))
		if err != nil {
			t.Fatalf("Seal(%s) returned an error: %v", channel, err)
		}
		// The sealed value is a JSON string holding base64, so it is valid
		// JSON by construction and jsonb can store it without a cast.
		var encoded string
		if err := json.Unmarshal(sealed, &encoded); err != nil {
			t.Fatalf("Seal(%s) returned %s, which is not a JSON string: %v", channel, sealed, err)
		}
		blob, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			t.Fatalf("Seal(%s)'s payload is not base64: %v", channel, err)
		}
		// version(1) + format(1) + nonce(12) + tag(16) is the shortest blob
		// this cipher can ever store; a longer plaintext makes it longer.
		if len(blob) < 2+12+16 {
			t.Errorf("Seal(%s)'s blob is %d bytes, want at least %d", channel, len(blob), 2+12+16)
		}

		opened, err := svc.Open(ctx, "user-1", channel, sealed)
		if err != nil {
			t.Fatalf("Open(%s) returned an error: %v", channel, err)
		}
		if string(opened) != plaintext {
			t.Errorf("Open(%s) = %q, want %q", channel, opened, plaintext)
		}
	}
}

func TestSealIsNonDeterministic(t *testing.T) {
	svc := notifycred.New([]byte(testMasterKey))
	ctx := context.Background()

	first, err := svc.Seal(ctx, "user-1", notifycred.ChannelDiscord, []byte(plaintext))
	if err != nil {
		t.Fatalf("Seal returned an error: %v", err)
	}
	second, err := svc.Seal(ctx, "user-1", notifycred.ChannelDiscord, []byte(plaintext))
	if err != nil {
		t.Fatalf("Seal returned an error: %v", err)
	}
	if string(first) == string(second) {
		t.Error("two Seals of the same plaintext produced byte-identical output: the random 12-byte nonce is missing")
	}
}

func TestOpenRejectsWrongUser(t *testing.T) {
	svc := notifycred.New([]byte(testMasterKey))
	ctx := context.Background()

	sealed, err := svc.Seal(ctx, "user-1", notifycred.ChannelDiscord, []byte(plaintext))
	if err != nil {
		t.Fatalf("Seal returned an error: %v", err)
	}
	if _, err := svc.Open(ctx, "user-2", notifycred.ChannelDiscord, sealed); !errors.Is(err, notifycred.ErrUndecryptable) {
		t.Errorf("Open for a different user = %v, want ErrUndecryptable: the user id is bound into the AAD", err)
	}
}

func TestOpenRejectsWrongChannel(t *testing.T) {
	svc := notifycred.New([]byte(testMasterKey))
	ctx := context.Background()

	sealed, err := svc.Seal(ctx, "user-1", notifycred.ChannelDiscord, []byte(plaintext))
	if err != nil {
		t.Fatalf("Seal returned an error: %v", err)
	}
	for _, channel := range []notifycred.Channel{
		notifycred.ChannelSlack,
		notifycred.ChannelPushover,
	} {
		if _, err := svc.Open(ctx, "user-1", channel, sealed); !errors.Is(err, notifycred.ErrUndecryptable) {
			t.Errorf("Open as %s = %v, want ErrUndecryptable: the channel is bound into the AAD", channel, err)
		}
	}
}

func TestOpenRejectsWrongKey(t *testing.T) {
	sealer := notifycred.New([]byte(testMasterKey))
	opener := notifycred.New([]byte(otherMasterKey))
	ctx := context.Background()

	sealed, err := sealer.Seal(ctx, "user-1", notifycred.ChannelSlack, []byte(plaintext))
	if err != nil {
		t.Fatalf("Seal returned an error: %v", err)
	}
	if _, err := opener.Open(ctx, "user-1", notifycred.ChannelSlack, sealed); !errors.Is(err, notifycred.ErrUndecryptable) {
		t.Errorf("Open under a different master key = %v, want ErrUndecryptable", err)
	}
}

func TestOpenRejectsTamperedBlob(t *testing.T) {
	svc := notifycred.New([]byte(testMasterKey))
	ctx := context.Background()

	sealed, err := svc.Seal(ctx, "user-1", notifycred.ChannelPushover, []byte(plaintext))
	if err != nil {
		t.Fatalf("Seal returned an error: %v", err)
	}

	var encoded string
	if err := json.Unmarshal(sealed, &encoded); err != nil {
		t.Fatalf("Seal returned %s, not a JSON string: %v", sealed, err)
	}
	blob, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatalf("Seal's payload is not base64: %v", err)
	}

	// Flip one byte in the ciphertext body — past the two version bytes and
	// the twelve nonce bytes — and re-encode. GCM must refuse it.
	tampered := append([]byte(nil), blob...)
	tampered[len(tampered)-1] ^= 0xff
	forged, err := json.Marshal(base64.StdEncoding.EncodeToString(tampered))
	if err != nil {
		t.Fatalf("json.Marshal returned an error: %v", err)
	}
	if _, err := svc.Open(ctx, "user-1", notifycred.ChannelPushover, json.RawMessage(forged)); !errors.Is(err, notifycred.ErrUndecryptable) {
		t.Errorf("Open of a tampered blob = %v, want ErrUndecryptable", err)
	}
}

func TestOpenRejectsMalformedSealedValues(t *testing.T) {
	svc := notifycred.New([]byte(testMasterKey))
	ctx := context.Background()

	for _, tc := range []struct {
		name   string
		sealed json.RawMessage
	}{
		{"not JSON", json.RawMessage(`not json`)},
		{"JSON but not a string", json.RawMessage(`{"a":1}`)},
		{"string but not base64", json.RawMessage(`"!!!not-base64!!!"`)},
		{"base64 but too short", json.RawMessage(`"` + base64.StdEncoding.EncodeToString([]byte{1, 2, 3}) + `"`)},
		{"empty", json.RawMessage(``)},
		{"nil", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := svc.Open(ctx, "user-1", notifycred.ChannelDiscord, tc.sealed); !errors.Is(err, notifycred.ErrUndecryptable) {
				t.Errorf("Open(%s) = %v, want ErrUndecryptable", tc.name, err)
			}
		})
	}
}

func TestSealAndOpenRejectAnUnconfiguredService(t *testing.T) {
	ctx := context.Background()
	for _, svc := range []*notifycred.Service{
		notifycred.New(nil),
		notifycred.New([]byte("short")),
		nil, // a typed nil is usable: it answers ErrNotConfigured, not a panic
	} {
		if _, err := svc.Seal(ctx, "user-1", notifycred.ChannelDiscord, []byte(plaintext)); !errors.Is(err, notifycred.ErrNotConfigured) {
			t.Errorf("Seal on an unconfigured Service = %v, want ErrNotConfigured", err)
		}
		if _, err := svc.Open(ctx, "user-1", notifycred.ChannelDiscord, json.RawMessage(`"abc"`)); !errors.Is(err, notifycred.ErrNotConfigured) {
			t.Errorf("Open on an unconfigured Service = %v, want ErrNotConfigured", err)
		}
	}
}

// TestWrongPurposeCannotOpen pins the domain-separation half of the design:
// a ciphertext sealed for the SETTINGS domain must not open in the
// notification domain, and vice versa. The two packages derive their DEKs
// from different HKDF salt/info, so the same master key yields different
// keys per domain — and a settings-sealed blob opened here fails GCM.
//
// BOTH DIRECTIONS ARE ASSERTED. The first half (settings-sealed opened by the
// notification cipher) is below. The reverse — a notification-sealed blob
// opened by the settings cipher — is in
// TestSettingsCipherCannotOpenANotificationCredential, because the settings
// package's own test file is the natural home for an assertion about the
// settings cipher's Open. ADR 0016 names both directions; this file and that
// one together pin them.
func TestWrongPurposeCannotOpen(t *testing.T) {
	ctx := context.Background()

	// internal/settings is the settings domain's cipher. Importing it here is
	// the point: the test proves the two domains do not interchange, which is
	// the property the plan's "fixed notification purpose" requirement buys.
	// The import is test-only and does not put notifycred under settings.
	settingsCipher := settings.New([]byte(testMasterKey))
	sealed, err := settingsCipher.Seal(ctx, "user-1", []byte(plaintext))
	if err != nil {
		t.Fatalf("settings seal returned an error: %v", err)
	}

	notifyCipher := notifycred.New([]byte(testMasterKey))
	if _, err := notifyCipher.Open(ctx, "user-1", notifycred.ChannelDiscord, sealed); !errors.Is(err, notifycred.ErrUndecryptable) {
		t.Errorf("Open of a settings-domain ciphertext = %v, want ErrUndecryptable: the purposes must be domain-separated", err)
	}
}

// TestSettingsCipherCannotOpenANotificationCredential pins the REVERSE
// direction of ADR 0016's domain separation: a blob sealed by the
// notification cipher must not open with the settings cipher. The two
// packages derive their DEKs from different HKDF salt/info and bind different
// purposes into the AAD, so the same master key yields different keys per
// domain and GCM authentication fails.
//
// This test lives in the notifycred package's test file because it needs both
// ciphers; the settings package's own test file cannot import notifycred
// without creating the import edge the architecture forbids. The assertion is
// about the settings cipher's Open, so it is named for that direction.
func TestSettingsCipherCannotOpenANotificationCredential(t *testing.T) {
	ctx := context.Background()

	notifyCipher := notifycred.New([]byte(testMasterKey))
	sealed, err := notifyCipher.Seal(ctx, "user-1", notifycred.ChannelDiscord, []byte(plaintext))
	if err != nil {
		t.Fatalf("notifycred seal returned an error: %v", err)
	}

	settingsCipher := settings.New([]byte(testMasterKey))
	if _, err := settingsCipher.Open(ctx, "user-1", sealed); !errors.Is(err, settings.ErrUndecryptable) {
		t.Errorf("settings Open of a notification-domain ciphertext = %v, want settings.ErrUndecryptable: the purposes must be domain-separated in both directions", err)
	}
}

// TestNothingPlaintextReachesTheLogs pins the shape mitigation the settings
// package documents for itself: Service holds no logger, no counter and no
// field a document could live in, so there is no log line to leak into. The
// test installs a default slog logger backed by a buffer and first proves that
// the buffer captures records, then runs every operation and asserts the
// plaintext and the sealed bytes never appear.
func TestNothingPlaintextReachesTheLogs(t *testing.T) {
	var buf strings.Builder
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })

	// Prove the capture seam works before relying on its absence of secrets.
	slog.Info("notifycred log capture probe")
	if !strings.Contains(buf.String(), "notifycred log capture probe") {
		t.Fatalf("the default logger did not write to the capture buffer: %q", buf.String())
	}
	buf.Reset()

	svc := notifycred.New([]byte(testMasterKey))
	ctx := context.Background()

	sealed, err := svc.Seal(ctx, "user-1", notifycred.ChannelDiscord, []byte(plaintext))
	if err != nil {
		t.Fatalf("Seal returned an error: %v", err)
	}
	if _, err := svc.Open(ctx, "user-1", notifycred.ChannelDiscord, sealed); err != nil {
		t.Fatalf("Open returned an error: %v", err)
	}
	if _, err := svc.Open(ctx, "user-2", notifycred.ChannelDiscord, sealed); err == nil {
		t.Fatal("Open for the wrong user unexpectedly succeeded")
	}

	out := buf.String()
	for _, forbidden := range []string{plaintext, "discord.example.com", "tok", "usr", string(sealed)} {
		if strings.Contains(out, forbidden) {
			t.Errorf("log output contains %q: the cipher must never log or retain plaintext\n%s", forbidden, out)
		}
	}
}
